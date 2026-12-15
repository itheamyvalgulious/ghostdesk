"""Unified Single-Port FastAPI Gateway: OAuth 2.1 + Streamable HTTP MCP + Web Desktop Console."""

from __future__ import annotations

import asyncio
import base64
import html
import json
import mimetypes
from pathlib import Path
import secrets
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from fastapi import FastAPI, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
import httpx
import websockets

from . import oauth
from .config import GhostDeskConfig, SandboxEnvConfig, load_config
from .mcp_tools import (
    PROTOCOL_VERSIONS,
    TOOLS,
    _daemon_request,
    _host_stage_file,
    _stdio_result_payload,
    dispatch_mcp_tool,
    handle_jsonrpc_message,
)
from .reviewer import SafetyReviewer

UI_SESSION_COOKIE = "ghostdesk_ui_session"
VALID_RESOLUTION_PRESETS = ("1280x720", "1440x900", "1920x1080")
STATIC_DIR = Path(__file__).resolve().parent / "static"


def _origin(request: Request) -> str:
    """Resolve public origin respecting `X-Forwarded-Proto` / `X-Forwarded-Host` (Cloudflare Tunnel / Tailscale Funnel)."""
    proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip()
    host = (request.headers.get("x-forwarded-host") or "").split(",")[0].strip()
    scheme = proto or request.url.scheme
    return f"{scheme}://{host or request.url.netloc}"


def _resolved_within(base: Path, candidate: Path) -> Path | None:
    """Resolve `candidate` and return it only when it stays inside `base`.

    Both paths are fully resolved (symlinks followed) before the containment
    check, so a symlink planted inside the sandbox workspace that points at a
    host file (e.g. `/etc/passwd` or the OAuth DB) resolves outside `base`
    and yields `None` instead of the outside path.
    """
    try:
        base_resolved = Path(base).resolve()
        resolved = Path(candidate).resolve()
    except (OSError, RuntimeError):
        return None
    return resolved if resolved.is_relative_to(base_resolved) else None


def _is_https(request: Request) -> bool:
    proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    return (proto or request.url.scheme.lower()) == "https"


def _extract_bearer(request: Request) -> str:
    auth = request.headers.get("Authorization", "")
    return auth[7:].strip() if auth.lower().startswith("bearer ") else ""


def _scrub_error_text(text: Any, *values: Any) -> str:
    """Strip known credential plaintext from an error string (R17).

    Gateway error passthrough guard: exception text returned to the
    browser/caller in the `/api/ui/*` and websocket branches is scrubbed
    of the bound env's daemon token (the only credential in scope on
    those paths) so it can never echo into a response body or log.
    """
    scrubbed = str(text)
    for value in values:
        if value:
            scrubbed = scrubbed.replace(str(value), "***")
    return scrubbed


def _mcp_unauthorized(request: Request, error: str = "invalid_token") -> JSONResponse:
    meta = f"{_origin(request)}/.well-known/oauth-protected-resource"
    return JSONResponse(
        {"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": error}},
        status_code=401,
        headers={"WWW-Authenticate": f'Bearer resource_metadata="{meta}", error="{error}"'},
    )


def _ui_login_html(error_msg: str = "") -> str:
    err_block = (
        f'<div class="err">{html.escape(error_msg)}</div>' if error_msg else ""
    )
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>GhostDesk Web Desktop Console — 鉴权</title>
  <style>
    body {{
      margin: 0; min-height: 100vh; display: grid; place-items: center;
      background: #0b0f17; color: #e2e8f0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
    }}
    .card {{
      width: min(440px, 92vw); background: #131a27; border: 1px solid #243047;
      border-radius: 12px; padding: 28px; box-shadow: 0 20px 50px rgba(0,0,0,0.45);
    }}
    h1 {{ margin: 0 0 8px; font-size: 18px; color: #f8fafc; }}
    p {{ margin: 0 0 16px; font-size: 13px; color: #94a3b8; line-height: 1.6; }}
    code {{ background: #0b0f17; padding: 2px 6px; border-radius: 4px; color: #38bdf8; }}
    .err {{
      background: rgba(239,68,68,0.14); border: 1px solid rgba(239,68,68,0.4);
      color: #fca5a5; padding: 10px 12px; border-radius: 8px; font-size: 13px; margin-bottom: 14px;
    }}
    form {{ display: flex; gap: 8px; }}
    input {{
      flex: 1; background: #0b0f17; border: 1px solid #2d3b55; border-radius: 8px;
      padding: 9px 12px; color: #f1f5f9; font-size: 13px; outline: none;
    }}
    input:focus {{ border-color: #38bdf8; }}
    button {{
      background: #0284c7; color: #fff; border: none; border-radius: 8px;
      padding: 9px 16px; font-size: 13px; font-weight: 600; cursor: pointer;
    }}
    button:hover {{ background: #0369a1; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>GhostDesk 桌面控制台需鉴权访问</h1>
    {err_block}
    <p>请在宿主机终端执行 <code>ghostdesk ui</code> 获取一次性安全入口链接，或在下方粘贴一次性访问令牌：<br>Bootstrap 链接 600 秒内有效，仅用于引导，登录后 session cookie 有效 12 小时。</p>
    <form method="get" action="/ui">
      <input type="password" name="token" placeholder="粘贴一次性 Bootstrap Token..." required autofocus>
      <button type="submit">进入桌面</button>
    </form>
  </div>
</body>
</html>"""


def create_gateway_app(cfg: GhostDeskConfig | None = None) -> FastAPI:
    """Create a configured FastAPI Unified Gateway instance."""
    active_cfg = cfg or load_config()
    active_cfg.ensure_dirs()

    gateway = FastAPI(title="ghostdesk-gateway", docs_url=None, redoc_url=None)
    gateway.state.cfg = active_cfg
    gateway.state.reviewers = {}

    def _get_cfg() -> GhostDeskConfig:
        return gateway.state.cfg

    async def _reload_cfg_or_false() -> bool:
        """Reload disk config off the event loop (R19 unified UI helper).

        Returns False on reload failure so UI auth paths fail closed
        (401 / ws 4401) exactly like `mcp_post` -- in particular a
        bootstrap token is never consumed when the reload itself failed.
        """
        try:
            await asyncio.to_thread(_get_cfg().reload)
        except Exception:
            return False
        return True

    def _get_reviewer(env_name: str) -> SafetyReviewer:
        revs: dict[str, SafetyReviewer] = gateway.state.reviewers
        if env_name not in revs:
            revs[env_name] = SafetyReviewer(_get_cfg())
        return revs[env_name]

    def _evict_reviewer_on_env_delete(msg: dict[str, Any], resp_obj: dict[str, Any] | None) -> None:
        """Pop `gateway.state.reviewers[env]` after a successful env_delete.

        Keyed by the deleted env from the success payload (falling back to
        the call argument), so a same-name recreate gets a fresh reviewer
        with no inherited desktop-lock/injection state.
        """
        if not isinstance(msg, dict) or str(msg.get("method") or "") != "tools/call":
            return
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        if str(params.get("name") or "") != "env_delete":
            return
        payload = _stdio_result_payload(resp_obj)
        if not payload or not payload.get("ok") or not payload.get("deleted"):
            return
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        deleted_env = str(payload.get("env") or args.get("env") or "").strip()
        if deleted_env:
            gateway.state.reviewers.pop(deleted_env, None)

    async def _require_ui_env(request: Request) -> SandboxEnvConfig | None:
        # R19: reload disk config first (off-loop, fail-closed): an env
        # created/deleted by a host CLI after this gateway loaded cfg
        # must be honoured on the /ui paths too, not just on /mcp.
        # Reload failure -> None -> callers answer 401, same口径 as
        # `mcp_post`'s fail-closed reload.
        if not await _reload_cfg_or_false():
            return None
        # Auth path (R17): resolve the verified session's env with
        # `get_env`, never `ensure_env`. A session bound to an env that
        # no longer exists in config is rejected (callers answer 401)
        # instead of silently forging an env reusing default ports.
        c = _get_cfg()
        cookie_tok = request.cookies.get(UI_SESSION_COOKIE, "").strip()
        if cookie_tok:
            sess = oauth.verify_ui_session(c, cookie_tok)
            if sess:
                env = c.get_env(sess["env"])
                if env is not None:
                    return env
        # Allow explicit bearer/header UI session fallback for API tests if provided
        hdr_tok = request.headers.get("X-GhostDesk-UI-Session", "").strip()
        if hdr_tok:
            sess = oauth.verify_ui_session(c, hdr_tok)
            if sess:
                env = c.get_env(sess["env"])
                if env is not None:
                    return env
        return None

    async def _authenticate_ws(websocket: WebSocket) -> SandboxEnvConfig | None:
        # R19: reload first (off-loop, fail-closed -> None -> 4401),
        # same口径 as `_require_ui_env` / `mcp_post`.
        if not await _reload_cfg_or_false():
            return None
        # Auth path (R17): same `get_env` rejection as `_require_ui_env`;
        # unknown env -> None -> caller closes with 4401, no forged env.
        c = _get_cfg()
        cookie_tok = (websocket.cookies.get(UI_SESSION_COOKIE) or "").strip()
        if cookie_tok:
            sess = oauth.verify_ui_session(c, cookie_tok)
            if sess:
                env = c.get_env(sess["env"])
                if env is not None:
                    return env
        q_tok = (websocket.query_params.get("token") or "").strip()
        if q_tok:
            sess = oauth.verify_ui_session(c, q_tok)
            if sess:
                env = c.get_env(sess["env"])
                if env is not None:
                    return env
            # R19: peek (no consume) -> confirm env exists -> consume.
            # The reload above already ran before any token handling, so
            # a reload failure never burns the bootstrap token here either.
            boot_env = oauth.peek_ui_bootstrap_token(c, q_tok)
            if boot_env and c.get_env(boot_env) is not None:
                consumed_env = oauth.consume_ui_bootstrap_token(c, q_tok)
                if consumed_env:
                    return c.get_env(consumed_env)
        return None

    # ------------------------------------------------------------------
    # Health & OAuth 2.1 Discovery / Authorization / Token Endpoints
    # ------------------------------------------------------------------

    @gateway.get("/healthz")
    async def healthz() -> dict[str, Any]:
        c = _get_cfg()
        return {
            "ok": True,
            "service": "ghostdesk-gateway",
            "version": "0.1.0",
            "gpu_mode": c.gpu_mode,
            "runtime_driver": c.runtime_driver,
        }

    @gateway.get("/.well-known/oauth-protected-resource")
    @gateway.get("/.well-known/oauth-protected-resource/mcp")
    async def oauth_protected_resource(request: Request) -> dict[str, Any]:
        origin = _origin(request)
        return {
            "resource": f"{origin}/mcp",
            "authorization_servers": [origin],
            "scopes_supported": ["mcp"],
            "bearer_methods_supported": ["header"],
        }

    @gateway.get("/.well-known/oauth-authorization-server")
    @gateway.get("/.well-known/openid-configuration")
    async def oauth_authorization_server(request: Request) -> dict[str, Any]:
        origin = _origin(request)
        return {
            "issuer": origin,
            "token_endpoint": f"{origin}/oauth/token",
            "authorization_endpoint": f"{origin}/oauth/authorize",
            "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
            "response_types_supported": ["code"],
            "code_challenge_methods_supported": ["S256", "plain"],
            "scopes_supported": ["mcp"],
            "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        }

    @gateway.get("/oauth/authorize")
    async def oauth_authorize_get(request: Request) -> Response:
        q = request.query_params
        client_id = q.get("client_id", "")
        client = oauth.get_client(_get_cfg(), client_id)
        if client is None or q.get("response_type") != "code":
            return JSONResponse({"error": "invalid_request"}, status_code=400)
        redirect_uri = q.get("redirect_uri", "")
        if not redirect_uri:
            return JSONResponse(
                {"error": "invalid_request", "error_description": "redirect_uri required"},
                status_code=400,
            )
        method = q.get("code_challenge_method", "plain") or "plain"
        if method not in ("S256", "plain"):
            return JSONResponse(
                {"error": "invalid_request", "error_description": "unsupported code_challenge_method"},
                status_code=400,
            )

        def esc(val: str | None) -> str:
            return html.escape(val or "", quote=True)

        hidden = "".join(
            f'<input type="hidden" name="{k}" value="{esc(q.get(k, ""))}">'
            for k in (
                "client_id",
                "redirect_uri",
                "state",
                "code_challenge",
                "code_challenge_method",
                "scope",
                "response_type",
            )
        )
        label_note = f" ({esc(client.get('label'))})" if client.get("label") else ""
        body = f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>授权 GhostDesk MCP 客户端</title>
  <style>
    body {{ margin:0; min-height:100vh; display:grid; place-items:center; background:#0b0f17; color:#e2e8f0; font-family:system-ui,sans-serif; }}
    .box {{ width:min(460px,92vw); background:#131a27; border:1px solid #243047; border-radius:12px; padding:28px; }}
    h2 {{ margin:0 0 12px; font-size:18px; }}
    p {{ font-size:14px; color:#cbd5e1; line-height:1.6; }}
    b {{ color:#38bdf8; }}
    .actions {{ display:flex; gap:10px; margin-top:20px; }}
    button {{ flex:1; padding:10px 14px; border-radius:8px; border:none; font-size:14px; font-weight:600; cursor:pointer; }}
    .approve {{ background:#0284c7; color:#fff; }}
    .deny {{ background:#1e293b; color:#94a3b8; border:1px solid #334155; }}
  </style>
</head>
<body>
  <div class="box">
    <h2>授权 MCP 桌面控制访问</h2>
    <p>客户端 <b>{esc(client_id)}</b>{label_note} 请求访问隔离桌面环境 <b>{esc(client['env'])}</b>（浏览器与桌面感知、拟人键鼠交互、工作区文件桥接）。</p>
    <form method="post" action="/oauth/authorize">
      {hidden}
      <div class="actions">
        <button class="approve" type="submit" name="approve" value="1">同意授权</button>
        <button class="deny" type="submit" name="approve" value="">拒绝</button>
      </div>
    </form>
  </div>
</body>
</html>"""
        return HTMLResponse(body)

    @gateway.post("/oauth/authorize")
    async def oauth_authorize_post(request: Request) -> Response:
        raw = (await request.body()).decode("utf-8", "replace")
        form = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

        redirect_uri = form.get("redirect_uri", "")
        if not redirect_uri:
            return JSONResponse({"error": "invalid_request"}, status_code=400)

        def redirect_with(params: dict[str, str]) -> Response:
            parsed = urlparse(redirect_uri)
            query = dict(parse_qs(parsed.query))
            query.update({k: [v] for k, v in params.items() if v != ""})
            target = urlunparse(parsed._replace(query=urlencode(query, doseq=True)))
            return RedirectResponse(target, status_code=302)

        client_id = form.get("client_id", "")
        client = oauth.get_client(_get_cfg(), client_id)
        if client is None:
            return JSONResponse({"error": "invalid_client"}, status_code=400)

        if form.get("approve") != "1":
            return redirect_with({"error": "access_denied", "state": form.get("state", "")})

        method = form.get("code_challenge_method", "plain") or "plain"
        try:
            code = oauth.create_code(
                _get_cfg(),
                client,
                redirect_uri,
                form.get("code_challenge", ""),
                method,
            )
        except ValueError as exc:
            return JSONResponse({"error": "invalid_request", "error_description": str(exc)}, status_code=400)
        return redirect_with({"code": code, "state": form.get("state", "")})

    @gateway.post("/oauth/token")
    async def oauth_token(request: Request) -> Response:
        raw = (await request.body()).decode("utf-8", "replace")
        form = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

        client_id = str(form.get("client_id") or "")
        client_secret = str(form.get("client_secret") or "")

        auth = request.headers.get("Authorization", "")
        if auth.lower().startswith("basic "):
            try:
                decoded = base64.b64decode(auth[6:].strip()).decode("utf-8")
                cid, _, secret = decoded.partition(":")
                client_id = client_id or cid
                client_secret = client_secret or secret
            except Exception:
                return JSONResponse({"error": "invalid_client"}, status_code=401)

        grant = str(form.get("grant_type") or "")
        if grant not in ("client_credentials", "authorization_code", "refresh_token"):
            return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)

        c = _get_cfg()
        client = oauth.verify_client(c, client_id, client_secret)
        if client is None:
            return JSONResponse(
                {"error": "invalid_client"},
                status_code=401,
                headers={"WWW-Authenticate": 'Basic realm="ghostdesk-oauth"'},
            )

        refresh_token = ""
        if grant == "authorization_code":
            consumed = oauth.consume_code(
                c,
                str(form.get("code") or ""),
                client_id,
                str(form.get("redirect_uri") or ""),
                str(form.get("code_verifier") or ""),
            )
            if consumed is None:
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            refresh_token = oauth.issue_refresh(c, client_id, client["env"])
        elif grant == "refresh_token":
            rotated = oauth.rotate_refresh(c, str(form.get("refresh_token") or ""), client_id)
            if rotated is None:
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            refresh_token = rotated["refresh_token"]

        access_token, ttl = oauth.issue_token(c, client)
        out: dict[str, Any] = {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": ttl,
            "scope": "mcp",
        }
        if refresh_token:
            out["refresh_token"] = refresh_token
        return JSONResponse(out, headers={"Cache-Control": "no-store"})

    # ------------------------------------------------------------------
    # Streamable HTTP MCP (`/mcp`)
    # ------------------------------------------------------------------

    @gateway.get("/mcp")
    async def mcp_get() -> Response:
        return Response(status_code=405)

    @gateway.post("/mcp")
    async def mcp_post(request: Request) -> Response:
        c = _get_cfg()
        bearer = _extract_bearer(request)
        if not bearer:
            return _mcp_unauthorized(request, "invalid_token")

        tok_info = oauth.verify_token(c, bearer)
        if tok_info is None:
            return _mcp_unauthorized(request, "invalid_token")

        env_name = str(tok_info["env"])
        # R19 bound-env-deadlock escape: `env_list` / `env_select` /
        # `env_unlock` must stay reachable when the bound env was deleted
        # or disabled (otherwise an agent can never switch away). Peek at
        # the body best-effort to learn the tool name BEFORE the bound-env
        # existence/enabled gate; the Bearer itself is already verified
        # above, and each exempt handler re-validates its target env.
        body = await request.body()
        _parse_failed = object()
        try:
            msg_peek: Any = json.loads(body)
        except Exception:
            msg_peek = _parse_failed
        _exempt_tools = ("env_list", "env_select", "env_unlock")

        def _peek_tool_names(payload: Any) -> list[str]:
            items = payload if isinstance(payload, list) else [payload]
            names: list[str] = []
            for item in items:
                if isinstance(item, dict) and str(item.get("method") or "") == "tools/call":
                    params = item.get("params") if isinstance(item.get("params"), dict) else {}
                    names.append(str(params.get("name") or ""))
            return names

        # R20: a JSON-RPC batch is exempt only when EVERY tools/call in it
        # is exempt (`all`, not `any`): a mixed batch such as
        # [env_list, click] must not smuggle a non-exempt call past the
        # bound-env gate when the bound env is dead / reload failed.
        # Batches with no tools/call at all (tools/list, notifications)
        # are never exempt (`bool(names)` guards the vacuous `all([])`).
        _peeked_names = _peek_tool_names(msg_peek)
        bound_env_exempt = bool(_peeked_names) and all(
            n in _exempt_tools for n in _peeked_names
        )
        # Refresh disk config before the bound-env check (config.reload
        # baseline merge semantics): an env created on disk after this
        # long-lived gateway loaded cfg must not 401 here. Reload failure is
        # fail-closed with the existing unavailable-env semantics below --
        # the same 401 `invalid_token` response, never a stale-env allow.
        try:
            # `reload()` takes the config flock and parses TOML: run it off
            # the event loop so a slow/contended reload cannot stall every
            # other request (R16, same口径 as the daemon health probes).
            # Failure stays fail-closed 401, unchanged -- except for the
            # R19 exempt tools, whose handlers reload fail-closed
            # themselves (`env_select`) or best-effort (`env_list` /
            # `env_unlock`), so dispatch can still answer structurally.
            await asyncio.to_thread(c.reload)
        except Exception:
            if not bound_env_exempt:
                return _mcp_unauthorized(request, "invalid_token")
        env = c.get_env(env_name)
        if env is None or not env.enabled:
            if not bound_env_exempt:
                return _mcp_unauthorized(request, "invalid_token")

        if msg_peek is _parse_failed:
            return JSONResponse(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
                status_code=400,
            )
        msg = msg_peek

        reviewer = _get_reviewer(env_name)

        if isinstance(msg, list):
            responses: list[dict[str, Any]] = []
            for item in msg:
                if isinstance(item, dict):
                    r = await handle_jsonrpc_message(
                        c, env_name, item, reviewer, client_id=str(tok_info["client_id"])
                    )
                    _evict_reviewer_on_env_delete(item, r)
                    if r is not None:
                        responses.append(r)
            if not responses:
                return Response(status_code=202)
            return JSONResponse(responses)

        if not isinstance(msg, dict):
            return JSONResponse(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}},
                status_code=400,
            )

        method = str(msg.get("method") or "")
        if method.startswith("notifications/") or (msg.get("id") is None and method):
            return Response(status_code=202)

        resp_obj = await handle_jsonrpc_message(
            c, env_name, msg, reviewer, client_id=str(tok_info["client_id"])
        )
        _evict_reviewer_on_env_delete(msg, resp_obj)
        if resp_obj is None:
            return Response(status_code=202)
        return JSONResponse(resp_obj)

    # ------------------------------------------------------------------
    # Web Desktop Console (`/ui`, `/ui/static/*`, `/ws/vnc`, `/ws/events`, `/api/ui/*`)
    # ------------------------------------------------------------------

    @gateway.get("/ui")
    async def ui_entry(request: Request) -> Response:
        c = _get_cfg()
        q_tok = (request.query_params.get("token") or "").strip()
        index_path = STATIC_DIR / "index.html"

        if q_tok:
            # R19: reload BEFORE any token handling (fail-closed 401
            # without consuming), then peek (no consume) -> confirm the
            # bound env exists in the reloaded config -> only then
            # consume. Order matters for the cold-gateway case: an env
            # created by a host CLI after this process loaded cfg must
            # be visible here, and an unknown-env rejection must not
            # burn the one-time token (it stays redeemable on retry
            # once the env exists, within its TTL).
            if not await _reload_cfg_or_false():
                return HTMLResponse(
                    _ui_login_html("配置重载失败，请稍后重试；一次性令牌未被消费。"),
                    status_code=401,
                )
            env_name = oauth.peek_ui_bootstrap_token(c, q_tok)
            if env_name is not None and c.get_env(env_name) is None:
                # Auth path (R17/R19): bound env missing after reload ->
                # 401 without consuming (retryable) and without minting
                # a session for a forged/default-port env.
                return HTMLResponse(
                    _ui_login_html("该一次性令牌绑定的环境尚不存在，请确认环境已创建后用同一链接重试。"),
                    status_code=401,
                )
            if env_name is not None:
                consumed_env = oauth.consume_ui_bootstrap_token(c, q_tok)
                if consumed_env is None:
                    # Lost a concurrent consume race: fall through to the
                    # cookie check below (401 invalid/used if no cookie).
                    if await _require_ui_env(request) is None:
                        return HTMLResponse(
                            _ui_login_html("一次性令牌无效或已被使用，请重新运行 ghostdesk ui 生成新链接。"),
                            status_code=401,
                        )
                    return HTMLResponse(index_path.read_text(encoding="utf-8"), status_code=200)
                env_name = consumed_env
                sess_tok, ttl = oauth.create_ui_session(c, env_name=env_name)
                html_text = index_path.read_text(encoding="utf-8")
                resp = HTMLResponse(html_text, status_code=200)
                resp.set_cookie(
                    key=UI_SESSION_COOKIE,
                    value=sess_tok,
                    max_age=ttl,
                    httponly=True,
                    samesite="strict",
                    secure=_is_https(request),
                    path="/",
                )
                return resp

            # Token invalid/already consumed: fall through only if valid cookie already exists
            if await _require_ui_env(request) is None:
                return HTMLResponse(
                    _ui_login_html("一次性令牌无效或已被使用，请重新运行 ghostdesk ui 生成新链接。"),
                    status_code=401,
                )

        if await _require_ui_env(request) is None:
            return HTMLResponse(_ui_login_html(), status_code=401)

        return HTMLResponse(index_path.read_text(encoding="utf-8"), status_code=200)

    @gateway.post("/api/ui/logout")
    async def ui_logout(request: Request) -> Response:
        cookie_tok = request.cookies.get(UI_SESSION_COOKIE, "").strip()
        if cookie_tok:
            oauth.revoke_ui_session(_get_cfg(), cookie_tok)
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(UI_SESSION_COOKIE, path="/")
        return resp

    @gateway.get("/ui/static/{asset_path:path}")
    @gateway.get("/static/{asset_path:path}")
    async def ui_static_asset(asset_path: str) -> Response:
        target = (STATIC_DIR / asset_path).resolve()
        static_root = STATIC_DIR.resolve()
        if not str(target).startswith(str(static_root) + "/") or not target.is_file():
            return JSONResponse({"error": "asset not found"}, status_code=404)
        suffix = target.suffix.lower()
        media_map = {
            ".js": "application/javascript; charset=utf-8",
            ".mjs": "application/javascript; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".html": "text/html; charset=utf-8",
            ".svg": "image/svg+xml",
            ".json": "application/json; charset=utf-8",
            ".png": "image/png",
        }
        media_type = media_map.get(suffix) or mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        return FileResponse(target, media_type=media_type)

    @gateway.websocket("/ws/vnc")
    async def ws_vnc_bridge(websocket: WebSocket) -> None:
        """Zero-websockify raw binary RFB <-> WebSocket bridge with on-demand `wayvnc` acquire/release."""
        env = await _authenticate_ws(websocket)
        if env is None:
            await websocket.close(code=4401)
            return

        offered = websocket.headers.get("sec-websocket-protocol", "")
        offered_list = [p.strip() for p in offered.split(",") if p.strip()]
        subproto = "binary" if "binary" in offered_list else None
        await websocket.accept(subprotocol=subproto)

        viewer_id = f"ui-vnc-{secrets.token_hex(6)}"
        vnc_host = env.vnc_host
        vnc_port = env.vnc_port

        # Wake up wayvnc on-demand in sandbox daemon
        try:
            acq = await _daemon_request(
                env,
                "POST",
                "/wayvnc/acquire",
                {"client_id": viewer_id},
                timeout=8.0,
            )
            if isinstance(acq, dict) and "_http_error" not in acq:
                vnc_host = str(acq.get("host") or vnc_host)
                vnc_port = int(acq.get("port") or vnc_port)
        except Exception:
            pass

        reader: asyncio.StreamReader | None = None
        writer: asyncio.StreamWriter | None = None
        try:
            # Retry briefly while wayvnc binds 127.0.0.1:5900
            last_err: Exception | None = None
            for _ in range(15):
                try:
                    reader, writer = await asyncio.open_connection(vnc_host, vnc_port)
                    break
                except OSError as exc:
                    last_err = exc
                    await asyncio.sleep(0.15)
            if reader is None or writer is None:
                await websocket.close(code=1011, reason=f"wayvnc unreachable: {last_err}")
                return

            async def ws_to_tcp() -> None:
                assert writer is not None
                try:
                    while True:
                        message = await websocket.receive()
                        mtype = message.get("type")
                        if mtype == "websocket.disconnect":
                            break
                        data = message.get("bytes")
                        if data is None and message.get("text") is not None:
                            data = message["text"].encode("latin-1", errors="ignore")
                        if data:
                            writer.write(data)
                            await writer.drain()
                except WebSocketDisconnect:
                    pass

            async def tcp_to_ws() -> None:
                assert reader is not None
                while True:
                    chunk = await reader.read(65536)
                    if not chunk:
                        break
                    await websocket.send_bytes(chunk)

            t1 = asyncio.create_task(ws_to_tcp())
            t2 = asyncio.create_task(tcp_to_ws())
            done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            await asyncio.gather(*done, return_exceptions=True)
        finally:
            if writer is not None:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass
            try:
                await _daemon_request(
                    env,
                    "POST",
                    "/wayvnc/release",
                    {"client_id": viewer_id},
                    timeout=3.0,
                )
            except Exception:
                pass
            try:
                await websocket.close()
            except Exception:
                pass

    @gateway.websocket("/ws/events")
    async def ws_events_relay(websocket: WebSocket) -> None:
        """Authenticated real-time event stream relay from sandbox daemon `/ws/events` to Web Console."""
        env = await _authenticate_ws(websocket)
        if env is None:
            await websocket.close(code=4401)
            return

        await websocket.accept()
        upstream_url = f"{env.daemon_ws_url}/ws/events"
        headers = {"X-GhostDesk-Token": env.daemon_token}

        try:
            while True:
                try:
                    connect_kwargs: dict[str, Any] = {}
                    # websockets >= 12 uses additional_headers; older versions use extra_headers
                    try:
                        ws_cm = websockets.connect(upstream_url, additional_headers=headers)
                    except TypeError:
                        connect_kwargs["extra_headers"] = headers
                        ws_cm = websockets.connect(upstream_url, **connect_kwargs)

                    async with ws_cm as upstream:
                        await websocket.send_json({"type": "gateway_connected", "daemon_online": True})

                        async def upstream_to_browser() -> None:
                            async for raw_msg in upstream:
                                if isinstance(raw_msg, bytes):
                                    await websocket.send_text(raw_msg.decode("utf-8", errors="replace"))
                                else:
                                    await websocket.send_text(raw_msg)

                        async def browser_to_upstream() -> None:
                            while True:
                                msg = await websocket.receive_text()
                                if msg == "ping":
                                    await websocket.send_json({"type": "pong"})
                                else:
                                    await upstream.send(msg)

                        u_task = asyncio.create_task(upstream_to_browser())
                        b_task = asyncio.create_task(browser_to_upstream())
                        done, pending = await asyncio.wait(
                            {u_task, b_task},
                            return_when=asyncio.FIRST_COMPLETED,
                        )
                        for p in pending:
                            p.cancel()
                        await asyncio.gather(*pending, return_exceptions=True)
                        for d in done:
                            if d is b_task and isinstance(d.exception(), WebSocketDisconnect):
                                return
                except WebSocketDisconnect:
                    return
                except Exception as exc:
                    await websocket.send_json(
                        {
                            "type": "daemon_status",
                            "daemon_online": False,
                            "detail": _scrub_error_text(str(exc), env.daemon_token)[:200],
                        }
                    )
                    try:
                        # Wait briefly while still noticing browser disconnects
                        msg = await asyncio.wait_for(websocket.receive_text(), timeout=2.5)
                        if msg == "ping":
                            await websocket.send_json({"type": "pong", "daemon_online": False})
                    except asyncio.TimeoutError:
                        continue
                    except WebSocketDisconnect:
                        return
        except WebSocketDisconnect:
            return

    # ------------------------------------------------------------------
    # Authenticated `/api/ui/*` Console Helper Endpoints
    # ------------------------------------------------------------------

    def _ui_unauthorized() -> JSONResponse:
        return JSONResponse(
            {
                "error": "unauthorized_ui_session",
                "hint": "Run `ghostdesk ui` on host to get one-time URL, or paste bootstrap token; "
                "bootstrap URL token expires in 600s but session cookie lasts 12h.",
            },
            status_code=401,
        )

    @gateway.get("/api/ui/state")
    async def api_ui_state(request: Request) -> Response:
        env = await _require_ui_env(request)
        if env is None:
            return _ui_unauthorized()
        try:
            st = await _daemon_request(env, "GET", "/state", timeout=3.0)
            if "_http_error" in st:
                return JSONResponse(
                    {
                        "daemon_online": False,
                        "control_mode": "standalone",
                        "screen_size": [1920, 1080],
                        "resolution": env.resolution,
                        "error": st.get("error"),
                    }
                )
            return JSONResponse({"daemon_online": True, **st})
        except Exception as exc:
            return JSONResponse(
                {
                    "daemon_online": False,
                    "control_mode": "standalone",
                    "screen_size": [int(x) for x in env.resolution.split("x")],
                    "resolution": env.resolution,
                    "error": _scrub_error_text(str(exc), env.daemon_token),
                }
            )

    @gateway.post("/api/ui/control")
    async def api_ui_control(request: Request) -> Response:
        env = await _require_ui_env(request)
        if env is None:
            return _ui_unauthorized()
        body = await request.json()
        raw_mode = str(body.get("mode") or "standalone").strip()
        mode_aliases = {
            "takeover": "human_takeover",
            "human_takeover": "human_takeover",
            "handback": "ai_auto",
            "ai_auto": "ai_auto",
            "standalone": "standalone",
            "needs_human": "needs_human",
        }
        mode = mode_aliases.get(raw_mode)
        if mode is None:
            return JSONResponse({"error": f"Invalid control mode: {raw_mode!r}"}, status_code=400)

        try:
            res = await _daemon_request(
                env,
                "POST",
                "/control",
                {"mode": mode, "reason": str(body.get("reason") or "")},
                timeout=5.0,
            )
            # Only clear host-side lock/injection state after the daemon
            # actually accepted the mode switch; on failure keep it latched.
            if mode in ("ai_auto", "standalone") and "_http_error" not in res:
                _get_reviewer(env.name).clear_injection_alert()
            return JSONResponse({"ok": "_http_error" not in res, "control_mode": mode, **res})
        except Exception as exc:
            return JSONResponse({"ok": False, "control_mode": mode, "error": _scrub_error_text(str(exc), env.daemon_token)}, status_code=502)

    @gateway.post("/api/ui/chinese_input")
    async def api_ui_chinese_input(request: Request) -> Response:
        env = await _require_ui_env(request)
        if env is None:
            return _ui_unauthorized()
        body = await request.json()
        text = str(body.get("text") or "")
        if not text:
            return JSONResponse({"error": "text is required"}, status_code=400)
        payload = {
            "text": text,
            "submit": bool(body.get("submit", False)),
            "clear_first": bool(body.get("clear_first", False)),
            "strategy": str(body.get("strategy") or "auto"),
            "cadence": str(body.get("cadence") or "normal"),
            "by_human": True,
        }
        try:
            res = await _daemon_request(env, "POST", "/act/type", payload, timeout=20.0)
        except Exception as exc:
            return JSONResponse(
                {
                    "ok": False,
                    "error_code": "daemon_unreachable",
                    "error": _scrub_error_text(str(exc), env.daemon_token),
                },
                status_code=502,
            )
        # R18: a daemon-side refusal (lock period: `ok=False` +
        # `needs_human`, e.g. error_code `desktop_locked`) must NOT be
        # relayed as HTTP 200 -- the frontend clears its input box and
        # toasts success on any 2xx, silently discarding the user's
        # text exactly in the takeover scenario this panel serves.
        # Surface a structured non-2xx failure instead; only an actual
        # injection earns 200.
        if (
            "_http_error" in res
            or res.get("ok") is False
            or res.get("needs_human") is True
            or res.get("status") == "needs_human"
        ):
            needs_human = (
                bool(res.get("needs_human"))
                or res.get("status") == "needs_human"
                or res.get("error_code") in ("needs_human", "desktop_locked")
            )
            error_code = str(
                res.get("error_code") or ("needs_human" if needs_human else "daemon_error")
            )
            reason = _scrub_error_text(
                str(res.get("error") or res.get("reason") or ""), env.daemon_token
            )
            guidance = "接管期间请用 noVNC 键盘直接输入"
            body: dict[str, Any] = {
                **res,
                "ok": False,
                "error_code": error_code,
                "needs_human": needs_human,
                "error": (
                    f"中文输入未注入{': ' + reason if reason else ''}；{guidance}。"
                ),
                "hint": guidance,
            }
            return JSONResponse(
                body, status_code=502 if "_http_error" in res else 409
            )
        return JSONResponse(res, status_code=200)

    @gateway.get("/api/ui/clipboard")
    async def api_ui_clipboard_get(request: Request) -> Response:
        env = await _require_ui_env(request)
        if env is None:
            return _ui_unauthorized()
        try:
            res = await _daemon_request(env, "GET", "/desktop/clipboard", timeout=5.0)
            return JSONResponse(res, status_code=502 if "_http_error" in res else 200)
        except Exception as exc:
            return JSONResponse({"error": _scrub_error_text(str(exc), env.daemon_token)}, status_code=502)

    @gateway.post("/api/ui/clipboard")
    async def api_ui_clipboard_set(request: Request) -> Response:
        env = await _require_ui_env(request)
        if env is None:
            return _ui_unauthorized()
        body = await request.json()
        try:
            res = await _daemon_request(
                env,
                "POST",
                "/desktop/clipboard",
                {"text": str(body.get("text") or "")},
                timeout=5.0,
            )
            return JSONResponse(res, status_code=502 if "_http_error" in res else 200)
        except Exception as exc:
            return JSONResponse({"error": _scrub_error_text(str(exc), env.daemon_token)}, status_code=502)

    @gateway.post("/api/ui/resolution")
    async def api_ui_resolution(request: Request) -> Response:
        env = await _require_ui_env(request)
        if env is None:
            return _ui_unauthorized()
        body = await request.json()
        res_str = str(body.get("resolution") or "").strip()
        if res_str not in VALID_RESOLUTION_PRESETS:
            return JSONResponse(
                {"error": f"Unsupported resolution preset {res_str!r}; expected {VALID_RESOLUTION_PRESETS}"},
                status_code=400,
            )
        env_name = env.name
        try:
            res = await _daemon_request(
                env,
                "POST",
                "/desktop/window_focus",
                {"action": "resolution", "resolution": res_str},
                timeout=10.0,
            )
        except Exception as exc:
            return JSONResponse(
                {
                    "ok": False,
                    "error_code": "daemon_unreachable",
                    "resolution": env.resolution,
                    "error": _scrub_error_text(str(exc), env.daemon_token),
                },
                status_code=502,
            )
        # R18: daemon/gateway failure must never read as success --
        # answer a structured non-2xx `ok:false` (and persist nothing)
        # instead of the old always-200 `ok` echo.
        if "_http_error" in res or res.get("ok") is False:
            error_code = str(
                res.get("error_code")
                or res.get("error")
                or "daemon_error"
            )
            return JSONResponse(
                {
                    **res,
                    "ok": False,
                    "error_code": _scrub_error_text(error_code, env.daemon_token),
                    "resolution": env.resolution,
                },
                status_code=502,
            )
        # Daemon accepted the switch: persist it explicitly. The write
        # runs reload-merge -> set -> save inside `cfg.locked()`, so
        # (a) landing on disk is the intended, documented behaviour
        # (the preset survives a gateway restart) rather than a later
        # unrelated save() accidentally flushing a bare in-memory
        # mutation, (b) a concurrent external edit to the same env /
        # field is reload-merged under the lock instead of being
        # silently overwritten or tearing against the reload that
        # swaps env objects (concurrent writers serialise on lock
        # order; same-field double writes are last-in-lock-wins).
        try:
            cfg = _get_cfg()
            with cfg.locked():
                cfg.reload()
                target = cfg.get_env(env_name)
                if target is None:
                    return JSONResponse(
                        {"ok": False, "error_code": "unknown_env", "resolution": res_str},
                        status_code=409,
                    )
                target.resolution = res_str
                cfg.save()
        except Exception as exc:
            return JSONResponse(
                {
                    "ok": False,
                    "error_code": "config_save_failed",
                    "resolution": res_str,
                    "error": _scrub_error_text(str(exc), env.daemon_token),
                },
                status_code=500,
            )
        return JSONResponse({**res, "ok": True, "resolution": res_str})

    @gateway.post("/api/ui/chrome")
    async def api_ui_chrome(request: Request) -> Response:
        env = await _require_ui_env(request)
        if env is None:
            return _ui_unauthorized()
        body = await request.json() if (await request.body()) else {}
        action = str(body.get("action") or "toggle").strip().lower()
        try:
            if action == "toggle":
                st = await _daemon_request(env, "GET", "/healthz", timeout=3.0)
                action = "stop" if st.get("chrome_running") else "start"
            if action == "stop":
                res = await _daemon_request(env, "POST", "/browser/stop", {}, timeout=10.0)
                return JSONResponse({"action": "stop", **res})

            url = str(body.get("url") or "about:blank").strip()
            rev_dec = await _get_reviewer(env.name).review("browser_open", {"url": url})
            if rev_dec.verdict == "block":
                return JSONResponse({"error": rev_dec.reason}, status_code=403)
            res = await _daemon_request(
                env,
                "POST",
                "/browser/open",
                {
                    "url": url,
                    "new_tab": False,
                    "mode": str(body.get("mode") or "stealth_cdp"),
                    "wait_until": "settled",
                },
                timeout=25.0,
            )
            return JSONResponse({"action": "start", **res})
        except Exception as exc:
            return JSONResponse({"error": _scrub_error_text(str(exc), env.daemon_token)}, status_code=502)

    @gateway.post("/api/ui/terminal")
    async def api_ui_terminal(request: Request) -> Response:
        env = await _require_ui_env(request)
        if env is None:
            return _ui_unauthorized()
        try:
            res = await _daemon_request(
                env,
                "POST",
                "/desktop/app_launch",
                {"command": "foot", "app_type": "wayland", "cwd": "/workspace"},
                timeout=10.0,
            )
            return JSONResponse(res, status_code=502 if "_http_error" in res else 200)
        except Exception as exc:
            return JSONResponse({"error": _scrub_error_text(str(exc), env.daemon_token)}, status_code=502)

    @gateway.post("/api/ui/observe_overlay")
    async def api_ui_observe_overlay(request: Request) -> Response:
        env = await _require_ui_env(request)
        if env is None:
            return _ui_unauthorized()
        body = await request.json() if (await request.body()) else {}
        try:
            res = await _daemon_request(
                env,
                "POST",
                "/observe",
                {
                    "mode": str(body.get("mode") or "auto"),
                    "include_screenshot": False,
                    "som": False,
                    "max_elements": int(body["max_elements"])
                    if body.get("max_elements") is not None
                    else 120,
                },
                timeout=15.0,
            )
            if "_http_error" in res:
                return JSONResponse(res, status_code=502)
            return JSONResponse(
                {
                    "snapshot_id": res.get("snapshot_id"),
                    "mode_used": res.get("mode_used"),
                    "screen_size": res.get("screen_size") or [1920, 1080],
                    "elements": res.get("elements") or [],
                }
            )
        except Exception as exc:
            return JSONResponse({"error": _scrub_error_text(str(exc), env.daemon_token)}, status_code=502)

    @gateway.get("/api/ui/screenshot")
    async def api_ui_screenshot(request: Request) -> Response:
        env = await _require_ui_env(request)
        if env is None:
            return _ui_unauthorized()
        som = request.query_params.get("som", "0") in ("1", "true", "yes")
        fmt = request.query_params.get("format", "png")
        try:
            res = await _daemon_request(
                env,
                "POST",
                "/screenshot",
                {"som": som, "max_width": 1920},
                timeout=15.0,
            )
            if "_http_error" in res:
                return JSONResponse(res, status_code=502)
            if fmt == "json":
                return JSONResponse(res)
            b64 = res.get("image_b64") or res.get("screenshot_b64") or ""
            img_bytes = base64.b64decode(b64)
            return Response(
                content=img_bytes,
                media_type=res.get("mime") or "image/png",
                headers={"Content-Disposition": 'attachment; filename="ghostdesk-screenshot.png"'},
            )
        except Exception as exc:
            return JSONResponse({"error": _scrub_error_text(str(exc), env.daemon_token)}, status_code=502)

    @gateway.get("/api/ui/files")
    async def api_ui_files_get(request: Request) -> Response:
        env = await _require_ui_env(request)
        if env is None:
            return _ui_unauthorized()
        c = _get_cfg()
        download_name = (request.query_params.get("download") or "").strip()
        box = (request.query_params.get("box") or "downloads").strip()
        if box not in ("uploads", "downloads"):
            return JSONResponse({"error": "Invalid box"}, status_code=400)

        if download_name:
            safe_name = Path(download_name).name
            rev = await _get_reviewer(env.name).review(
                "file_stage",
                {"action": "download", "box": box, "filename": safe_name},
            )
            if rev.verdict == "block":
                return JSONResponse({"error": rev.reason}, status_code=403)
            ws_dir = env.workspace_dir or c.workspace_dir
            if ws_dir is not None and (ws_dir / box / safe_name).is_file():
                # `box` is allow-listed above and `safe_name` has no directory
                # components, but a symlink inside the workspace can still
                # point at a host file: only serve the file when the fully
                # resolved path stays inside the resolved workspace dir.
                # The 403 body is deliberately generic (no target path leak).
                target = _resolved_within(ws_dir, ws_dir / box / safe_name)
                if target is None:
                    return JSONResponse({"error": "forbidden"}, status_code=403)
                return FileResponse(
                    target,
                    filename=safe_name,
                    media_type="application/octet-stream",
                )
            try:
                res = await _daemon_request(
                    env,
                    "POST",
                    "/files/stage",
                    {"action": "download", "box": box, "filename": safe_name},
                )
                if "_http_error" in res:
                    return JSONResponse(res, status_code=404)
                raw_bytes = base64.b64decode(res.get("content_b64") or "")
                return Response(
                    content=raw_bytes,
                    media_type="application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
                )
            except Exception as exc:
                return JSONResponse({"error": _scrub_error_text(str(exc), env.daemon_token)}, status_code=502)

        # List both /workspace/uploads and /workspace/downloads
        try:
            up_list = _host_stage_file(env, c, {"action": "list", "box": "uploads"})["files"]
            dl_list = _host_stage_file(env, c, {"action": "list", "box": "downloads"})["files"]
            return JSONResponse({"uploads": up_list, "downloads": dl_list})
        except Exception as exc:
            return JSONResponse({"error": _scrub_error_text(str(exc), env.daemon_token)}, status_code=500)

    @gateway.post("/api/ui/files")
    async def api_ui_files_upload(request: Request) -> Response:
        env = await _require_ui_env(request)
        if env is None:
            return _ui_unauthorized()
        c = _get_cfg()
        body = await request.json()
        filename = Path(str(body.get("filename") or "")).name
        box = str(body.get("box") or "uploads").strip()
        if box not in ("uploads", "downloads"):
            return JSONResponse({"error": "Invalid box"}, status_code=400)
        content_b64 = str(body.get("content_b64") or "")
        if not filename:
            return JSONResponse({"error": "filename is required"}, status_code=400)

        rev = await _get_reviewer(env.name).review(
            "file_stage",
            {"action": "upload", "box": box, "filename": filename},
        )
        if rev.verdict == "block":
            return JSONResponse({"error": rev.reason}, status_code=403)

        try:
            res = _host_stage_file(
                env,
                c,
                {
                    "action": "upload",
                    "box": box,
                    "filename": filename,
                    "content_b64": content_b64,
                },
            )
            return JSONResponse(res)
        except Exception as exc:
            return JSONResponse({"error": _scrub_error_text(str(exc), env.daemon_token)}, status_code=400)

    @gateway.delete("/api/ui/files")
    async def api_ui_files_delete(request: Request) -> Response:
        env = await _require_ui_env(request)
        if env is None:
            return _ui_unauthorized()
        c = _get_cfg()
        filename = Path(str(request.query_params.get("filename") or "")).name
        box = str(request.query_params.get("box") or "uploads").strip()
        if not filename or box not in ("uploads", "downloads"):
            return JSONResponse({"error": "filename and valid box are required"}, status_code=400)
        try:
            res = _host_stage_file(env, c, {"action": "delete", "box": box, "filename": filename})
            return JSONResponse(res)
        except Exception as exc:
            return JSONResponse({"error": _scrub_error_text(str(exc), env.daemon_token)}, status_code=400)

    @gateway.get("/api/ui/traces")
    async def api_ui_traces(request: Request) -> Response:
        env = await _require_ui_env(request)
        if env is None:
            return _ui_unauthorized()
        try:
            res = await _daemon_request(env, "GET", "/traces", timeout=5.0)
            if "_http_error" not in res:
                return JSONResponse(res)
        except Exception:
            pass
        # Fallback: inspect host-mounted workspace/traces directory directly
        ws_dir = env.workspace_dir or _get_cfg().workspace_dir
        recordings: list[str] = []
        if ws_dir is not None and (ws_dir / "traces").is_dir():
            recordings = sorted(p.name for p in (ws_dir / "traces").glob("*.mp4"))
        return JSONResponse({"traces": [], "recordings": recordings, "daemon_online": False})

    @gateway.get("/api/ui/recordings/{name}")
    async def api_ui_recording(name: str, request: Request) -> Response:
        env = await _require_ui_env(request)
        if env is None:
            return _ui_unauthorized()
        safe_name = Path(name).name
        if not safe_name or ".." in safe_name:
            return JSONResponse({"error": "invalid recording name"}, status_code=400)

        ws_dir = env.workspace_dir or _get_cfg().workspace_dir
        if ws_dir is not None:
            local_mp4 = (ws_dir / "traces" / safe_name).resolve()
            if local_mp4.is_file():
                # Same symlink-escape guard as the files endpoint: refuse
                # (generic 403, no daemon fallback) when the resolved
                # recording leaves the workspace.
                if _resolved_within(ws_dir, local_mp4) is None:
                    return JSONResponse({"error": "forbidden"}, status_code=403)
                return FileResponse(local_mp4, media_type="video/mp4", filename=safe_name)

        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.get(
                    f"{env.daemon_base_url}/traces/recording/{safe_name}",
                    headers={"X-GhostDesk-Token": env.daemon_token},
                )
            if resp.status_code != 200:
                return JSONResponse({"error": "recording not found"}, status_code=404)
            return Response(content=resp.content, media_type="video/mp4")
        except Exception as exc:
            return JSONResponse({"error": _scrub_error_text(str(exc), env.daemon_token)}, status_code=502)

    return gateway


def __getattr__(name: str) -> Any:
    """Lazily create the module-level `app` on first access (PEP 562).

    Importing this module must stay side-effect free (no `load_config` /
    `ensure_dirs`), so `ghostdesk --help` and other importers never touch
    host state; server entrypoints either call `create_gateway_app(cfg)`
    directly (the CLI does) or resolve `gateway:app` through uvicorn,
    which triggers this hook exactly once and caches the instance.
    """
    if name == "app":
        app_obj = create_gateway_app()
        globals()["app"] = app_obj
        return app_obj
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


create_app = create_gateway_app
