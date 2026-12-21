"""Health & OAuth 2.1 Discovery / Authorization / Token routes for GhostDesk Gateway."""

from __future__ import annotations

import base64
import hmac
import html
import secrets
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from fastapi import APIRouter, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

router = APIRouter()

# CSRF cookie for the consent form lives next to the endpoint it protects.
_CSRF_COOKIE_PATH = "/oauth/authorize"


@router.get("/healthz")
async def healthz(request: Request) -> dict[str, Any]:
    """Report gateway readiness and active host runtime metadata."""
    c = request.app.state.cfg
    return {
        "ok": True,
        "service": "ghostdesk-gateway",
        "version": "0.1.0",
        "gpu_mode": c.gpu_mode,
        "runtime_driver": c.runtime_driver,
    }


@router.get("/.well-known/oauth-protected-resource")
@router.get("/.well-known/oauth-protected-resource/mcp")
async def oauth_protected_resource(request: Request) -> dict[str, Any]:
    """OAuth 2.0 Protected Resource Metadata (RFC 9728) for `/mcp`."""
    from . import gateway as _gw

    origin = _gw._origin(request)
    return {
        "resource": f"{origin}/mcp",
        "authorization_servers": [origin],
        "scopes_supported": ["mcp"],
        "bearer_methods_supported": ["header"],
    }


@router.get("/.well-known/oauth-authorization-server")
@router.get("/.well-known/openid-configuration")
async def oauth_authorization_server(request: Request) -> dict[str, Any]:
    """OAuth 2.1 Authorization Server Metadata (RFC 8414)."""
    from . import gateway as _gw

    origin = _gw._origin(request)
    return {
        "issuer": origin,
        "token_endpoint": f"{origin}/oauth/token",
        "authorization_endpoint": f"{origin}/oauth/authorize",
        "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
        "response_types_supported": ["code"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["mcp"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
    }


@router.get("/oauth/authorize")
async def oauth_authorize_get(request: Request) -> Response:
    """Render consent prompt for OAuth 2.1 PKCE (`S256`) authorization code requests."""
    from . import gateway as _gw
    from . import oauth as _oauth

    limited = _gw.enforce_rate_limit(request, "oauth_authorize")
    if limited is not None:
        return limited

    q = request.query_params
    client_id = q.get("client_id", "")
    client = _gw.oauth.get_client(request.app.state.cfg, client_id)
    if client is None or q.get("response_type") != "code":
        return JSONResponse({"error": "invalid_request"}, status_code=400)
    redirect_uri = q.get("redirect_uri", "")
    if not redirect_uri:
        return JSONResponse(
            {"error": "invalid_request", "error_description": "redirect_uri required"},
            status_code=400,
        )
    if not _oauth.redirect_uri_allowed(client, redirect_uri):
        return JSONResponse(
            {
                "error": "invalid_request",
                "error_description": "redirect_uri is not registered for this client",
            },
            status_code=400,
        )
    challenge = (q.get("code_challenge") or "").strip()
    method = (q.get("code_challenge_method") or "").strip() or "S256"
    if not challenge:
        return JSONResponse(
            {
                "error": "invalid_request",
                "error_description": "code_challenge is required (PKCE S256)",
            },
            status_code=400,
        )
    if method not in _oauth.PKCE_METHODS:
        return JSONResponse(
            {
                "error": "invalid_request",
                "error_description": "unsupported code_challenge_method (S256 required)",
            },
            status_code=400,
        )

    def esc(val: str | None) -> str:
        return html.escape(val or "", quote=True)

    csrf_token = secrets.token_urlsafe(32)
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
    hidden += f'<input type="hidden" name="csrf_token" value="{esc(csrf_token)}">'
    label_note = f" ({esc(client.get('label'))})" if client.get("label") else ""
    allowed_envs = [str(name) for name in (client.get("allowed_envs") or [])]
    if _oauth.ALL_ENVS in allowed_envs:
        envs_note = "全部环境 (*)"
    elif allowed_envs:
        envs_note = "、".join(esc(name) for name in allowed_envs)
    else:
        envs_note = "无（未授权任何环境）"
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
    <p>客户端 <b>{esc(client_id)}</b>{label_note} 请求访问隔离桌面环境 <b>{envs_note}</b>（浏览器与桌面感知、拟人键鼠交互、工作区文件桥接）。</p>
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
    response = HTMLResponse(body)
    response.set_cookie(
        key=_oauth.OAUTH_CSRF_COOKIE,
        value=csrf_token,
        httponly=True,
        samesite="strict",
        secure=_gw._is_https(request),
        path=_CSRF_COOKIE_PATH,
        max_age=_oauth.CODE_TTL,
    )
    return response


@router.post("/oauth/authorize")
async def oauth_authorize_post(request: Request) -> Response:
    """Handle OAuth 2.1 authorization decision and redirect with code or error."""
    from . import gateway as _gw
    from . import oauth as _oauth

    limited = _gw.enforce_rate_limit(request, "oauth_authorize")
    if limited is not None:
        return limited

    raw = (await request.body()).decode("utf-8", "replace")
    form = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

    # CSRF first: the consent form is a state-changing POST reachable from the
    # public internet through the Tunnel, so a mismatched double-submit token
    # must never reach client/redirect handling.
    cookie_csrf = (request.cookies.get(_oauth.OAUTH_CSRF_COOKIE) or "").strip()
    form_csrf = (form.get("csrf_token") or "").strip()
    if (request.headers.get("content-type") or "").lower().startswith(
        "application/x-www-form-urlencoded"
    ) and form_csrf:
        csrf_ok = bool(cookie_csrf) and hmac.compare_digest(cookie_csrf, form_csrf)
    else:
        csrf_ok = False
    if not csrf_ok:
        return JSONResponse(
            {
                "error": "invalid_request",
                "error_description": "missing or invalid CSRF token",
            },
            status_code=403,
        )

    redirect_uri = form.get("redirect_uri", "")
    if not redirect_uri:
        return JSONResponse({"error": "invalid_request"}, status_code=400)

    c = request.app.state.cfg
    client_id = form.get("client_id", "")
    client = _gw.oauth.get_client(c, client_id)
    if client is None:
        return JSONResponse({"error": "invalid_client"}, status_code=400)

    # Validate the redirect target BEFORE building any redirect response so a
    # tampered form can never bounce the browser (or an error) off-origin.
    if not _oauth.redirect_uri_allowed(client, redirect_uri):
        return JSONResponse(
            {
                "error": "invalid_request",
                "error_description": "redirect_uri is not registered for this client",
            },
            status_code=400,
        )

    def redirect_with(params: dict[str, str]) -> Response:
        parsed = urlparse(redirect_uri)
        query = dict(parse_qs(parsed.query))
        query.update({k: [v] for k, v in params.items() if v != ""})
        target = urlunparse(parsed._replace(query=urlencode(query, doseq=True)))
        response = RedirectResponse(target, status_code=302)
        response.delete_cookie(_oauth.OAUTH_CSRF_COOKIE, path=_CSRF_COOKIE_PATH)
        return response

    if form.get("approve") != "1":
        return redirect_with({"error": "access_denied", "state": form.get("state", "")})

    method = (form.get("code_challenge_method") or "").strip() or "S256"
    try:
        code = _gw.oauth.create_code(
            c,
            client,
            redirect_uri,
            form.get("code_challenge", ""),
            method,
        )
    except ValueError as exc:
        return JSONResponse(
            {"error": "invalid_request", "error_description": str(exc)}, status_code=400
        )
    return redirect_with({"code": code, "state": form.get("state", "")})


@router.post("/oauth/token")
async def oauth_token(request: Request) -> Response:
    """Exchange client credentials, auth codes, or refresh tokens for Bearer tokens."""
    from . import gateway as _gw
    from . import oauth as _oauth

    limited = _gw.enforce_rate_limit(request, "oauth_token")
    if limited is not None:
        return limited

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

    c = request.app.state.cfg
    client = _gw.oauth.verify_client(c, client_id, client_secret)
    if client is None:
        # Stricter bucket for credential guessing: 10 failed attempts/minute/IP.
        failed_limited = _gw.enforce_rate_limit(request, "oauth_token_failed")
        if failed_limited is not None:
            return failed_limited
        return JSONResponse(
            {"error": "invalid_client"},
            status_code=401,
            headers={"WWW-Authenticate": 'Basic realm="ghostdesk-oauth"'},
        )

    refresh_token = ""
    if grant == "authorization_code":
        requested_redirect = str(form.get("redirect_uri") or "")
        if not _oauth.redirect_uri_allowed(client, requested_redirect):
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        consumed = _gw.oauth.consume_code(
            c,
            str(form.get("code") or ""),
            client_id,
            requested_redirect,
            str(form.get("code_verifier") or ""),
        )
        if consumed is None:
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        refresh_token = _gw.oauth.issue_refresh(c, client_id, str(client.get("env") or ""))
    elif grant == "refresh_token":
        rotated = _gw.oauth.rotate_refresh(c, str(form.get("refresh_token") or ""), client_id)
        if rotated is None:
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        refresh_token = rotated["refresh_token"]

    access_token, ttl = _gw.oauth.issue_token(c, client)
    out: dict[str, Any] = {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": ttl,
        "scope": "mcp",
    }
    if refresh_token:
        out["refresh_token"] = refresh_token
    return JSONResponse(out, headers={"Cache-Control": "no-store"})
