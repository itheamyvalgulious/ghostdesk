"""Authenticated REST API (`/api/v1/*`) for GhostDesk Gateway.

Scope of this module
--------------------
A full HTTPS/HTTP REST surface whose functionality is at least equivalent to
the Streamable HTTP MCP endpoint (`/mcp`), authenticated either by an Ed25519
request signature (`ghostdesk.host.api_keys`) or by an OAuth 2.1 Bearer
access token.

Two route families:

* **MCP parity** — `GET /api/v1/tools` and `POST /api/v1/tools/{tool_name}`
  expose every one of the 44 MCP tools generically, plus semantic thin
  wrappers (`/envs`, `/observe`, `/screenshot`, `/browser/*`, `/act/*`, …)
  that are nothing more than sugar over the *same* `_dispatch_request`
  helper — zero duplicated dispatch logic.
* **Beyond MCP** — the Web Desktop Console proxies (`/envs/{env}/state`,
  `/envs/{env}/resolution`, `/envs/{env}/traces`,
  `/envs/{env}/recordings/{name}`) behind the same Ed25519/Bearer auth and
  the same `allowed_envs` check.

Security invariants (deliberately identical to `/mcp`)
-----------------------------------------------------
* Every operational call funnels through
  `ghostdesk.host.mcp_tools.dispatch_mcp_tool`, so `SafetyReviewer`,
  `NetworkGuard`, `env_lock` governance, `allowed_envs` enforcement and the
  daemon's 503/504 semantics are preserved byte-for-byte.
* `allowed_envs` is resolved by the *same* code path the MCP gateway uses
  (`oauth.client_allowed_envs`), which also resolves Ed25519 key ids from
  `ApiKeyStore` — so a signature-authenticated caller can never reach an
  environment outside its key's allow-list.
* The direct daemon proxies (state/resolution/traces/recordings) are the one
  place that bypasses `dispatch_mcp_tool`, so they re-check
  `allowed_envs` locally before touching the daemon.
* Error text is scrubbed with `_scrub_token_text` before it can echo a
  `lock_token` / `daemon_token` back to the caller.
"""

from __future__ import annotations

import asyncio
import base64
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Request, Response
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
import httpx

from ..text_sanitize import resolved_within
from . import oauth
from .api_keys import has_ed25519_headers, verify_ed25519_request
from .config import GhostDeskConfig, SandboxEnvConfig
from .mcp_format import _scrub_token_text
from .mcp_schemas import TOOLS
from .mcp_tools import _daemon_request, dispatch_mcp_tool

router = APIRouter(prefix="/api/v1", tags=["api-v1"])

#: Known tool names (the generic `/tools/{tool_name}` surface).
KNOWN_TOOLS: frozenset[str] = frozenset(str(t["name"]) for t in TOOLS)

#: Headers carrying a `lock_token` (`GhostDeskClient` sends the first one).
LOCK_TOKEN_HEADERS: tuple[str, ...] = ("X-Lock-Token", "X-GhostDesk-Lock-Token")

#: Actions exposed by `POST /api/v1/act/{action}` -> MCP tool name.
ACTION_TOOLS: dict[str, str] = {
    "click": "click",
    "type": "type",
    "press": "press",
    "scroll": "scroll",
    "scroll_to": "scroll_to",
    "drag": "drag",
    "hover": "hover",
    "mouse_down": "mouse_down",
    "mouse_move": "mouse_move",
    "mouse_up": "mouse_up",
    "batch": "batch_actions",
    "ui_action": "ui_action",
}

#: Tools whose image content block may be returned as raw bytes
#: (`Accept: image/png` / `?format=png`).
IMAGE_TOOLS: frozenset[str] = frozenset({"screenshot", "crop_zoom"})

#: MCP `error` code -> HTTP status (checked before the generic fallbacks).
ERROR_STATUS: dict[str, int] = {
    "env_offline": 503,
    "action_timeout": 504,
    "env_locked": 409,
    "env_disabled": 409,
    # Credential / governance refusals.
    "lock_token_required": 403,
    "invalid_lock_token": 403,
    "lock_not_owned": 403,
    "env_not_locked": 403,
    "env_access_denied": 403,
    "env_not_allowed": 403,
    "env_forbidden": 403,
    "profile_forbidden": 403,
    "blocked": 403,
    "safety_blocked": 403,
    "cannot_delete_protected_env": 403,
    # Unknown resource.
    "unknown_tool": 404,
    "env_not_found": 404,
    "unknown_env": 404,
    # Server-side config failure.
    "config_reload_failed": 500,
}

# ----------------------------------------------------------------------
# AI onboarding guide (`/guide`, `/llms.txt`)
# ----------------------------------------------------------------------

#: Repository-root-relative location of the single-source-of-truth guide.
AI_GUIDE_PATH = Path(__file__).resolve().parents[3] / "docs" / "API_V1_AI_GUIDE.md"

#: Minimal graceful fallback when the docs file is missing (e.g. a slim
#: wheel install without `docs/`): enough to bootstrap a client and find
#: `/api/v1/tools`.
_GUIDE_FALLBACK = """# GhostDesk `/api/v1` — AI Agent Onboarding Guide

The full guide (`docs/API_V1_AI_GUIDE.md`) is not installed on this gateway.
The API is still fully usable:

1. `GET /api/v1/tools` (authenticated) returns the JSON schema of all 44 tools.
2. Every request is signed with Ed25519 and these headers:
   `X-Client-Id`, `X-Timestamp` (unix seconds), `X-Nonce` (32 lowercase hex),
   `X-Sig` (standard base64 of the 64-byte signature).
3. The canonical string is six UTF-8 lines joined by `\\n`:
   `METHOD`, `PATH` (no query), `QUERY` (exact encoded query, `""` if none),
   `TIMESTAMP`, `NONCE`, `BODY_SHA256` (lowercase hex SHA-256 of the raw body).
   The empty-body digest is
   `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.
4. Acquire an exclusive `lock_token` with
   `POST /api/v1/envs/{env}/select` (`agent_name`, `purpose`) and pass it as
   the `X-Lock-Token` header on perception/action calls.
5. Large files: use the `/files/*` routes with `X-Content-SHA256`
   (`<64 hex>` or `UNSIGNED-PAYLOAD`); never `file_stage` above 128 MiB.
6. `503 env_offline`: re-`select` with your `lock_token` and
   `start_if_down=true`, then retry once. `504 action_timeout`: `observe` or
   `screenshot` first, do not restart the environment.
"""

_GUIDE_CACHE: dict[str, Any] = {"key": None, "text": ""}


def _guide_text() -> str:
    """Read the guide from disk, cached by `(mtime_ns, size)`."""
    path = AI_GUIDE_PATH
    cached = str(_GUIDE_CACHE.get("text") or "")
    try:
        stat = path.stat()
        key: tuple[str, int, int] | None = (str(path), int(stat.st_mtime_ns), int(stat.st_size))
    except OSError:
        return cached or _GUIDE_FALLBACK
    if _GUIDE_CACHE.get("key") != key:
        try:
            _GUIDE_CACHE["text"] = path.read_text(encoding="utf-8")
            _GUIDE_CACHE["key"] = key
        except OSError:
            return cached or _GUIDE_FALLBACK
    return str(_GUIDE_CACHE.get("text") or _GUIDE_FALLBACK)



# ----------------------------------------------------------------------
# Caller identity
# ----------------------------------------------------------------------


@dataclass(frozen=True)
class ApiCaller:
    """Verified caller identity shared by both auth schemes."""

    client_id: str
    allowed_envs: list[str] = field(default_factory=lambda: [oauth.ALL_ENVS])
    auth: str = "bearer"
    #: Environment bound to the OAuth token (`""` for Ed25519 keys / global clients).
    env: str = ""

    def may_access_env(self, env_name: str) -> bool:
        """Same rule as `oauth.client_can_access_env` / `api_keys.key_can_access_env`."""
        return oauth.ALL_ENVS in self.allowed_envs or str(env_name or "") in self.allowed_envs


def _unauthorized() -> JSONResponse:
    return JSONResponse({"error": "unauthorized"}, status_code=401)


def _normalize_allowed_envs(allowed: list[str] | None) -> list[str]:
    """`None` (stdio-style unrestricted) -> `["*"]`; keep explicit lists as-is."""
    if allowed is None:
        return [oauth.ALL_ENVS]
    cleaned = [str(item).strip() for item in allowed if str(item).strip()]
    return cleaned or []


def _bearer_token(request: Request) -> str:
    auth = request.headers.get("Authorization", "")
    return auth[7:].strip() if auth.lower().startswith("bearer ") else ""


async def _authenticate(request: Request) -> tuple[ApiCaller | None, JSONResponse | None]:
    """Resolve the caller from Ed25519 headers or an OAuth Bearer token.

    Ed25519 wins when any signing header is present (a half-signed request is a
    rejected request, never a silent downgrade to Bearer). The body is read
    once here and cached by Starlette, so route handlers can re-read it.

    `verify_ed25519_request` runs inline: it is one Ed25519 verify plus one
    sqlite nonce insert (sub-millisecond), and keeping it synchronous makes
    replay rejection deterministic per request.
    """
    cfg: GhostDeskConfig = request.app.state.cfg
    body_bytes = await request.body()

    if has_ed25519_headers(request):
        result = verify_ed25519_request(
            request,
            cfg.state_dir,
            body_bytes=body_bytes,
            allow_streaming_hash=False,
        )
        if not result.ok or result.key is None:
            return None, _unauthorized()
        return (
            ApiCaller(
                client_id=str(result.key.id),
                allowed_envs=_normalize_allowed_envs(result.key.allowed_envs),
                auth="ed25519",
                env="",
            ),
            None,
        )

    token = _bearer_token(request)
    if token:
        # `oauth.verify_token` already rejects `gdf_` transfer tokens.
        info = oauth.verify_token(cfg, token)
        if info is None:
            return None, _unauthorized()
        client_id = str(info["client_id"])
        return (
            ApiCaller(
                client_id=client_id,
                allowed_envs=_normalize_allowed_envs(oauth.client_allowed_envs(cfg, client_id)),
                auth="bearer",
                env=str(info.get("env") or ""),
            ),
            None,
        )

    return None, _unauthorized()


# ----------------------------------------------------------------------
# Discovery & self-check (guide / llms.txt / whoami)
# ----------------------------------------------------------------------


@router.get("/guide", include_in_schema=False)
async def ai_guide() -> Response:
    """Serve the AI onboarding guide (unauthenticated, markdown)."""
    return PlainTextResponse(
        _guide_text(), media_type="text/markdown; charset=utf-8"
    )


@router.get("/llms.txt", include_in_schema=False)
async def llms_txt() -> Response:
    """`llms.txt` alias of `/guide` (unauthenticated, markdown)."""
    return PlainTextResponse(
        _guide_text(), media_type="text/markdown; charset=utf-8"
    )


@router.get("/whoami")
async def whoami(request: Request) -> Response:
    """Authenticated self-test: echo the verified caller identity."""
    caller, err = await _authenticate(request)
    if caller is None:
        assert err is not None
        return err
    return JSONResponse(
        {
            "ok": True,
            "client_id": caller.client_id,
            "auth_type": "ed25519" if caller.auth == "ed25519" else "oauth_bearer",
            "allowed_envs": list(caller.allowed_envs),
            "tool_count": len(TOOLS),
            "endpoints": {
                "guide": "/api/v1/guide",
                "llms_txt": "/api/v1/llms.txt",
                "whoami": "/api/v1/whoami",
                "tools": "/api/v1/tools",
                "envs": "/api/v1/envs",
                "files": "/files",
            },
        }
    )



# ----------------------------------------------------------------------
# Request body / lock_token plumbing
# ----------------------------------------------------------------------


async def _read_json_body(request: Request) -> tuple[dict[str, Any], JSONResponse | None]:
    """Parse an optional JSON-object body (`{}` when absent)."""
    raw = await request.body()
    if not raw.strip():
        return {}, None
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        return {}, JSONResponse({"error": "invalid_json"}, status_code=400)
    if parsed is None:
        return {}, None
    if not isinstance(parsed, dict):
        return {}, JSONResponse(
            {"error": "invalid_body", "detail": "JSON object body required"}, status_code=400
        )
    return parsed, None


def _extract_lock_token(request: Request, arguments: dict[str, Any]) -> str:
    """Body `lock_token` first (explicit value wins), then headers, then query."""
    candidates: list[Any] = [arguments.get("lock_token")]
    for header in LOCK_TOKEN_HEADERS:
        candidates.append(request.headers.get(header))
    candidates.append(request.query_params.get("lock_token"))
    for candidate in candidates:
        text = str(candidate if candidate is not None else "").strip()
        if text:
            return text
    return ""


def _resolve_base_env(cfg: GhostDeskConfig, caller: ApiCaller, arguments: dict[str, Any]) -> str:
    """Best-effort "current env" for reviewer selection / env-agnostic tools.

    Mirrors `routes_mcp.mcp_post`: an explicit `env` argument wins, then the
    token's bound env, then `cfg.default_env`; a restricted caller that would
    otherwise target a denied env falls back to one of its allowed envs so an
    operational call never silently aims at a forbidden environment.
    """
    explicit = str(arguments.get("env") or "").strip()
    name = explicit or str(caller.env or "").strip() or str(cfg.default_env or "")
    if not caller.may_access_env(name):
        name = next(
            (item for item in caller.allowed_envs if cfg.get_env(item) is not None),
            name,
        )
    return name


# ----------------------------------------------------------------------
# MCP result -> REST response
# ----------------------------------------------------------------------


def _wants_image(request: Request) -> bool:
    fmt = str(request.query_params.get("format") or "").strip().lower()
    if fmt in ("png", "image", "image/png"):
        return True
    accept = str(request.headers.get("accept") or "").strip().lower()
    return "image/png" in accept or accept.startswith("image/")


def _payload_from_text(text_parts: list[str]) -> dict[str, Any]:
    """Parse the single JSON text block into a dict; plain text -> `{"text": ...}`."""
    joined = "\n".join(part for part in text_parts if part)
    if not joined:
        return {}
    try:
        parsed = json.loads(joined)
    except (TypeError, ValueError):
        return {"text": joined}
    if isinstance(parsed, dict):
        return parsed
    return {"text": joined, "data": parsed}


def _status_for_error(payload: dict[str, Any]) -> int:
    """Map an MCP error payload onto an HTTP status code."""
    http_error = payload.get("_http_error")
    if isinstance(http_error, int) and http_error in (503, 504):
        return http_error
    # `SafetyReviewer` blocks render `{"status": "blocked", "error": <reason text>}`
    # with a free-text reason, so the status flag is the stable signal.
    if str(payload.get("status") or "").strip().lower() == "blocked":
        return 403
    raw_code = str(payload.get("error_code") or payload.get("error") or "").strip()
    code = raw_code.lower().replace(" ", "_")
    if code in ERROR_STATUS:
        return ERROR_STATUS[code]
    text = raw_code.lower()
    if "unknown environment" in text or "unknown_tool" in text:
        return 404
    if "not found" in text or "not_found" in text:
        return 404
    if "lock" in text:
        return 403
    if "forbidden" in text or "not allowed" in text:
        return 403
    return 400


def _rest_response(request: Request, result: dict[str, Any], *, allow_image: bool) -> Response:
    """Unwrap an MCP `{"content": [...], "isError": bool}` result into REST output."""
    is_error = bool(result.get("isError"))
    blocks = result.get("content") or []
    text_parts: list[str] = []
    images: list[dict[str, Any]] = []
    for block in blocks if isinstance(blocks, list) else []:
        if not isinstance(block, dict):
            continue
        if block.get("type") == "image" and block.get("data"):
            images.append(block)
        elif isinstance(block.get("text"), str):
            text_parts.append(block["text"])

    payload = _payload_from_text(text_parts)
    if images:
        mime = str(images[0].get("mimeType") or "image/png")
        payload["image_base64"] = images[0]["data"]
        payload["mime_type"] = mime
        if len(images) > 1:
            payload["images"] = [
                {"image_base64": img["data"], "mime_type": str(img.get("mimeType") or "image/png")}
                for img in images
            ]

    if allow_image and not is_error and images and _wants_image(request):
        try:
            raw = base64.b64decode(str(images[0]["data"]))
        except (ValueError, TypeError):
            raw = None
        if raw is not None:
            mime = str(images[0].get("mimeType") or "image/png")
            headers = {"X-Mime-Type": mime, "Cache-Control": "no-store"}
            return Response(content=raw, media_type=mime, headers=headers)

    status = 200 if not is_error else _status_for_error(payload)
    return JSONResponse(payload, status_code=status)


# ----------------------------------------------------------------------
# Core dispatcher (single funnel, shared by every tool route)
# ----------------------------------------------------------------------


async def _dispatch_request(
    request: Request,
    tool_name: str,
    *,
    inject: dict[str, Any] | None = None,
) -> Response:
    """Authenticate, merge arguments, dispatch through `dispatch_mcp_tool`, unwrap."""
    from . import gateway as _gw  # lazy: gateway imports this module at startup

    caller, err = await _authenticate(request)
    if caller is None:
        assert err is not None
        return err

    arguments, err = await _read_json_body(request)
    if err is not None:
        return err
    if inject:
        # Path-derived values are authoritative over the JSON body.
        arguments.update({k: v for k, v in inject.items() if v is not None})

    lock_token = _extract_lock_token(request, arguments)
    if lock_token:
        arguments["lock_token"] = lock_token
    else:
        arguments.pop("lock_token", None)

    cfg: GhostDeskConfig = request.app.state.cfg
    env_name = _resolve_base_env(cfg, caller, arguments)
    reviewer = _gw._get_reviewer(request.app, env_name)
    daemon_client = getattr(request.app.state, "daemon_client", None)

    try:
        result = await dispatch_mcp_tool(
            cfg,
            env_name=env_name,
            tool_name=tool_name,
            arguments=arguments,
            reviewer=reviewer,
            daemon_client=daemon_client,
            client_id=caller.client_id,
            reviewer_for_env=lambda name: _gw._get_reviewer(request.app, name),
        )
    except Exception as exc:  # never echo an exception rendering secrets
        return JSONResponse(
            {"error": "internal_error", "detail": _scrub_token_text(str(exc))[:500]},
            status_code=500,
        )

    if tool_name in ("env_create", "env_select", "env_delete"):
        _gw._sync_reviewers_after_reload(request.app, cfg)
    if tool_name == "env_delete":
        _gw._evict_reviewer_on_env_delete(
            request.app,
            {"method": "tools/call", "params": {"name": tool_name, "arguments": arguments}},
            {"result": result},
        )

    return _rest_response(request, result, allow_image=tool_name in IMAGE_TOOLS)


# ----------------------------------------------------------------------
# Generic MCP-parity surface
# ----------------------------------------------------------------------


@router.get("/tools")
async def list_tools(request: Request) -> Response:
    """List every MCP tool definition (same `TOOLS` served over JSON-RPC)."""
    _caller, err = await _authenticate(request)
    if _caller is None:
        assert err is not None
        return err
    return JSONResponse({"count": len(TOOLS), "tools": TOOLS})


@router.post("/tools/{tool_name}")
async def call_tool(tool_name: str, request: Request) -> Response:
    """Dispatch any MCP tool by name (`POST /api/v1/tools/observe`, ...)."""
    if tool_name not in KNOWN_TOOLS:
        return JSONResponse({"error": "unknown_tool", "tool": tool_name}, status_code=404)
    return await _dispatch_request(request, tool_name)


# ----------------------------------------------------------------------
# Environments
# ----------------------------------------------------------------------


@router.get("/envs")
async def list_envs(request: Request) -> Response:
    return await _dispatch_request(request, "env_list")


@router.post("/envs")
async def create_env(request: Request) -> Response:
    return await _dispatch_request(request, "env_create")


@router.post("/envs/{env}/select")
async def select_env(env: str, request: Request) -> Response:
    return await _dispatch_request(request, "env_select", inject={"env": env})


@router.post("/envs/{env}/unlock")
async def unlock_env(env: str, request: Request) -> Response:
    return await _dispatch_request(request, "env_unlock", inject={"env": env})


@router.post("/envs/{env}/stop")
async def stop_env(env: str, request: Request) -> Response:
    return await _dispatch_request(request, "env_stop", inject={"env": env})


@router.delete("/envs/{env}")
async def delete_env(env: str, request: Request) -> Response:
    """Delete an env; `confirm` comes from `?confirm=` or the JSON body."""
    confirm = str(request.query_params.get("confirm") or "").strip()
    inject: dict[str, Any] = {"env": env}
    if confirm:
        inject["confirm"] = confirm
    return await _dispatch_request(request, "env_delete", inject=inject)


# ----------------------------------------------------------------------
# Perception
# ----------------------------------------------------------------------


@router.post("/observe")
async def observe(request: Request) -> Response:
    return await _dispatch_request(request, "observe")


@router.post("/ui/find")
async def ui_find(request: Request) -> Response:
    return await _dispatch_request(request, "ui_find")


@router.post("/screenshot")
async def screenshot(request: Request) -> Response:
    return await _dispatch_request(request, "screenshot")


@router.post("/crop-zoom")
async def crop_zoom(request: Request) -> Response:
    return await _dispatch_request(request, "crop_zoom")


# ----------------------------------------------------------------------
# Actions
# ----------------------------------------------------------------------


@router.post("/act/{action}")
async def act(action: str, request: Request) -> Response:
    """`/act/click`, `/act/type`, `/act/batch` (-> `batch_actions`), …"""
    tool_name = ACTION_TOOLS.get(str(action or "").strip().lower())
    if tool_name is None:
        return JSONResponse(
            {
                "error": "unknown_action",
                "action": action,
                "allowed": sorted(ACTION_TOOLS),
            },
            status_code=404,
        )
    return await _dispatch_request(request, tool_name)


# ----------------------------------------------------------------------
# Browser
# ----------------------------------------------------------------------


@router.post("/browser/open")
async def browser_open(request: Request) -> Response:
    return await _dispatch_request(request, "browser_open")


@router.get("/browser/tabs")
async def browser_tabs(request: Request) -> Response:
    return await _dispatch_request(request, "browser_tabs")


@router.post("/browser/switch_tab")
async def browser_switch_tab(request: Request) -> Response:
    return await _dispatch_request(request, "browser_switch_tab")


@router.post("/browser/nav")
async def browser_nav(request: Request) -> Response:
    return await _dispatch_request(request, "browser_nav")


@router.post("/browser/wait")
async def browser_wait(request: Request) -> Response:
    return await _dispatch_request(request, "browser_wait")


@router.get("/browser/downloads")
async def browser_downloads_get(request: Request) -> Response:
    return await _dispatch_request(request, "browser_downloads")


@router.post("/browser/downloads")
async def browser_downloads_post(request: Request) -> Response:
    return await _dispatch_request(request, "browser_downloads")


@router.post("/browser/eval")
async def browser_eval(request: Request) -> Response:
    return await _dispatch_request(request, "browser_eval")


# ----------------------------------------------------------------------
# Desktop / Terminal / Clipboard
# ----------------------------------------------------------------------


@router.get("/windows")
async def window_list(request: Request) -> Response:
    return await _dispatch_request(request, "window_list")


@router.post("/windows/focus")
async def window_focus(request: Request) -> Response:
    return await _dispatch_request(request, "window_focus")


@router.post("/apps/launch")
async def app_launch(request: Request) -> Response:
    return await _dispatch_request(request, "app_launch")


@router.post("/terminal/exec")
async def terminal_exec(request: Request) -> Response:
    return await _dispatch_request(request, "terminal_exec")


@router.get("/clipboard")
async def clipboard_get(request: Request) -> Response:
    return await _dispatch_request(request, "clipboard_get")


@router.post("/clipboard")
async def clipboard_set(request: Request) -> Response:
    return await _dispatch_request(request, "clipboard_set")


# ----------------------------------------------------------------------
# Credentials / Profiles / Snapshots / HITL / File tokens
# ----------------------------------------------------------------------


@router.get("/credentials")
async def credential_list(request: Request) -> Response:
    return await _dispatch_request(request, "credential_list")


@router.post("/credentials/save")
async def credential_save(request: Request) -> Response:
    return await _dispatch_request(request, "credential_save")


@router.post("/credentials/apply")
async def credential_apply(request: Request) -> Response:
    return await _dispatch_request(request, "credential_apply")


@router.post("/credentials/manage")
async def credential_manage(request: Request) -> Response:
    return await _dispatch_request(request, "credential_manage")


@router.get("/profiles")
async def profile_list(request: Request) -> Response:
    return await _dispatch_request(request, "profile_list")


@router.post("/snapshots")
async def session_snapshot(request: Request) -> Response:
    return await _dispatch_request(request, "session_snapshot")


@router.post("/request-human")
async def request_human(request: Request) -> Response:
    return await _dispatch_request(request, "request_human")


@router.post("/files/token")
async def file_transfer_token(request: Request) -> Response:
    return await _dispatch_request(request, "file_transfer_token")


# ----------------------------------------------------------------------
# Beyond MCP: Web Desktop Console parity (direct daemon proxies)
# ----------------------------------------------------------------------


def _env_meta(env: SandboxEnvConfig, caller: ApiCaller) -> dict[str, Any]:
    return {
        "env": env.name,
        "profile": env.profile,
        "gpu_mode": env.gpu_mode,
        "daemon_port": env.daemon_port,
        "vnc_port": env.vnc_port,
        "allowed_envs": list(caller.allowed_envs),
    }


def _resolve_authorized_env(
    request: Request, caller: ApiCaller
) -> tuple[SandboxEnvConfig | None, JSONResponse | None]:
    """Existence (404) + `allowed_envs` (403) gate for the direct proxies."""
    cfg: GhostDeskConfig = request.app.state.cfg
    env_name = str(request.path_params.get("env") or "").strip()
    env = cfg.get_env(env_name)
    if env is None or not env.enabled:
        return None, JSONResponse({"error": "env_not_found", "env": env_name}, status_code=404)
    if not caller.may_access_env(env_name):
        return None, JSONResponse(
            {
                "error": "env_access_denied",
                "env": env_name,
                "allowed_envs": list(caller.allowed_envs),
            },
            status_code=403,
        )
    return env, None


@router.get("/envs/{env}/state")
async def env_state(request: Request) -> Response:
    """Proxy the daemon's `GET /state` (WebUI `/api/ui/state` parity)."""
    caller, err = await _authenticate(request)
    if caller is None:
        assert err is not None
        return err
    env, err = _resolve_authorized_env(request, caller)
    if env is None:
        assert isinstance(err, JSONResponse)
        return err
    meta = _env_meta(env, caller)
    daemon_client = getattr(request.app.state, "daemon_client", None)
    try:
        state = await _daemon_request(env, "GET", "/state", timeout=3.0, client=daemon_client)
    except Exception as exc:
        return JSONResponse(
            {
                **meta,
                "daemon_online": False,
                "control_mode": "standalone",
                "resolution": env.resolution,
                "error": _scrub_token_text(str(exc), env.daemon_token),
            },
            status_code=502,
        )
    if "_http_error" in state:
        return JSONResponse(
            {
                **meta,
                "daemon_online": False,
                "control_mode": "standalone",
                "resolution": env.resolution,
                "error": _scrub_token_text(str(state.get("error") or "env_offline")),
            }
        )
    return JSONResponse({"daemon_online": True, **state, **meta})


@router.post("/envs/{env}/resolution")
async def env_resolution(request: Request) -> Response:
    """Resize the sway output via daemon `/ui/resolution` and persist the preset."""
    from . import gateway as _gw

    caller, err = await _authenticate(request)
    if caller is None:
        assert err is not None
        return err
    env, err = _resolve_authorized_env(request, caller)
    if env is None:
        assert isinstance(err, JSONResponse)
        return err

    body, body_err = await _read_json_body(request)
    if body_err is not None:
        return body_err
    res_str = str(body.get("resolution") or "").strip()
    if res_str not in _gw.VALID_RESOLUTION_PRESETS:
        return JSONResponse(
            {
                "error": "unsupported_resolution",
                "resolution": res_str,
                "allowed": list(_gw.VALID_RESOLUTION_PRESETS),
            },
            status_code=400,
        )
    width_s, height_s = res_str.split("x", 1)
    env_name = env.name
    daemon_client = getattr(request.app.state, "daemon_client", None)
    try:
        res = await _daemon_request(
            env,
            "POST",
            "/ui/resolution",
            {"width": int(width_s), "height": int(height_s)},
            timeout=10.0,
            client=daemon_client,
        )
    except Exception as exc:
        return JSONResponse(
            {
                "error": "daemon_unreachable",
                "resolution": env.resolution,
                "detail": _scrub_token_text(str(exc), env.daemon_token),
            },
            status_code=502,
        )

    if "_http_error" in res or res.get("ok") is False:
        return JSONResponse(
            {
                **res,
                "ok": False,
                "error_code": _scrub_token_text(
                    str(res.get("error_code") or res.get("error") or "daemon_error"),
                    env.daemon_token,
                ),
                "resolution": env.resolution,
            },
            status_code=502 if "_http_error" in res else 409,
        )

    cfg: GhostDeskConfig = request.app.state.cfg

    def _persist() -> bool:
        with cfg.locked():
            cfg.reload()
            target = cfg.get_env(env_name)
            if target is None:
                return False
            target.resolution = res_str
            cfg.save()
        return True

    try:
        persisted = await asyncio.to_thread(_persist)
    except Exception as exc:
        return JSONResponse(
            {
                "error": "config_save_failed",
                "error_code": "config_save_failed",
                "resolution": res_str,
                "detail": _scrub_token_text(str(exc), env.daemon_token),
            },
            status_code=500,
        )
    if not persisted:
        return JSONResponse({"error": "unknown_env", "env": env_name}, status_code=409)
    _gw._sync_reviewers_after_reload(request.app, cfg)
    return JSONResponse({**res, "ok": True, "resolution": res_str})


@router.get("/envs/{env}/traces")
async def env_traces(request: Request) -> Response:
    """Proxy daemon trace metadata + recordings list (WebUI `/api/ui/traces` parity)."""
    caller, err = await _authenticate(request)
    if caller is None:
        assert err is not None
        return err
    env, err = _resolve_authorized_env(request, caller)
    if env is None:
        assert isinstance(err, JSONResponse)
        return err

    daemon_client = getattr(request.app.state, "daemon_client", None)
    try:
        res = await _daemon_request(
            env, "GET", "/traces?include_thumbs=false", timeout=5.0, client=daemon_client
        )
        if "_http_error" not in res:
            return JSONResponse(res)
    except Exception:
        pass
    ws_dir = env.workspace_dir or request.app.state.cfg.workspace_dir
    recordings: list[str] = []
    if ws_dir is not None and (ws_dir / "traces").is_dir():
        recordings = sorted(p.name for p in (ws_dir / "traces").glob("*.mp4"))
    return JSONResponse({"traces": [], "recordings": recordings, "daemon_online": False})


@router.get("/envs/{env}/recordings/{name}")
async def env_recording(request: Request) -> Response:
    """Serve an MP4 recording from the workspace or proxy it from the daemon."""
    caller, err = await _authenticate(request)
    if caller is None:
        assert err is not None
        return err
    env, err = _resolve_authorized_env(request, caller)
    if env is None:
        assert isinstance(err, JSONResponse)
        return err

    safe_name = Path(str(request.path_params.get("name") or "")).name
    if not safe_name or ".." in safe_name:
        return JSONResponse({"error": "invalid recording name"}, status_code=400)

    ws_dir = env.workspace_dir or request.app.state.cfg.workspace_dir
    if ws_dir is not None:
        local_mp4 = (ws_dir / "traces" / safe_name).resolve()
        if local_mp4.is_file():
            if resolved_within(ws_dir, local_mp4) is None:
                return JSONResponse({"error": "forbidden"}, status_code=403)
            return FileResponse(local_mp4, media_type="video/mp4", filename=safe_name)

    daemon_client = getattr(request.app.state, "daemon_client", None)
    try:
        url = f"{env.daemon_base_url}/traces/recording/{safe_name}"
        headers = {"X-GhostDesk-Token": env.daemon_token}
        if daemon_client is not None:
            resp = await daemon_client.get(url, headers=headers, timeout=30.0)
        else:
            async with httpx.AsyncClient(timeout=30.0) as temp_client:
                resp = await temp_client.get(url, headers=headers)
        if resp.status_code != 200:
            return JSONResponse({"error": "recording_not_found"}, status_code=404)
        return Response(content=resp.content, media_type="video/mp4")
    except Exception as exc:
        return JSONResponse(
            {"error": "daemon_unreachable", "detail": _scrub_token_text(str(exc), env.daemon_token)},
            status_code=502,
        )


__all__ = [
    "ACTION_TOOLS",
    "AI_GUIDE_PATH",
    "ApiCaller",
    "ERROR_STATUS",
    "IMAGE_TOOLS",
    "KNOWN_TOOLS",
    "LOCK_TOKEN_HEADERS",
    "router",
]
