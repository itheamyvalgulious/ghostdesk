"""Unified Single-Port FastAPI Gateway: OAuth 2.1 + Streamable HTTP MCP + Web Desktop Console."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import html
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request, WebSocket
from fastapi.responses import JSONResponse
import httpx
import websockets

from ..text_sanitize import resolved_within
from . import oauth
from .config import GhostDeskConfig, SandboxEnvConfig, load_config
from .mcp_format import _scrub_token_text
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
from .routes_mcp import router as mcp_router
from .routes_oauth import router as oauth_router
from .routes_ui_api import router as ui_api_router

UI_SESSION_COOKIE = "ghostdesk_ui_session"
VALID_RESOLUTION_PRESETS = ("1280x720", "1440x900", "1920x1080")
STATIC_DIR = Path(__file__).resolve().parent / "static"

# Backward-compatible re-exports used by unit tests and callers
_resolved_within = resolved_within
_scrub_error_text = _scrub_token_text


def _origin(request: Request) -> str:
    """Resolve public origin respecting `X-Forwarded-Proto` / `X-Forwarded-Host` (Cloudflare Tunnel / Tailscale Funnel)."""
    proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip()
    host = (request.headers.get("x-forwarded-host") or "").split(",")[0].strip()
    scheme = proto or request.url.scheme
    return f"{scheme}://{host or request.url.netloc}"


def _is_https(request: Request) -> bool:
    proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    return (proto or request.url.scheme.lower()) == "https"


def _extract_bearer(request: Request) -> str:
    auth = request.headers.get("Authorization", "")
    return auth[7:].strip() if auth.lower().startswith("bearer ") else ""


def _mcp_unauthorized(request: Request, error: str = "invalid_token") -> JSONResponse:
    meta = f"{_origin(request)}/.well-known/oauth-protected-resource"
    return JSONResponse(
        {"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": error}},
        status_code=401,
        headers={"WWW-Authenticate": f'Bearer resource_metadata="{meta}", error="{error}"'},
    )


def _ui_unauthorized() -> JSONResponse:
    return JSONResponse(
        {
            "error": "unauthorized_ui_session",
            "hint": "Run `ghostdesk ui` on host to get one-time URL, or paste bootstrap token; "
            "bootstrap URL token expires in 600s but session cookie lasts 12h.",
        },
        status_code=401,
    )


def _ui_login_html(error_msg: str = "") -> str:
    err_block = f'<div class="err">{html.escape(error_msg)}</div>' if error_msg else ""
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


def _get_daemon_client(app: FastAPI) -> httpx.AsyncClient | None:
    return getattr(app.state, "daemon_client", None)


def _sync_reviewers_after_reload(app: FastAPI, cfg: GhostDeskConfig) -> None:
    """Evict reviewers for deleted envs and refresh host network guards on survivors."""
    revs: dict[str, SafetyReviewer] = app.state.reviewers
    for env_name in list(revs):
        if cfg.get_env(env_name) is None:
            revs.pop(env_name, None)
    for rev in revs.values():
        rev.refresh_network_guard(cfg)


async def _reload_cfg_or_false(app: FastAPI) -> bool:
    """Reload disk config off the event loop (fail closed on error)."""
    cfg: GhostDeskConfig = app.state.cfg
    try:
        await asyncio.to_thread(cfg.reload)
        _sync_reviewers_after_reload(app, cfg)
    except Exception:
        return False
    return True


def _get_reviewer(app: FastAPI, env_name: str) -> SafetyReviewer:
    revs: dict[str, SafetyReviewer] = app.state.reviewers
    if env_name not in revs:
        revs[env_name] = SafetyReviewer(app.state.cfg)
    return revs[env_name]


def _evict_reviewer_on_env_delete(
    app: FastAPI,
    msg: dict[str, Any],
    resp_obj: dict[str, Any] | None,
) -> None:
    """Pop `app.state.reviewers[env]` after a successful `env_delete`."""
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
        app.state.reviewers.pop(deleted_env, None)


async def _require_ui_env(request: Request) -> SandboxEnvConfig | None:
    """Reload config off-loop and resolve the authenticated WebUI env."""
    if not await _reload_cfg_or_false(request.app):
        return None
    c: GhostDeskConfig = request.app.state.cfg
    for tok in (
        request.cookies.get(UI_SESSION_COOKIE, "").strip(),
        request.headers.get("X-GhostDesk-UI-Session", "").strip(),
    ):
        if tok:
            sess = oauth.verify_ui_session(c, tok)
            if sess:
                env = c.get_env(sess["env"])
                if env is not None:
                    return env
    return None


async def _authenticate_ws(websocket: WebSocket) -> SandboxEnvConfig | None:
    """Reload config off-loop and resolve the authenticated WebSocket env."""
    if not await _reload_cfg_or_false(websocket.app):
        return None
    c: GhostDeskConfig = websocket.app.state.cfg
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
        boot_env = oauth.peek_ui_bootstrap_token(c, q_tok)
        if boot_env and c.get_env(boot_env) is not None:
            consumed_env = oauth.consume_ui_bootstrap_token(c, q_tok)
            if consumed_env:
                return c.get_env(consumed_env)
    return None


@asynccontextmanager
async def _gateway_lifespan(app: FastAPI):
    async with httpx.AsyncClient(timeout=65.0) as daemon_client:
        app.state.daemon_client = daemon_client
        try:
            yield
        finally:
            app.state.daemon_client = None


def create_gateway_app(cfg: GhostDeskConfig | None = None) -> FastAPI:
    """Create a configured FastAPI Unified Gateway instance."""
    active_cfg = cfg or load_config()
    active_cfg.ensure_dirs()

    gateway = FastAPI(
        title="ghostdesk-gateway",
        docs_url=None,
        redoc_url=None,
        lifespan=_gateway_lifespan,
    )
    gateway.state.cfg = active_cfg
    gateway.state.reviewers = {}
    gateway.state.daemon_client = None

    gateway.include_router(oauth_router)
    gateway.include_router(mcp_router)
    gateway.include_router(ui_api_router)
    return gateway


def __getattr__(name: str) -> Any:
    """Lazily create the module-level `app` on first access (PEP 562)."""
    if name == "app":
        app_obj = create_gateway_app()
        globals()["app"] = app_obj
        return app_obj
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


create_app = create_gateway_app

__all__ = [
    "PROTOCOL_VERSIONS",
    "STATIC_DIR",
    "TOOLS",
    "UI_SESSION_COOKIE",
    "VALID_RESOLUTION_PRESETS",
    "SafetyReviewer",
    "_daemon_request",
    "_host_stage_file",
    "_resolved_within",
    "_scrub_error_text",
    "_stdio_result_payload",
    "create_app",
    "create_gateway_app",
    "dispatch_mcp_tool",
    "handle_jsonrpc_message",
    "oauth",
    "websockets",
]
