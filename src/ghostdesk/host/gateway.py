"""Unified Single-Port FastAPI Gateway: OAuth 2.1 + Streamable HTTP MCP + Web Desktop Console."""

from __future__ import annotations

import asyncio
from collections import deque
from contextlib import asynccontextmanager
import html
import math
from pathlib import Path
import re
import threading
import time
from typing import Any, Callable

from fastapi import FastAPI, Request, WebSocket
from fastapi.responses import JSONResponse
import httpx
import websockets

from ..text_sanitize import resolved_within
from . import oauth
from .config import ENV_NAME_RE, GhostDeskConfig, SandboxEnvConfig, load_config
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
from .routes_api_v1 import router as api_v1_router
from .routes_files import router as files_router
from .routes_mcp import router as mcp_router
from .routes_oauth import router as oauth_router
from .routes_ui_api import router as ui_api_router

UI_SESSION_COOKIE = "ghostdesk_ui_session"
VALID_RESOLUTION_PRESETS = ("1280x720", "1440x900", "1920x1080")
STATIC_DIR = Path(__file__).resolve().parent / "static"

# Backward-compatible re-exports used by unit tests and callers
_resolved_within = resolved_within
_scrub_error_text = _scrub_token_text

# Peers allowed to assert `X-Forwarded-*`. Tailscale Funnel / Cloudflare Tunnel
# terminate TLS on the local machine, so the immediate peer is loopback; any
# remote peer sending forwarding headers is spoofing and is ignored.
LOOPBACK_PEER_HOSTS = frozenset({"127.0.0.1", "::1", "::ffff:127.0.0.1", "localhost", "testclient"})
FORWARDED_HOST_RE = re.compile(r"^[A-Za-z0-9._\-:\[\]]+$")

# Per-bucket `(max_events, window_seconds)` defaults for the in-memory limiter.
DEFAULT_RATE_LIMITS: dict[str, tuple[int, float]] = {
    "oauth_token": (30, 60.0),
    "oauth_token_failed": (10, 60.0),
    "oauth_authorize": (30, 60.0),
    "ui_bootstrap": (20, 60.0),
}


class RateLimiter:
    """Thread-safe in-memory sliding-window rate limiter.

    State lives on `app.state.rate_limiter` (one instance per gateway app) so
    tests can `reset()` it or swap in a deterministic clock. Keys are arbitrary
    strings (`"<bucket>:<client ip>"`); `check()` returns
    `(allowed, retry_after_seconds)` and records the hit only when allowed.
    """

    __slots__ = ("_lock", "_events", "_clock", "_max_keys")

    def __init__(self, clock: Callable[[], float] | None = None, max_keys: int = 4096) -> None:
        self._lock = threading.Lock()
        self._events: dict[str, deque[float]] = {}
        self._clock = clock or time.monotonic
        self._max_keys = max(16, int(max_keys))

    def check(self, key: str, limit: int, window_s: float = 60.0) -> tuple[bool, float]:
        """Record a hit for `key`; `(False, retry_after_s)` when the window is full."""
        if limit <= 0 or window_s <= 0:  # limiter disabled for this bucket
            return True, 0.0
        now = self._clock()
        with self._lock:
            self._sweep_locked(now)
            events = self._events.setdefault(str(key), deque())
            cutoff = now - window_s
            while events and events[0] <= cutoff:
                events.popleft()
            if len(events) >= limit:
                return False, max(0.0, events[0] + window_s - now)
            events.append(now)
            return True, 0.0

    def reset(self, prefix: str | None = None) -> None:
        """Forget every key (or every key starting with `prefix`)."""
        with self._lock:
            if prefix is None:
                self._events.clear()
                return
            for key in [k for k in self._events if k.startswith(prefix)]:
                self._events.pop(key, None)

    def _sweep_locked(self, now: float) -> None:
        """Bound memory: drop keys whose events are all older than an hour."""
        if len(self._events) < self._max_keys:
            return
        stale_before = now - 3600.0
        for key, events in list(self._events.items()):
            while events and events[0] <= stale_before:
                events.popleft()
            if not events:
                self._events.pop(key, None)


def rate_limited_response(retry_after_s: float) -> JSONResponse:
    """Build an HTTP 429 response with a `Retry-After` header."""
    retry_after = max(1, int(math.ceil(float(retry_after_s))))
    return JSONResponse(
        {
            "ok": False,
            "error": "rate_limited",
            "error_description": f"Too many requests; retry in {retry_after}s.",
        },
        status_code=429,
        headers={"Retry-After": str(retry_after), "Cache-Control": "no-store"},
    )


def _rate_limit_config(app: FastAPI) -> dict[str, tuple[int, float]]:
    overrides = getattr(app.state, "rate_limits", None)
    if isinstance(overrides, dict) and overrides:
        return {**DEFAULT_RATE_LIMITS, **overrides}
    return DEFAULT_RATE_LIMITS


def enforce_rate_limit(request: Request, bucket: str) -> JSONResponse | None:
    """Consume one hit for `bucket`; return an HTTP 429 response when exhausted."""
    limiter = getattr(request.app.state, "rate_limiter", None)
    if not isinstance(limiter, RateLimiter):
        return None
    limit, window_s = _rate_limit_config(request.app).get(bucket, (60, 60.0))
    allowed, retry_after = limiter.check(f"{bucket}:{_client_ip(request)}", limit, window_s)
    return None if allowed else rate_limited_response(retry_after)


def _peer_host(request: Request) -> str:
    client = getattr(request, "client", None)
    return str(getattr(client, "host", "") or "").strip().lower()


def _trusts_forwarded_headers(request: Request) -> bool:
    """True only for loopback peers (plus `testclient`), i.e. real TLS terminators."""
    host = _peer_host(request)
    if not host:
        return False
    return host in LOOPBACK_PEER_HOSTS or host.startswith("127.")


def _client_ip(request: Request) -> str:
    """Client identity for rate limiting; forwarding headers only from loopback peers."""
    if _trusts_forwarded_headers(request):
        forwarded_for = request.headers.get("x-forwarded-for") or ""
        for part in forwarded_for.split(","):
            candidate = part.strip()
            if candidate:
                return candidate
    return _peer_host(request) or "unknown"


def _origin(request: Request) -> str:
    """Resolve public origin respecting `X-Forwarded-Proto` / `X-Forwarded-Host` (Cloudflare Tunnel / Tailscale Funnel)."""
    scheme = (request.url.scheme or "http").lower()
    host = request.url.netloc
    if _trusts_forwarded_headers(request):
        proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
        forwarded_host = (request.headers.get("x-forwarded-host") or "").split(",")[0].strip()
        if proto in ("http", "https"):
            scheme = proto
        if forwarded_host and FORWARDED_HOST_RE.fullmatch(forwarded_host):
            host = forwarded_host
    return f"{scheme}://{host}"


def _is_https(request: Request) -> bool:
    if _trusts_forwarded_headers(request):
        proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
        if proto in ("http", "https"):
            return proto == "https"
    return (request.url.scheme or "").lower() == "https"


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
  <title>GhostDesk — 控制台鉴权</title>
  <style>
    :root {{
      color-scheme: dark;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0; min-height: 100vh; display: grid; place-items: center;
      background:
        radial-gradient(920px 560px at 18% 12%, rgba(10, 132, 255, 0.16), transparent 62%),
        radial-gradient(760px 520px at 84% 85%, rgba(191, 90, 242, 0.12), transparent 60%),
        #111114;
      color: #f5f5f7;
      font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "SF Pro Display", "PingFang SC", "Noto Sans SC", system-ui, sans-serif;
      -webkit-font-smoothing: antialiased;
    }}
    .window {{
      width: min(460px, 92vw);
      background: rgba(34, 34, 38, 0.78);
      backdrop-filter: saturate(180%) blur(28px);
      -webkit-backdrop-filter: saturate(180%) blur(28px);
      border: 1px solid rgba(255, 255, 255, 0.12);
      border-radius: 16px;
      box-shadow: 0 28px 70px rgba(0, 0, 0, 0.58), inset 0 1px 0 rgba(255, 255, 255, 0.10);
      overflow: hidden;
    }}
    .titlebar {{
      display: flex; align-items: center; justify-content: space-between;
      padding: 12px 16px;
      border-bottom: 1px solid rgba(255, 255, 255, 0.08);
      background: rgba(255, 255, 255, 0.03);
    }}
    .lights {{ display: flex; gap: 8px; align-items: center; }}
    .dot {{ width: 12px; height: 12px; border-radius: 50%; }}
    .dot.r {{ background: #ff5f57; border: 0.5px solid rgba(0,0,0,0.2); }}
    .dot.y {{ background: #febc2e; border: 0.5px solid rgba(0,0,0,0.2); }}
    .dot.g {{ background: #28c840; border: 0.5px solid rgba(0,0,0,0.2); }}
    .titlebar-label {{ font-size: 12.5px; font-weight: 600; color: rgba(245, 245, 247, 0.78); letter-spacing: 0.2px; }}
    .card {{ padding: 24px 26px 26px; }}
    h1 {{ margin: 0 0 8px; font-size: 18px; font-weight: 600; letter-spacing: -0.2px; color: #f5f5f7; }}
    p {{ margin: 0 0 18px; font-size: 13px; color: #a1a1a6; line-height: 1.6; }}
    code {{
      background: rgba(255, 255, 255, 0.08);
      border: 1px solid rgba(255, 255, 255, 0.08);
      padding: 2px 6px; border-radius: 6px; color: #64d2ff;
      font-family: ui-monospace, "SF Mono", Menlo, monospace; font-size: 12px;
    }}
    .err {{
      background: rgba(255, 69, 58, 0.16); border: 1px solid rgba(255, 69, 58, 0.42);
      color: #ff9f98; padding: 10px 12px; border-radius: 10px; font-size: 12.5px; margin-bottom: 16px;
    }}
    form {{ display: flex; gap: 8px; }}
    input {{
      flex: 1; background: rgba(0, 0, 0, 0.28);
      border: 1px solid rgba(255, 255, 255, 0.14);
      border-radius: 10px;
      padding: 9px 12px; color: #f5f5f7; font-size: 13px; outline: none;
      transition: border-color 0.15s, box-shadow 0.15s;
    }}
    input:focus {{
      border-color: #0a84ff;
      box-shadow: 0 0 0 3px rgba(10, 132, 255, 0.30);
    }}
    button {{
      background: linear-gradient(180deg, #1b8eff 0%, #0a84ff 100%);
      color: #fff; border: 1px solid rgba(255, 255, 255, 0.18);
      border-radius: 10px;
      padding: 9px 16px; font-size: 13px; font-weight: 600; cursor: pointer;
      box-shadow: 0 2px 8px rgba(10, 132, 255, 0.35);
    }}
    button:hover {{ filter: brightness(1.08); }}
    button:active {{ transform: scale(0.98); }}
  </style>
</head>
<body>
  <div class="window">
    <div class="titlebar">
      <div class="lights"><span class="dot r"></span><span class="dot y"></span><span class="dot g"></span></div>
      <span class="titlebar-label">GhostDesk Console</span>
      <span style="width:44px"></span>
    </div>
    <div class="card">
      <h1>桌面控制台需鉴权访问</h1>
      {err_block}
      <p>请在宿主机终端执行 <code>ghostdesk ui</code> 获取一次性入口链接，或在下方粘贴访问令牌。<br>Bootstrap 链接 600 秒内有效；登录后 session cookie 有效 12 小时，可在控制台内自由切换环境。</p>
      <form method="get" action="/ui">
        <input type="password" name="token" placeholder="粘贴一次性 Bootstrap Token..." required autofocus>
        <button type="submit">进入桌面</button>
      </form>
    </div>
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
    # Global clients resolve their token env to `""`; fall back to the
    # configured default env (then the literal "default") instead of keying
    # a reviewer on an empty name.
    key = str(env_name or "").strip() or str(
        getattr(app.state.cfg, "default_env", "") or ""
    ) or "default"
    if key not in revs:
        revs[key] = SafetyReviewer(app.state.cfg)
    return revs[key]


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


async def _resolve_ui_env(request: Request) -> tuple[SandboxEnvConfig | None, JSONResponse | None]:
    """Authenticate WebUI session and resolve per-request env (`?env=` / `X-GhostDesk-Env`).

    Security invariant: the session's bound home env MUST still exist in config
    before any `?env=` override is considered (deleted home env -> 401).
    """
    if not await _reload_cfg_or_false(request.app):
        return None, _ui_unauthorized()
    c: GhostDeskConfig = request.app.state.cfg
    session_env: SandboxEnvConfig | None = None
    for tok in (
        request.cookies.get(UI_SESSION_COOKIE, "").strip(),
        request.headers.get("X-GhostDesk-UI-Session", "").strip(),
    ):
        if tok:
            sess = oauth.verify_ui_session(c, tok)
            if sess:
                env = c.get_env(sess["env"])
                if env is not None:
                    session_env = env
                    break
    if session_env is None:
        return None, _ui_unauthorized()

    req_env = (
        request.query_params.get("env")
        or request.headers.get("X-GhostDesk-Env")
        or ""
    ).strip()
    if not req_env:
        return session_env, None
    if not ENV_NAME_RE.fullmatch(req_env):
        return None, JSONResponse(
            {"ok": False, "error": "unknown_env", "env": req_env},
            status_code=404,
        )
    target = c.get_env(req_env)
    if target is None or not target.enabled:
        return None, JSONResponse(
            {"ok": False, "error": "unknown_env", "env": req_env},
            status_code=404,
        )
    return target, None


async def _require_ui_env(request: Request) -> SandboxEnvConfig | None:
    """Reload config off-loop and resolve the authenticated WebUI env."""
    env, _err = await _resolve_ui_env(request)
    return env


def _resolve_ws_target_env(c: GhostDeskConfig, session_env: SandboxEnvConfig, req_env: str) -> SandboxEnvConfig | None:
    if not req_env:
        return session_env
    if not ENV_NAME_RE.fullmatch(req_env):
        return None
    target = c.get_env(req_env)
    if target is None or not target.enabled:
        return None
    return target


async def _authenticate_ws(websocket: WebSocket) -> SandboxEnvConfig | None:
    """Reload config off-loop and resolve the authenticated WebSocket env."""
    if not await _reload_cfg_or_false(websocket.app):
        return None
    c: GhostDeskConfig = websocket.app.state.cfg
    req_env = (websocket.query_params.get("env") or "").strip()
    cookie_tok = (websocket.cookies.get(UI_SESSION_COOKIE) or "").strip()
    if cookie_tok:
        sess = oauth.verify_ui_session(c, cookie_tok)
        if sess:
            session_env = c.get_env(sess["env"])
            if session_env is not None:
                return _resolve_ws_target_env(c, session_env, req_env)
    q_tok = (websocket.query_params.get("token") or "").strip()
    if q_tok:
        sess = oauth.verify_ui_session(c, q_tok)
        if sess:
            session_env = c.get_env(sess["env"])
            if session_env is not None:
                return _resolve_ws_target_env(c, session_env, req_env)
        boot_env = oauth.peek_ui_bootstrap_token(c, q_tok)
        if boot_env and c.get_env(boot_env) is not None:
            consumed_env = oauth.consume_ui_bootstrap_token(c, q_tok)
            if consumed_env:
                session_env = c.get_env(consumed_env)
                if session_env is not None:
                    return _resolve_ws_target_env(c, session_env, req_env)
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
    # One limiter per app instance (tests may `reset()` or swap it wholesale).
    gateway.state.rate_limiter = RateLimiter()
    gateway.state.rate_limits = dict(DEFAULT_RATE_LIMITS)

    gateway.include_router(oauth_router)
    gateway.include_router(mcp_router)
    gateway.include_router(ui_api_router)
    gateway.include_router(files_router)
    gateway.include_router(api_v1_router)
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
    "DEFAULT_RATE_LIMITS",
    "PROTOCOL_VERSIONS",
    "STATIC_DIR",
    "TOOLS",
    "UI_SESSION_COOKIE",
    "VALID_RESOLUTION_PRESETS",
    "RateLimiter",
    "SafetyReviewer",
    "_daemon_request",
    "_host_stage_file",
    "_resolved_within",
    "_scrub_error_text",
    "_stdio_result_payload",
    "api_v1_router",
    "create_app",
    "create_gateway_app",
    "dispatch_mcp_tool",
    "enforce_rate_limit",
    "handle_jsonrpc_message",
    "oauth",
    "rate_limited_response",
    "websockets",
]
