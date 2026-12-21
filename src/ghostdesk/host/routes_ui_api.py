"""Web Desktop Console (`/ui`, `/ws/*`, `/api/ui/*`) routes for GhostDesk Gateway."""

from __future__ import annotations

import asyncio
import base64
import html
import logging
import mimetypes
from pathlib import Path
import secrets
from typing import Any

from fastapi import APIRouter, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
import httpx

from ..text_sanitize import resolved_within
from .mcp_format import _scrub_token_text

router = APIRouter()
logger = logging.getLogger(__name__)


def _failure_status(res: dict[str, Any]) -> int:
    return 502 if "_http_error" in res else 409


def _failure_body(res: dict[str, Any], token: str, **extra: Any) -> dict[str, Any]:
    out = {**res, **extra, "ok": False}
    for key in ("error", "error_code", "reason"):
        if key in out and out[key] is not None:
            out[key] = _scrub_token_text(str(out[key]), token)
    return out


# ------------------------------------------------------------------
# Entry, Static Assets & Logout
# ------------------------------------------------------------------


def _render_ui_index(index_path: Path, env_name: str) -> str:
    raw = index_path.read_text(encoding="utf-8")
    escaped = html.escape(env_name, quote=True)
    placeholder = '<meta name="ghostdesk-env" content="">'
    tag = f'<meta name="ghostdesk-env" content="{escaped}">'
    if placeholder in raw:
        return raw.replace(placeholder, tag, 1)
    if "</head>" in raw:
        return raw.replace("</head>", f"  {tag}\n</head>", 1)
    return raw


def _ordered_env_names(cfg: Any) -> list[str]:
    """Enabled env names: `default_env` and host desktops first, then alphabetical.

    No environment is special-cased by literal name; ordering is derived from
    the configured `default_env` and each env's `backend`.
    """
    names = sorted(
        name for name, e in getattr(cfg, "envs", {}).items() if getattr(e, "enabled", True)
    )
    priority: list[str] = []
    default_env = str(getattr(cfg, "default_env", "") or "").strip()
    if default_env in names:
        priority.append(default_env)
    for name in names:
        if name in priority:
            continue
        backend = str(
            getattr(getattr(cfg, "envs", {}).get(name), "backend", "sandbox") or "sandbox"
        ).strip().lower()
        if backend in ("host_x11", "host_wayland"):
            priority.append(name)
    return priority + [n for n in names if n not in priority]


@router.get("/ui")
async def ui_entry(request: Request) -> Response:
    """Authenticate bootstrap token / cookie and serve Web Desktop Console."""
    from . import gateway as _gw

    c = request.app.state.cfg
    q_tok = (request.query_params.get("token") or "").strip()
    index_path = _gw.STATIC_DIR / "index.html"

    if q_tok:
        # One-time bootstrap tokens are secrets reachable from a public Funnel
        # host: cap redemption attempts per client IP before consuming.
        limited = _gw.enforce_rate_limit(request, "ui_bootstrap")
        if limited is not None:
            return limited
        if not await _gw._reload_cfg_or_false(request.app):
            return HTMLResponse(
                _gw._ui_login_html("配置重载失败，请稍后重试；一次性令牌未被消费。"),
                status_code=401,
            )
        env_name = _gw.oauth.peek_ui_bootstrap_token(c, q_tok)
        if env_name is not None and c.get_env(env_name) is None:
            return HTMLResponse(
                _gw._ui_login_html("该一次性令牌绑定的环境尚不存在，请确认环境已创建后用同一链接重试。"),
                status_code=401,
            )
        if env_name is not None:
            consumed_env = _gw.oauth.consume_ui_bootstrap_token(c, q_tok)
            if consumed_env is None:
                existing_env, _err = await _gw._resolve_ui_env(request)
                if existing_env is None:
                    return HTMLResponse(
                        _gw._ui_login_html("一次性令牌无效或已被使用，请重新运行 ghostdesk ui 生成新链接。"),
                        status_code=401,
                    )
                return HTMLResponse(
                    _render_ui_index(index_path, existing_env.name),
                    status_code=200,
                    headers={"X-GhostDesk-Env": existing_env.name},
                )
            sess_tok, ttl = _gw.oauth.create_ui_session(c, env_name=consumed_env)
            resp = HTMLResponse(
                _render_ui_index(index_path, consumed_env),
                status_code=200,
                headers={"X-GhostDesk-Env": consumed_env},
            )
            resp.set_cookie(
                key=_gw.UI_SESSION_COOKIE,
                value=sess_tok,
                max_age=ttl,
                httponly=True,
                samesite="strict",
                secure=_gw._is_https(request),
                path="/",
            )
            return resp

        existing_env, _err = await _gw._resolve_ui_env(request)
        if existing_env is None:
            return HTMLResponse(
                _gw._ui_login_html("一次性令牌无效或已被使用，请重新运行 ghostdesk ui 生成新链接。"),
                status_code=401,
            )
        return HTMLResponse(
            _render_ui_index(index_path, existing_env.name),
            status_code=200,
            headers={"X-GhostDesk-Env": existing_env.name},
        )

    env, err_resp = await _gw._resolve_ui_env(request)
    if env is None:
        if err_resp is not None and err_resp.status_code == 404:
            # Valid session, stale/deleted `?env=` in URL: fall back to session's home env on page load
            fallback_env = await _gw._require_ui_env(
                request
            ) if not (request.query_params.get("env") or "").strip() else None
            if fallback_env is None:
                # Re-resolve without `?env=` by checking session cookie directly
                for tok in (
                    request.cookies.get(_gw.UI_SESSION_COOKIE, "").strip(),
                    request.headers.get("X-GhostDesk-UI-Session", "").strip(),
                ):
                    if tok:
                        sess = _gw.oauth.verify_ui_session(c, tok)
                        if sess:
                            fallback_env = c.get_env(sess["env"])
                            if fallback_env is not None:
                                break
            if fallback_env is not None:
                return HTMLResponse(
                    _render_ui_index(index_path, fallback_env.name),
                    status_code=200,
                    headers={
                        "X-GhostDesk-Env": fallback_env.name,
                        "X-GhostDesk-Env-Fallback": "1",
                    },
                )
        return HTMLResponse(_gw._ui_login_html(), status_code=401)

    return HTMLResponse(
        _render_ui_index(index_path, env.name),
        status_code=200,
        headers={"X-GhostDesk-Env": env.name},
    )


@router.post("/api/ui/logout")
async def ui_logout(request: Request) -> Response:
    """Revoke the current WebUI session cookie."""
    from . import gateway as _gw

    cookie_tok = request.cookies.get(_gw.UI_SESSION_COOKIE, "").strip()
    if cookie_tok:
        _gw.oauth.revoke_ui_session(request.app.state.cfg, cookie_tok)
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(_gw.UI_SESSION_COOKIE, path="/")
    return resp


@router.get("/ui/static/{asset_path:path}")
@router.get("/static/{asset_path:path}")
async def ui_static_asset(asset_path: str) -> Response:
    """Serve static JS/CSS/HTML assets for the Web Desktop Console."""
    from . import gateway as _gw

    target = resolved_within(_gw.STATIC_DIR, _gw.STATIC_DIR / asset_path)
    if target is None or not target.is_file():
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


# ------------------------------------------------------------------
# WebSocket Bridges (`/ws/vnc`, `/ws/events`)
# ------------------------------------------------------------------


@router.websocket("/ws/vnc")
async def ws_vnc_bridge(websocket: WebSocket) -> None:
    """Zero-websockify raw binary RFB <-> WebSocket bridge with on-demand `wayvnc` acquire/release."""
    from . import gateway as _gw

    env = await _gw._authenticate_ws(websocket)
    if env is None:
        await websocket.close(code=4401)
        return

    offered = websocket.headers.get("sec-websocket-protocol", "")
    offered_list = [p.strip() for p in offered.split(",") if p.strip()]
    subproto = "binary" if "binary" in offered_list else None
    await websocket.accept(subprotocol=subproto)

    viewer_id = f"ui-vnc-{secrets.token_hex(6)}"
    vnc_host = str(env.vnc_host or "").strip()
    vnc_port = int(env.vnc_port or 0)
    daemon_client = _gw._get_daemon_client(websocket.app)

    # Wake/ref-count wayvnc on-demand in the sandbox daemon, but keep host-mapped
    # env.vnc_host/env.vnc_port when set so multi-env sessions never connect to
    # container-internal 0.0.0.0:5900.
    acquire_error = ""
    try:
        acq = await _gw._daemon_request(
            env,
            "POST",
            "/wayvnc/acquire",
            {"client_id": viewer_id},
            timeout=8.0,
            client=daemon_client,
        )
        if isinstance(acq, dict):
            if "_http_error" in acq:
                acquire_error = str(
                    acq.get("error") or acq.get("detail") or "VNC acquire request failed"
                )
            elif not acq.get("ok"):
                acquire_error = str(
                    acq.get("detail")
                    or acq.get("error")
                    or "VNC server unavailable for this environment"
                )
            else:
                if not vnc_host:
                    vnc_host = str(acq.get("host") or "").strip()
                if vnc_port <= 0:
                    vnc_port = int(acq.get("port") or 0)
    except Exception as exc:
        acquire_error = str(exc) or "VNC acquire request failed"

    if acquire_error:
        safe_reason = _scrub_token_text(acquire_error, env.daemon_token)
        logger.warning(
            "ws/vnc acquire failed for env %s: %s", env.name, safe_reason
        )
        try:
            await websocket.close(code=1011, reason=safe_reason[:120])
        except WebSocketDisconnect:
            pass
        except Exception:
            pass
        return

    vnc_host = vnc_host or "127.0.0.1"
    vnc_port = vnc_port or 5900

    reader: asyncio.StreamReader | None = None
    writer: asyncio.StreamWriter | None = None
    try:
        last_err: Exception | None = None
        for _ in range(15):
            try:
                reader, writer = await asyncio.open_connection(vnc_host, vnc_port)
                break
            except OSError as exc:
                last_err = exc
                await asyncio.sleep(0.15)
        if reader is None or writer is None:
            try:
                await websocket.close(code=1011, reason=f"VNC unreachable: {last_err}")
            except WebSocketDisconnect:
                pass
            except Exception:
                pass
            return

        async def ws_to_tcp() -> None:
            assert writer is not None
            try:
                while True:
                    message = await websocket.receive()
                    if message.get("type") == "websocket.disconnect":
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
            await _gw._daemon_request(
                env,
                "POST",
                "/wayvnc/release",
                {"client_id": viewer_id},
                timeout=3.0,
                client=daemon_client,
            )
        except Exception:
            pass
        try:
            await websocket.close()
        except WebSocketDisconnect:
            pass
        except Exception:
            pass


@router.websocket("/ws/events")
async def ws_events_relay(websocket: WebSocket) -> None:
    """Authenticated real-time event stream relay from sandbox daemon `/ws/events` to Web Console."""
    from . import gateway as _gw

    env = await _gw._authenticate_ws(websocket)
    if env is None:
        await websocket.close(code=4401)
        return

    await websocket.accept()
    upstream_url = f"{env.daemon_ws_url}/ws/events"
    headers = {"X-GhostDesk-Token": env.daemon_token}

    try:
        while True:
            try:
                try:
                    ws_cm = _gw.websockets.connect(upstream_url, additional_headers=headers)
                except TypeError:
                    ws_cm = _gw.websockets.connect(upstream_url, extra_headers=headers)

                async with ws_cm as upstream:
                    await websocket.send_json(
                        {"type": "gateway_connected", "daemon_online": True, "env": env.name}
                    )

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
                        "env": env.name,
                        "detail": _scrub_token_text(str(exc), env.daemon_token)[:200],
                    }
                )
                try:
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


@router.get("/api/ui/envs")
async def api_ui_envs(request: Request) -> Response:
    """List all configured sandbox environments with live health & GPU status."""
    from . import gateway as _gw

    env, err_resp = await _gw._resolve_ui_env(request)
    if env is None:
        assert err_resp is not None
        return err_resp

    cfg = request.app.state.cfg
    daemon_client = _gw._get_daemon_client(request.app)
    ordered_names = _ordered_env_names(cfg)

    async def _probe_env(name: str) -> dict[str, Any]:
        target = cfg.get_env(name)
        assert target is not None
        entry: dict[str, Any] = {
            "name": target.name,
            "profile": target.profile,
            "backend": str(getattr(target, "backend", "sandbox") or "sandbox"),
            "display": str(getattr(target, "display", "") or ""),
            "wayland_display": str(getattr(target, "wayland_display", "") or ""),
            "protected": bool(getattr(target, "protected", False)),
            "gpu_mode": target.gpu_mode,
            "resolution": target.resolution,
            "daemon_port": target.daemon_port,
            "vnc_port": target.vnc_port,
            "daemon_online": False,
            "control_mode": "standalone",
            "chrome_running": False,
            "gpu": {},
        }
        try:
            hz = await _gw._daemon_request(
                target, "GET", "/healthz", timeout=1.5, client=daemon_client
            )
            if isinstance(hz, dict) and "_http_error" not in hz and hz.get("ok") is not False:
                entry["daemon_online"] = True
                entry["control_mode"] = hz.get("control_mode") or "standalone"
                entry["chrome_running"] = bool(hz.get("chrome_running"))
                if isinstance(hz.get("screen_size"), list) and len(hz["screen_size"]) == 2:
                    entry["resolution"] = f"{hz['screen_size'][0]}x{hz['screen_size'][1]}"
                if isinstance(hz.get("gpu"), dict):
                    entry["gpu"] = hz["gpu"]
        except Exception:
            pass
        return entry

    items = await asyncio.gather(*(_probe_env(n) for n in ordered_names))
    return JSONResponse(
        {
            "ok": True,
            "active_env": env.name,
            "default_env": cfg.default_env,
            "environments": list(items),
        }
    )


@router.get("/api/ui/state")
async def api_ui_state(request: Request) -> Response:
    """Return current daemon state for the active WebUI session/tab env."""
    from . import gateway as _gw

    env, err_resp = await _gw._resolve_ui_env(request)
    if env is None:
        assert err_resp is not None
        return err_resp
    cfg = request.app.state.cfg
    base_meta = {
        "env": env.name,
        "profile": env.profile,
        "gpu_mode": env.gpu_mode,
        "daemon_port": env.daemon_port,
        "vnc_port": env.vnc_port,
        "available_envs": _ordered_env_names(cfg),
    }
    daemon_client = _gw._get_daemon_client(request.app)
    try:
        st = await _gw._daemon_request(env, "GET", "/state", timeout=3.0, client=daemon_client)
        if "_http_error" in st:
            return JSONResponse(
                {
                    **base_meta,
                    "daemon_online": False,
                    "control_mode": "standalone",
                    "screen_size": [int(x) for x in env.resolution.split("x")],
                    "resolution": env.resolution,
                    "error": _scrub_token_text(str(st.get("error") or ""), env.daemon_token),
                }
            )
        return JSONResponse({"daemon_online": True, **st, **base_meta})
    except Exception as exc:
        return JSONResponse(
            {
                **base_meta,
                "daemon_online": False,
                "control_mode": "standalone",
                "screen_size": [int(x) for x in env.resolution.split("x")],
                "resolution": env.resolution,
                "error": _scrub_token_text(str(exc), env.daemon_token),
            }
        )


@router.post("/api/ui/control")
async def api_ui_control(request: Request) -> Response:
    """Switch sandbox control mode (`human_takeover`, `ai_auto`, `standalone`, `needs_human`)."""
    from . import gateway as _gw

    env, err_resp = await _gw._resolve_ui_env(request)
    if env is None:
        assert err_resp is not None
        return err_resp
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
        return JSONResponse({"ok": False, "error": f"Invalid control mode: {raw_mode!r}"}, status_code=400)

    daemon_client = _gw._get_daemon_client(request.app)
    try:
        res = await _gw._daemon_request(
            env,
            "POST",
            "/control",
            {"mode": mode, "reason": str(body.get("reason") or "")},
            timeout=5.0,
            client=daemon_client,
        )
    except Exception as exc:
        return JSONResponse(
            {"ok": False, "control_mode": mode, "error": _scrub_token_text(str(exc), env.daemon_token)},
            status_code=502,
        )

    if "_http_error" in res or res.get("ok") is False:
        return JSONResponse(
            _failure_body(res, env.daemon_token, control_mode=mode),
            status_code=_failure_status(res),
        )

    if mode in ("ai_auto", "standalone"):
        _gw._get_reviewer(request.app, env.name).clear_injection_alert()
    return JSONResponse({"ok": True, "control_mode": mode, **res})


@router.post("/api/ui/chinese_input")
async def api_ui_chinese_input(request: Request) -> Response:
    """Inject UTF-8 / CJK text into the active desktop via daemon `/ui/type`."""
    from . import gateway as _gw

    env, err_resp = await _gw._resolve_ui_env(request)
    if env is None:
        assert err_resp is not None
        return err_resp
    body = await request.json()
    text = str(body.get("text") or "")
    if not text:
        return JSONResponse({"ok": False, "error": "text is required"}, status_code=400)
    payload = {
        "text": text,
        "cadence": str(body.get("cadence") or "fast"),
        "submit": bool(body.get("submit", False)),
        "clear_first": bool(body.get("clear_first", False)),
        "strategy": str(body.get("strategy") or "auto"),
    }
    daemon_client = _gw._get_daemon_client(request.app)
    try:
        res = await _gw._daemon_request(
            env, "POST", "/ui/type", payload, timeout=20.0, client=daemon_client
        )
    except Exception as exc:
        return JSONResponse(
            {
                "ok": False,
                "error_code": "daemon_unreachable",
                "error": _scrub_token_text(str(exc), env.daemon_token),
            },
            status_code=502,
        )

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
        error_code = str(res.get("error_code") or ("needs_human" if needs_human else "daemon_error"))
        reason = _scrub_token_text(str(res.get("error") or res.get("reason") or ""), env.daemon_token)
        guidance = "接管期间请用 noVNC 键盘直接输入"
        err_body: dict[str, Any] = {
            **res,
            "ok": False,
            "error_code": error_code,
            "needs_human": needs_human,
            "error": f"中文输入未注入{': ' + reason if reason else ''}；{guidance}。",
            "hint": guidance,
        }
        return JSONResponse(err_body, status_code=_failure_status(res))
    return JSONResponse(res, status_code=200)


@router.get("/api/ui/clipboard")
async def api_ui_clipboard_get(request: Request) -> Response:
    """Read current sandbox clipboard text."""
    from . import gateway as _gw

    env, err_resp = await _gw._resolve_ui_env(request)
    if env is None:
        assert err_resp is not None
        return err_resp
    daemon_client = _gw._get_daemon_client(request.app)
    try:
        res = await _gw._daemon_request(
            env, "GET", "/desktop/clipboard", timeout=5.0, client=daemon_client
        )
    except Exception as exc:
        return JSONResponse(
            {"ok": False, "error": _scrub_token_text(str(exc), env.daemon_token)}, status_code=502
        )
    if "_http_error" in res or res.get("ok") is False:
        return JSONResponse(_failure_body(res, env.daemon_token), status_code=_failure_status(res))
    return JSONResponse(res, status_code=200)


@router.post("/api/ui/clipboard")
async def api_ui_clipboard_set(request: Request) -> Response:
    """Write sandbox clipboard text via daemon `/ui/clipboard` (works during takeover)."""
    from . import gateway as _gw

    env, err_resp = await _gw._resolve_ui_env(request)
    if env is None:
        assert err_resp is not None
        return err_resp
    body = await request.json()
    daemon_client = _gw._get_daemon_client(request.app)
    try:
        res = await _gw._daemon_request(
            env,
            "POST",
            "/ui/clipboard",
            {"text": str(body.get("text") or "")},
            timeout=5.0,
            client=daemon_client,
        )
    except Exception as exc:
        return JSONResponse(
            {"ok": False, "error": _scrub_token_text(str(exc), env.daemon_token)}, status_code=502
        )
    if "_http_error" in res or res.get("ok") is False:
        return JSONResponse(_failure_body(res, env.daemon_token), status_code=_failure_status(res))
    return JSONResponse(res, status_code=200)


@router.post("/api/ui/resolution")
async def api_ui_resolution(request: Request) -> Response:
    """Resize Sway output via daemon `/ui/resolution` and persist preset on success."""
    from . import gateway as _gw

    env, err_resp = await _gw._resolve_ui_env(request)
    if env is None:
        assert err_resp is not None
        return err_resp
    body = await request.json()
    res_str = str(body.get("resolution") or "").strip()
    if res_str not in _gw.VALID_RESOLUTION_PRESETS:
        return JSONResponse(
            {"ok": False, "error": f"Unsupported resolution preset {res_str!r}; expected {_gw.VALID_RESOLUTION_PRESETS}"},
            status_code=400,
        )
    width_s, height_s = res_str.split("x", 1)
    env_name = env.name
    daemon_client = _gw._get_daemon_client(request.app)
    try:
        res = await _gw._daemon_request(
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
                "ok": False,
                "error_code": "daemon_unreachable",
                "resolution": env.resolution,
                "error": _scrub_token_text(str(exc), env.daemon_token),
            },
            status_code=502,
        )

    if "_http_error" in res or res.get("ok") is False:
        error_code = str(res.get("error_code") or res.get("error") or "daemon_error")
        return JSONResponse(
            {
                **res,
                "ok": False,
                "error_code": _scrub_token_text(error_code, env.daemon_token),
                "resolution": env.resolution,
            },
            status_code=502 if "_http_error" in res else 409,
        )

    try:
        cfg = request.app.state.cfg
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
        _gw._sync_reviewers_after_reload(request.app, cfg)
    except Exception as exc:
        return JSONResponse(
            {
                "ok": False,
                "error_code": "config_save_failed",
                "resolution": res_str,
                "error": _scrub_token_text(str(exc), env.daemon_token),
            },
            status_code=500,
        )
    return JSONResponse({**res, "ok": True, "resolution": res_str})


@router.post("/api/ui/chrome")
async def api_ui_chrome(request: Request) -> Response:
    """Start, stop, restart, or toggle sandbox Chrome via daemon `/ui/chrome`."""
    from . import gateway as _gw

    env, err_resp = await _gw._resolve_ui_env(request)
    if env is None:
        assert err_resp is not None
        return err_resp
    body = await request.json() if (await request.body()) else {}
    action = str(body.get("action") or "toggle").strip().lower()
    if action not in ("toggle", "start", "stop", "restart"):
        return JSONResponse({"ok": False, "error": f"Invalid chrome action: {action!r}"}, status_code=400)

    daemon_client = _gw._get_daemon_client(request.app)
    try:
        if action == "toggle":
            st = await _gw._daemon_request(env, "GET", "/healthz", timeout=3.0, client=daemon_client)
            if "_http_error" in st:
                return JSONResponse(_failure_body(st, env.daemon_token), status_code=502)
            action = "stop" if st.get("chrome_running") else "start"

        payload: dict[str, Any] = {"action": action}
        if action in ("start", "restart"):
            url = str(body.get("url") or "about:blank").strip()
            rev_dec = await _gw._get_reviewer(request.app, env.name).review("browser_open", {"url": url})
            if rev_dec.verdict == "block":
                return JSONResponse({"ok": False, "error": rev_dec.reason}, status_code=403)
            payload["url"] = url
            if body.get("mode"):
                payload["mode"] = str(body["mode"])

        res = await _gw._daemon_request(
            env,
            "POST",
            "/ui/chrome",
            payload,
            timeout=25.0,
            client=daemon_client,
        )
    except Exception as exc:
        return JSONResponse(
            {"ok": False, "error": _scrub_token_text(str(exc), env.daemon_token)}, status_code=502
        )

    if "_http_error" in res or res.get("ok") is False:
        return JSONResponse(
            _failure_body(res, env.daemon_token, action=action),
            status_code=_failure_status(res),
        )
    return JSONResponse({"ok": True, "action": action, **res})


@router.post("/api/ui/terminal")
async def api_ui_terminal(request: Request) -> Response:
    """Launch a Wayland terminal inside the sandbox via daemon `/ui/terminal`."""
    from . import gateway as _gw

    env, err_resp = await _gw._resolve_ui_env(request)
    if env is None:
        assert err_resp is not None
        return err_resp
    daemon_client = _gw._get_daemon_client(request.app)
    try:
        res = await _gw._daemon_request(
            env,
            "POST",
            "/ui/terminal",
            {},
            timeout=10.0,
            client=daemon_client,
        )
    except Exception as exc:
        return JSONResponse(
            {"ok": False, "error": _scrub_token_text(str(exc), env.daemon_token)}, status_code=502
        )
    if "_http_error" in res or res.get("ok") is False:
        return JSONResponse(_failure_body(res, env.daemon_token), status_code=_failure_status(res))
    return JSONResponse(res, status_code=200)


@router.post("/api/ui/observe_overlay")
async def api_ui_observe_overlay(request: Request) -> Response:
    """Fetch current SoM element bounding boxes for the WebUI overlay."""
    from . import gateway as _gw

    env, err_resp = await _gw._resolve_ui_env(request)
    if env is None:
        assert err_resp is not None
        return err_resp
    body = await request.json() if (await request.body()) else {}
    daemon_client = _gw._get_daemon_client(request.app)
    try:
        res = await _gw._daemon_request(
            env,
            "POST",
            "/observe",
            {
                "mode": str(body.get("mode") or "auto"),
                "include_screenshot": False,
                "som": False,
                "max_elements": int(body["max_elements"]) if body.get("max_elements") is not None else 120,
            },
            timeout=15.0,
            client=daemon_client,
        )
        if "_http_error" in res or res.get("ok") is False:
            return JSONResponse(_failure_body(res, env.daemon_token), status_code=_failure_status(res))
        return JSONResponse(
            {
                "ok": True,
                "snapshot_id": res.get("snapshot_id"),
                "mode_used": res.get("mode_used"),
                "screen_size": res.get("screen_size") or [1920, 1080],
                "elements": res.get("elements") or [],
            }
        )
    except Exception as exc:
        return JSONResponse(
            {"ok": False, "error": _scrub_token_text(str(exc), env.daemon_token)}, status_code=502
        )


@router.get("/api/ui/screenshot")
async def api_ui_screenshot(request: Request) -> Response:
    """Capture a desktop screenshot (raw PNG download or JSON metadata)."""
    from . import gateway as _gw

    env, err_resp = await _gw._resolve_ui_env(request)
    if env is None:
        assert err_resp is not None
        return err_resp
    som = request.query_params.get("som", "0") in ("1", "true", "yes")
    fmt = request.query_params.get("format", "png")
    daemon_client = _gw._get_daemon_client(request.app)
    try:
        res = await _gw._daemon_request(
            env,
            "POST",
            "/screenshot",
            {"som": som, "max_width": 1920},
            timeout=15.0,
            client=daemon_client,
        )
        if "_http_error" in res or res.get("ok") is False:
            return JSONResponse(_failure_body(res, env.daemon_token), status_code=_failure_status(res))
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
        return JSONResponse(
            {"ok": False, "error": _scrub_token_text(str(exc), env.daemon_token)}, status_code=502
        )


@router.get("/api/ui/files")
async def api_ui_files_get(request: Request) -> Response:
    """List staged upload/download files or stream a requested file safely."""
    from . import gateway as _gw

    env, err_resp = await _gw._resolve_ui_env(request)
    if env is None:
        assert err_resp is not None
        return err_resp
    c = request.app.state.cfg
    download_name = (request.query_params.get("download") or "").strip()
    box = (request.query_params.get("box") or "downloads").strip()
    if box not in ("uploads", "downloads"):
        return JSONResponse({"ok": False, "error": "Invalid box"}, status_code=400)

    if download_name:
        safe_name = Path(download_name).name
        rev = await _gw._get_reviewer(request.app, env.name).review(
            "file_stage",
            {"action": "download", "box": box, "filename": safe_name},
        )
        if rev.verdict == "block":
            return JSONResponse({"ok": False, "error": rev.reason}, status_code=403)
        ws_dir = env.workspace_dir or c.workspace_dir
        if ws_dir is not None and (ws_dir / box / safe_name).is_file():
            target = resolved_within(ws_dir, ws_dir / box / safe_name)
            if target is None:
                return JSONResponse({"ok": False, "error": "forbidden"}, status_code=403)
            return FileResponse(target, filename=safe_name, media_type="application/octet-stream")
        daemon_client = _gw._get_daemon_client(request.app)
        try:
            res = await _gw._daemon_request(
                env,
                "POST",
                "/files/stage",
                {"action": "download", "box": box, "filename": safe_name},
                client=daemon_client,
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
            return JSONResponse(
                {"ok": False, "error": _scrub_token_text(str(exc), env.daemon_token)}, status_code=502
            )

    try:
        up_list = _gw._host_stage_file(env, c, {"action": "list", "box": "uploads"})["files"]
        dl_list = _gw._host_stage_file(env, c, {"action": "list", "box": "downloads"})["files"]
        return JSONResponse({"uploads": up_list, "downloads": dl_list})
    except Exception as exc:
        return JSONResponse(
            {"ok": False, "error": _scrub_token_text(str(exc), env.daemon_token)}, status_code=500
        )


@router.post("/api/ui/files")
async def api_ui_files_upload(request: Request) -> Response:
    """Upload a base64-encoded file into the workspace staging directory."""
    from . import gateway as _gw

    env, err_resp = await _gw._resolve_ui_env(request)
    if env is None:
        assert err_resp is not None
        return err_resp
    c = request.app.state.cfg
    body = await request.json()
    filename = Path(str(body.get("filename") or "")).name
    box = str(body.get("box") or "uploads").strip()
    if box not in ("uploads", "downloads"):
        return JSONResponse({"ok": False, "error": "Invalid box"}, status_code=400)
    content_b64 = str(body.get("content_b64") or "")
    if not filename:
        return JSONResponse({"ok": False, "error": "filename is required"}, status_code=400)

    rev = await _gw._get_reviewer(request.app, env.name).review(
        "file_stage",
        {"action": "upload", "box": box, "filename": filename},
    )
    if rev.verdict == "block":
        return JSONResponse({"ok": False, "error": rev.reason}, status_code=403)

    try:
        res = _gw._host_stage_file(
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
        return JSONResponse(
            {"ok": False, "error": _scrub_token_text(str(exc), env.daemon_token)}, status_code=400
        )


@router.delete("/api/ui/files")
async def api_ui_files_delete(request: Request) -> Response:
    """Delete a staged upload/download file from the workspace."""
    from . import gateway as _gw

    env, err_resp = await _gw._resolve_ui_env(request)
    if env is None:
        assert err_resp is not None
        return err_resp
    c = request.app.state.cfg
    filename = Path(str(request.query_params.get("filename") or "")).name
    box = str(request.query_params.get("box") or "uploads").strip()
    if not filename or box not in ("uploads", "downloads"):
        return JSONResponse({"ok": False, "error": "filename and valid box are required"}, status_code=400)
    try:
        res = _gw._host_stage_file(env, c, {"action": "delete", "box": box, "filename": filename})
        return JSONResponse(res)
    except Exception as exc:
        return JSONResponse(
            {"ok": False, "error": _scrub_token_text(str(exc), env.daemon_token)}, status_code=400
        )


@router.get("/api/ui/traces")
async def api_ui_traces(request: Request) -> Response:
    """Fetch lightweight trace metadata (without inline thumbnails) and MP4 list."""
    from . import gateway as _gw

    env, err_resp = await _gw._resolve_ui_env(request)
    if env is None:
        assert err_resp is not None
        return err_resp
    daemon_client = _gw._get_daemon_client(request.app)
    try:
        res = await _gw._daemon_request(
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


@router.get("/api/ui/recordings/{name}")
async def api_ui_recording(name: str, request: Request) -> Response:
    """Serve an MP4 failure recording from workspace or proxy it from daemon."""
    from . import gateway as _gw

    env, err_resp = await _gw._resolve_ui_env(request)
    if env is None:
        assert err_resp is not None
        return err_resp
    safe_name = Path(name).name
    if not safe_name or ".." in safe_name:
        return JSONResponse({"ok": False, "error": "invalid recording name"}, status_code=400)

    ws_dir = env.workspace_dir or request.app.state.cfg.workspace_dir
    if ws_dir is not None:
        local_mp4 = (ws_dir / "traces" / safe_name).resolve()
        if local_mp4.is_file():
            if resolved_within(ws_dir, local_mp4) is None:
                return JSONResponse({"ok": False, "error": "forbidden"}, status_code=403)
            return FileResponse(local_mp4, media_type="video/mp4", filename=safe_name)

    daemon_client = _gw._get_daemon_client(request.app)
    try:
        url = f"{env.daemon_base_url}/traces/recording/{safe_name}"
        headers = {"X-GhostDesk-Token": env.daemon_token}
        if daemon_client is not None:
            resp = await daemon_client.get(url, headers=headers, timeout=30.0)
        else:
            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.get(url, headers=headers)
        if resp.status_code != 200:
            return JSONResponse({"ok": False, "error": "recording not found"}, status_code=404)
        return Response(content=resp.content, media_type="video/mp4")
    except Exception as exc:
        return JSONResponse(
            {"ok": False, "error": _scrub_token_text(str(exc), env.daemon_token)}, status_code=502
        )


# ------------------------------------------------------------------
# Browser Credential Vault (`/api/ui/credentials*`)
# ------------------------------------------------------------------


@router.get("/api/ui/credentials")
async def api_ui_credentials_list(request: Request) -> Response:
    """List saved reusable browser credentials (metadata only; never returns raw tokens)."""
    from . import credentials as _credentials
    from . import gateway as _gw

    env, err_resp = await _gw._resolve_ui_env(request)
    if env is None:
        assert err_resp is not None
        return err_resp
    qp = request.query_params
    try:
        items = _credentials.list_credentials(
            request.app.state.cfg,
            query=qp.get("query") or None,
            site=qp.get("site") or None,
            domain=qp.get("domain") or None,
            account=qp.get("account") or None,
            tag=qp.get("tag") or None,
            limit=int(qp.get("limit") or 100),
        )
        return JSONResponse({"ok": True, "env": env.name, "credentials": items})
    except Exception as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)


@router.post("/api/ui/credentials/save")
async def api_ui_credentials_save(request: Request) -> Response:
    """Salvage login state from the active WebUI env's Chrome and save into the host vault."""
    from ..domain_utils import extract_host
    from . import credentials as _credentials
    from . import gateway as _gw

    env, err_resp = await _gw._resolve_ui_env(request)
    if env is None:
        assert err_resp is not None
        return err_resp
    body = await request.json() if (await request.body()) else {}
    cfg = request.app.state.cfg
    reviewer = _gw._get_reviewer(request.app, env.name)

    explicit_site = str(body.get("site") or "").strip()
    if explicit_site:
        ok, reason = reviewer.network_guard.validate_url(explicit_site)
        if not ok:
            return JSONResponse({"ok": False, "error": f"NetworkGuard blocked site: {reason}"}, status_code=403)

    daemon_client = _gw._get_daemon_client(request.app)
    export_body = {
        "site": body.get("site"),
        "domains": body.get("domains"),
        "include_all_domains": bool(body.get("include_all_domains", False)),
        "include_local_storage": bool(body.get("include_local_storage", True)),
        "include_session_storage": bool(body.get("include_session_storage", False)),
        "start_browser_if_stopped": bool(body.get("start_browser_if_stopped", True)),
    }
    try:
        res = await _gw._daemon_request(
            env, "POST", "/ui/auth/export", export_body, timeout=30.0, client=daemon_client
        )
    except Exception as exc:
        return JSONResponse(
            {"ok": False, "error": _scrub_token_text(str(exc), env.daemon_token)}, status_code=502
        )

    if "_http_error" in res or not res.get("ok"):
        return JSONResponse(_failure_body(res, env.daemon_token), status_code=_failure_status(res))

    payload = res.get("payload")
    if not isinstance(payload, dict):
        return JSONResponse({"ok": False, "error": "Daemon returned invalid credential payload"}, status_code=502)

    eff_site = str(body.get("site") or res.get("site") or "").strip()
    eff_domains = body.get("domains") if body.get("domains") is not None else res.get("domains")
    raw_title = str(body.get("title") or "").strip()
    if not raw_title and not body.get("credential_id"):
        raw_title = (
            str(res.get("active_title") or "").strip()
            or extract_host(eff_site)
            or (eff_domains[0] if isinstance(eff_domains, list) and eff_domains else "")
            or "Browser Credential"
        )

    try:
        saved = _credentials.save_credential(
            cfg,
            title=raw_title or None,
            site=eff_site or None,
            payload=payload,
            account=body.get("account") if "account" in body else None,
            domains=eff_domains,
            tags=body.get("tags") if "tags" in body else None,
            notes=body.get("notes") if "notes" in body else None,
            source_env=env.name,
            credential_id=body.get("credential_id"),
        )
    except KeyError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=404)
    except Exception as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    return JSONResponse({"ok": True, "env": env.name, "credential": saved, "warnings": list(res.get("warnings") or [])})


@router.post("/api/ui/credentials/{cred_id}/apply")
async def api_ui_credentials_apply(cred_id: str, request: Request) -> Response:
    """Inject a saved credential into the active WebUI env's Chrome and optionally open the site."""
    from . import credentials as _credentials
    from . import gateway as _gw

    env, err_resp = await _gw._resolve_ui_env(request)
    if env is None:
        assert err_resp is not None
        return err_resp
    body = await request.json() if (await request.body()) else {}
    cfg = request.app.state.cfg
    loaded = _credentials.get_credential_with_payload(cfg, cred_id)
    if loaded is None:
        return JSONResponse({"ok": False, "error": f"Credential {cred_id!r} not found"}, status_code=404)
    meta, payload = loaded

    reviewer = _gw._get_reviewer(request.app, env.name)
    open_site = bool(body.get("open_site", True))
    clear_existing = bool(body.get("clear_existing", False))
    wait_until = str(body.get("wait_until") or "settled").strip() or "settled"
    explicit_url = str(body.get("url") or "").strip() or None
    target_url = explicit_url or str(meta.get("site") or "").strip()

    if open_site and target_url:
        ok, reason = reviewer.network_guard.validate_url(target_url)
        if not ok:
            return JSONResponse({"ok": False, "error": f"NetworkGuard blocked URL: {reason}"}, status_code=403)
    for entry in payload.get("origins") or []:
        if not isinstance(entry, dict):
            continue
        origin = str(entry.get("origin") or "").strip()
        if origin:
            ok, reason = reviewer.network_guard.validate_url(origin)
            if not ok:
                return JSONResponse(
                    {"ok": False, "error": f"NetworkGuard blocked origin {origin!r}: {reason}"},
                    status_code=403,
                )

    daemon_client = _gw._get_daemon_client(request.app)
    try:
        res = await _gw._daemon_request(
            env,
            "POST",
            "/ui/auth/import",
            {
                "payload": payload,
                "site": meta.get("site"),
                "url": explicit_url,
                "open_site": open_site,
                "clear_existing": clear_existing,
                "wait_until": wait_until,
            },
            timeout=45.0,
            client=daemon_client,
        )
    except Exception as exc:
        return JSONResponse(
            {"ok": False, "error": _scrub_token_text(str(exc), env.daemon_token)}, status_code=502
        )

    if "_http_error" in res or not res.get("ok"):
        return JSONResponse(_failure_body(res, env.daemon_token), status_code=_failure_status(res))

    updated_meta = _credentials.mark_credential_used(cfg, cred_id) or meta
    return JSONResponse(
        {
            "ok": True,
            "env": env.name,
            "credential": updated_meta,
            "cookies_applied": int(res.get("cookies_applied") or 0),
            "cookies_failed": int(res.get("cookies_failed") or 0),
            "storage_origins_applied": list(res.get("storage_origins_applied") or []),
            "opened_url": res.get("opened_url"),
            "browser_state": res.get("browser_state") or {},
            "warnings": list(res.get("warnings") or []),
        }
    )


@router.patch("/api/ui/credentials/{cred_id}")
async def api_ui_credentials_update(cred_id: str, request: Request) -> Response:
    """Update metadata (`title`, `site`, `account`, `domains`, `tags`, `notes`) of a saved credential."""
    from . import credentials as _credentials
    from . import gateway as _gw

    env, err_resp = await _gw._resolve_ui_env(request)
    if env is None:
        assert err_resp is not None
        return err_resp
    body = await request.json() if (await request.body()) else {}
    try:
        updated = _credentials.update_credential(
            request.app.state.cfg,
            cred_id,
            title=body.get("title") if "title" in body else None,
            site=body.get("site") if "site" in body else None,
            account=body.get("account") if "account" in body else None,
            domains=body.get("domains") if "domains" in body else None,
            tags=body.get("tags") if "tags" in body else None,
            notes=body.get("notes") if "notes" in body else None,
        )
    except Exception as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    if updated is None:
        return JSONResponse({"ok": False, "error": f"Credential {cred_id!r} not found"}, status_code=404)
    return JSONResponse({"ok": True, "credential": updated})


@router.delete("/api/ui/credentials/{cred_id}")
async def api_ui_credentials_delete(cred_id: str, request: Request) -> Response:
    """Delete a saved credential from the host vault."""
    from . import credentials as _credentials
    from . import gateway as _gw

    env, err_resp = await _gw._resolve_ui_env(request)
    if env is None:
        assert err_resp is not None
        return err_resp
    deleted = _credentials.delete_credential(request.app.state.cfg, cred_id)
    if not deleted:
        return JSONResponse({"ok": False, "error": f"Credential {cred_id!r} not found"}, status_code=404)
    return JSONResponse({"ok": True, "deleted": True, "credential_id": cred_id})
