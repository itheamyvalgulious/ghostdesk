"""Web Desktop Console (`/ui`, `/ws/*`, `/api/ui/*`) routes for GhostDesk Gateway."""

from __future__ import annotations

import asyncio
import base64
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


@router.get("/ui")
async def ui_entry(request: Request) -> Response:
    """Authenticate bootstrap token / cookie and serve Web Desktop Console."""
    from . import gateway as _gw

    c = request.app.state.cfg
    q_tok = (request.query_params.get("token") or "").strip()
    index_path = _gw.STATIC_DIR / "index.html"

    if q_tok:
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
                if await _gw._require_ui_env(request) is None:
                    return HTMLResponse(
                        _gw._ui_login_html("一次性令牌无效或已被使用，请重新运行 ghostdesk ui 生成新链接。"),
                        status_code=401,
                    )
                return HTMLResponse(index_path.read_text(encoding="utf-8"), status_code=200)
            sess_tok, ttl = _gw.oauth.create_ui_session(c, env_name=consumed_env)
            resp = HTMLResponse(index_path.read_text(encoding="utf-8"), status_code=200)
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

        if await _gw._require_ui_env(request) is None:
            return HTMLResponse(
                _gw._ui_login_html("一次性令牌无效或已被使用，请重新运行 ghostdesk ui 生成新链接。"),
                status_code=401,
            )

    if await _gw._require_ui_env(request) is None:
        return HTMLResponse(_gw._ui_login_html(), status_code=401)

    return HTMLResponse(index_path.read_text(encoding="utf-8"), status_code=200)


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
    try:
        acq = await _gw._daemon_request(
            env,
            "POST",
            "/wayvnc/acquire",
            {"client_id": viewer_id},
            timeout=8.0,
            client=daemon_client,
        )
        if isinstance(acq, dict) and "_http_error" not in acq:
            if not vnc_host:
                vnc_host = str(acq.get("host") or "").strip()
            if vnc_port <= 0:
                vnc_port = int(acq.get("port") or 0)
    except Exception:
        pass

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
            await websocket.close(code=1011, reason=f"wayvnc unreachable: {last_err}")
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


@router.get("/api/ui/state")
async def api_ui_state(request: Request) -> Response:
    """Return current daemon state for the active WebUI session."""
    from . import gateway as _gw

    env = await _gw._require_ui_env(request)
    if env is None:
        return _gw._ui_unauthorized()
    daemon_client = _gw._get_daemon_client(request.app)
    try:
        st = await _gw._daemon_request(env, "GET", "/state", timeout=3.0, client=daemon_client)
        if "_http_error" in st:
            return JSONResponse(
                {
                    "daemon_online": False,
                    "control_mode": "standalone",
                    "screen_size": [1920, 1080],
                    "resolution": env.resolution,
                    "error": _scrub_token_text(str(st.get("error") or ""), env.daemon_token),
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
                "error": _scrub_token_text(str(exc), env.daemon_token),
            }
        )


@router.post("/api/ui/control")
async def api_ui_control(request: Request) -> Response:
    """Switch sandbox control mode (`human_takeover`, `ai_auto`, `standalone`, `needs_human`)."""
    from . import gateway as _gw

    env = await _gw._require_ui_env(request)
    if env is None:
        return _gw._ui_unauthorized()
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

    env = await _gw._require_ui_env(request)
    if env is None:
        return _gw._ui_unauthorized()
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

    env = await _gw._require_ui_env(request)
    if env is None:
        return _gw._ui_unauthorized()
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

    env = await _gw._require_ui_env(request)
    if env is None:
        return _gw._ui_unauthorized()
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

    env = await _gw._require_ui_env(request)
    if env is None:
        return _gw._ui_unauthorized()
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

    env = await _gw._require_ui_env(request)
    if env is None:
        return _gw._ui_unauthorized()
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

    env = await _gw._require_ui_env(request)
    if env is None:
        return _gw._ui_unauthorized()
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

    env = await _gw._require_ui_env(request)
    if env is None:
        return _gw._ui_unauthorized()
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

    env = await _gw._require_ui_env(request)
    if env is None:
        return _gw._ui_unauthorized()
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

    env = await _gw._require_ui_env(request)
    if env is None:
        return _gw._ui_unauthorized()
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

    env = await _gw._require_ui_env(request)
    if env is None:
        return _gw._ui_unauthorized()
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

    env = await _gw._require_ui_env(request)
    if env is None:
        return _gw._ui_unauthorized()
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

    env = await _gw._require_ui_env(request)
    if env is None:
        return _gw._ui_unauthorized()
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

    env = await _gw._require_ui_env(request)
    if env is None:
        return _gw._ui_unauthorized()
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
