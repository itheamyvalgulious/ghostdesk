"""FastAPI app factory and route registration for the GhostDesk daemon.

Extracted mechanically from `ghostdesk.sandbox.daemon.create_app`: every
route body below is verbatim, with the daemon instance passed in as the
`daemon` parameter (aliased to `rt`, the original local name) and accessed
at runtime through that object. `ghostdesk.sandbox.daemon.create_app`
remains a thin wrapper delegating here with `GhostDeskDaemon` as the
factory, so the public signature/behaviour is unchanged.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hmac
import os
import time
from typing import Any, Callable

from fastapi import FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse

from ghostdesk.models import ControlMode
from ghostdesk.sandbox.daemon_helpers import (
    compute_snapshot_freshness,
    js_eval_allowed_from_env,
    parse_http_window_id,
    validate_daemon_token,
)


def create_app(
    daemon: Any = None,
    daemon_token: str | None = None,
    *,
    daemon_factory: Callable[..., Any] | None = None,
) -> FastAPI:
    """Construct the FastAPI application for the GhostDesk Container Sandbox Daemon.

    The empty-token gate (`validate_daemon_token`) runs on both paths
    and refuses startup before the app is built: when this call
    constructs the daemon itself, the requested/env token is checked
    first; for an injected `daemon` instance its stored `daemon_token`
    attribute is re-checked with the same gate (an empty/whitespace
    token refuses unless `GHOSTDESK_ALLOW_NO_AUTH=1` is set), so bare
    instances that bypassed `GhostDeskDaemon.__init__` cannot smuggle
    an unauthenticated control plane past construction.
    """
    if daemon is None:
        validate_daemon_token(
            daemon_token if daemon_token is not None else os.environ.get("GHOSTDESK_DAEMON_TOKEN", "")
        )
        if daemon_factory is None:
            from ghostdesk.sandbox.daemon import GhostDeskDaemon as _GhostDeskDaemon

            _factory = _GhostDeskDaemon
        else:
            _factory = daemon_factory
        rt = _factory(daemon_token=daemon_token)
    else:
        rt = daemon
        validate_daemon_token(str(getattr(rt, "daemon_token", "") or ""))

    @contextlib.asynccontextmanager
    async def _lifespan(_app: FastAPI):
        await rt.startup()
        try:
            yield
        finally:
            await rt.shutdown()

    app = FastAPI(title="GhostDesk Sandbox Runtime Daemon", version="0.1.0", lifespan=_lifespan)
    app.state.daemon = rt

    register_routes(app, rt)

    return app


def register_routes(app: FastAPI, daemon: Any) -> FastAPI:
    """Register auth middleware and every HTTP/WebSocket route on `app`.

    `daemon` is the `GhostDeskDaemon` instance; route bodies access it at
    runtime through the original `rt` alias, unchanged from `create_app`.
    """
    rt = daemon

    def _verify_token(provided: str | None) -> bool:
        expected = rt.daemon_token
        if not expected:
            return True
        if not provided:
            return False
        return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))

    @app.middleware("http")
    async def _token_auth_middleware(request: Request, call_next):
        if rt.daemon_token:
            hdr_tok = request.headers.get("X-GhostDesk-Token")
            if not hdr_tok:
                auth_hdr = request.headers.get("Authorization", "")
                if auth_hdr.lower().startswith("bearer "):
                    hdr_tok = auth_hdr[7:].strip()
            if not _verify_token(hdr_tok):
                return JSONResponse(
                    {"ok": False, "error": "Unauthorized: invalid or missing X-GhostDesk-Token"},
                    status_code=401,
                )
        return await call_next(request)

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        sw, sh = await rt.sway.get_screen_size()
        return {
            "ok": True,
            "control_mode": rt.action_lock.mode,
            **rt.action_lock.lock_diagnostics,
            "screen_size": [sw, sh],
            "chrome_running": rt.browser.is_running,
            "browser_mode": rt.browser.mode,
            "allow_js_eval": js_eval_allowed_from_env(),
            "wayvnc_running": rt.wayvnc.is_running,
            "active_profile": os.path.basename(rt.chrome_launcher.profile_dir),
        }

    @app.get("/state")
    async def get_state() -> dict[str, Any]:
        sw, sh = await rt.sway.get_screen_size()
        awin = rt._normalize_active_window_dict(await rt.sway.get_active_window())
        bstate = await rt.browser.get_browser_state()
        return {
            "ok": True,
            "control_mode": rt.action_lock.mode,
            "needs_human": rt.action_lock.mode == ControlMode.NEEDS_HUMAN.value,
            "needs_human_reason": rt.action_lock.needs_human_reason,
            **rt.action_lock.lock_diagnostics,
            "latest_snapshot_id": rt.latest_snapshot.snapshot_id if rt.latest_snapshot else None,
            "stale_snapshot_epoch": rt.action_lock.stale_snapshot_epoch,
            "screen_size": [sw, sh],
            "active_window": awin,
            "browser_state": bstate,
            "chrome_running": rt.browser.is_running,
            "chrome_pid": rt.chrome_launcher.pid,
            "wayvnc_running": rt.wayvnc.is_running,
            "wayvnc_clients": rt.wayvnc.active_viewer_count,
            "wayvnc_idle_sec": rt.wayvnc.idle_sec,
            "ocr_last_meta": rt.ocr.last_meta,
            "cdp_sent_methods": rt.browser.sent_cdp_methods(),
        }

    @app.post("/control")
    async def post_control(request: Request) -> dict[str, Any]:
        body = await request.json()
        mode = str(body.get("mode") or "").strip().lower()
        reason = str(body.get("reason") or "").strip()
        prev_mode = rt.action_lock.mode
        try:
            transition = rt.action_lock.set_mode(
                mode,
                reason=reason,
                origin=str(body.get("origin") or body.get("lock_origin") or "") or None,
                locked_since=body.get("locked_since"),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if prev_mode in (ControlMode.HUMAN_TAKEOVER.value, ControlMode.NEEDS_HUMAN.value) and mode in (
            ControlMode.AI_AUTO.value,
            ControlMode.STANDALONE.value,
        ):
            bstate_now = await rt.browser.get_browser_state()
            rt._human_cleared_url = str(bstate_now.get("url") or "")

        await rt.broadcast_event("state_changed", transition)
        if mode == ControlMode.NEEDS_HUMAN.value:
            await rt.broadcast_event("needs_human", transition)

        if bool(body.get("wait_for_resume", False)) and rt.action_lock.blocks_ai_actions:
            timeout_s = max(0.1, float(body.get("timeout_ms") or 300000) / 1000.0)
            try:
                await asyncio.wait_for(rt.action_lock.resumed_event.wait(), timeout=timeout_s)
                return {"ok": True, "resumed": True, "control_mode": rt.action_lock.mode}
            except asyncio.TimeoutError:
                return {"ok": True, "resumed": False, "timed_out": True, **transition}

        return {"ok": True, **transition}

    @app.post("/wayvnc/acquire")
    async def wayvnc_acquire(request: Request) -> dict[str, Any]:
        body = await request.json() if (await request.body()) else {}
        return await rt.wayvnc.acquire(client_id=body.get("client_id"))

    @app.post("/wayvnc/release")
    async def wayvnc_release(request: Request) -> dict[str, Any]:
        body = await request.json() if (await request.body()) else {}
        return await rt.wayvnc.release(client_id=body.get("client_id"))

    @app.post("/observe")
    async def post_observe(request: Request) -> dict[str, Any]:
        body = await request.json() if (await request.body()) else {}
        region = body.get("region")
        snap = await rt.observe(
            mode=str(body.get("mode") or "auto"),
            include_screenshot=bool(body.get("include_screenshot", False)),
            som=bool(body.get("som", False)),
            max_elements=int(body.get("max_elements") or 120),
            view=str(body.get("view") or "auto"),
            text_offset=int(body["text_offset"]) if body.get("text_offset") is not None else 0,
            text_max_chars=int(body["text_max_chars"]) if body.get("text_max_chars") is not None else 6000,
            text_scope=str(body.get("text_scope") or "document"),
            scope=str(body["scope"]) if body.get("scope") is not None else None,
            window_id=parse_http_window_id(body.get("window_id")),
            region=[int(v) for v in region] if isinstance(region, list) and len(region) == 4 else None,
            diff=bool(body.get("diff", False)),
            base_snapshot_id=str(body["base_snapshot_id"]) if body.get("base_snapshot_id") else None,
            offset=int(body["offset"]) if body.get("offset") is not None else None,
            max_chars=int(body["max_chars"]) if body.get("max_chars") is not None else None,
            query=str(body["query"]) if body.get("query") else None,
            include_controls=bool(body.get("include_controls", True)),
        )
        return snap.to_dict(include_raw_elements=True)

    @app.post("/ui_find")
    async def post_ui_find(request: Request) -> dict[str, Any]:
        body = await request.json() if (await request.body()) else {}
        return await rt.ui_find(
            text=str(body["text"]) if body.get("text") else None,
            pattern=str(body["pattern"]) if body.get("pattern") else None,
            role=str(body["role"]) if body.get("role") else None,
            selector=str(body["selector"]) if body.get("selector") else None,
            checked=body.get("checked", "any"),
            near_text=str(body["near_text"]) if body.get("near_text") else None,
            in_viewport=bool(body.get("in_viewport", False)),
            window_id=parse_http_window_id(body.get("window_id")),
            offset=int(body.get("offset") or 0),
            limit=int(body.get("limit") or 20),
        )

    @app.post("/screenshot")
    async def post_screenshot(request: Request) -> dict[str, Any]:
        body = await request.json() if (await request.body()) else {}
        region = body.get("region")
        som = bool(body.get("som", False))
        max_width = int(body.get("max_width") or 1920)

        png_bytes, (orig_w, orig_h) = await rt.sway.capture_screenshot(
            region=region,
            allow_placeholder=True,
        )
        # Only a full-screen capture may populate the full-screen cache that
        # `crop_zoom(fresh=False)` crops with screen coordinates. A region
        # capture is returned to the caller only; writing it here would make
        # later full-screen crops land on the wrong pixels.
        if region is None:
            rt.last_screenshot_bytes = png_bytes
        region_list = [int(v) for v in region] if isinstance(region, (list, tuple)) and len(region) == 4 else None

        snap_id: str | None = rt.latest_snapshot.snapshot_id if rt.latest_snapshot else None
        if som:
            if rt.latest_snapshot is None:
                snap = await rt.observe(mode="auto", include_screenshot=False, som=False)
                snap_id = snap.snapshot_id
            els = rt.latest_snapshot.elements if rt.latest_snapshot else []
            reg_off = (int(region[0]), int(region[1])) if region and len(region) == 4 else (0, 0)
            out_png, out_w, out_h = await asyncio.to_thread(
                rt.som.annotate,
                png_bytes,
                els,
                max_width=max_width,
                region_offset=reg_off,
            )
        else:
            out_png, out_w, out_h = await asyncio.to_thread(
                rt.som.resize_image, png_bytes, max_width=max_width
            )

        if region is None:
            rt.last_screenshot_scale_size = (out_w, out_h)
        _ = (orig_w, orig_h)
        current_url: str | None = None
        current_wid: int | None = None
        try:
            cur_bstate = await rt.browser.get_browser_state()
            current_url = str(cur_bstate.get("url") or "") or None
        except Exception:
            current_url = None
        try:
            cur_awin = await rt.sway.get_active_window()
            current_wid = int(cur_awin.get("id")) if cur_awin and cur_awin.get("id") is not None else None
        except Exception:
            current_wid = None
        _snap_pair = (
            rt._snapshots.get(snap_id) if snap_id and isinstance(getattr(rt, "_snapshots", None), dict) else None
        )
        freshness = compute_snapshot_freshness(
            rt.latest_snapshot,
            invalidated=rt._snapshot_invalidated,
            current_url=current_url,
            current_window_id=current_wid,
            snapshot_epoch=int(_snap_pair[0]) if _snap_pair is not None else None,
            current_epoch=int(rt.action_lock.stale_snapshot_epoch),
        )
        return {
            "ok": True,
            "image_b64": base64.b64encode(out_png).decode("ascii"),
            "mime": "image/png",
            "width": out_w,
            "height": out_h,
            "screen_size": [orig_w, orig_h],
            "region": region_list,
            "meta": {"region": region_list},
            "snapshot_id": snap_id,
            **freshness,
        }

    @app.post("/crop_zoom")
    async def post_crop_zoom(request: Request) -> dict[str, Any]:
        body = await request.json()
        ref = body.get("ref")
        bbox = body.get("bbox")
        padding = int(body.get("padding") if body.get("padding") is not None else 24)

        if ref:
            el = rt._lookup_ref(str(ref), snapshot_id=body.get("snapshot_id"))
            target_bbox = el.bbox_screen
        elif isinstance(bbox, list) and len(bbox) == 4:
            target_bbox = [int(v) for v in bbox]
        else:
            raise HTTPException(status_code=400, detail="Either 'ref' (@eN) or 'bbox' ([x,y,w,h]) is required")

        png_bytes = rt.last_screenshot_bytes
        if png_bytes is None or bool(body.get("fresh", True)):
            png_bytes, _ = await rt.sway.capture_screenshot(allow_placeholder=True)
            rt.last_screenshot_bytes = png_bytes

        grid = bool(body.get("grid", False))
        cropped_png, actual_bbox = await asyncio.to_thread(
            rt.som.crop_zoom, png_bytes, target_bbox, padding=padding, grid=grid
        )
        return {
            "ok": True,
            "image_b64": base64.b64encode(cropped_png).decode("ascii"),
            "mime": "image/png",
            "bbox_screen": actual_bbox,
            "width": actual_bbox[2],
            "height": actual_bbox[3],
            "grid": grid,
        }

    @app.post("/act/click")
    async def act_click(request: Request) -> dict[str, Any]:
        body = await request.json()
        return await rt.execute_action("click", body)

    @app.post("/act/type")
    async def act_type(request: Request) -> dict[str, Any]:
        body = await request.json()
        # AI action channel: this endpoint NEVER trusts a body-claimed
        # humanity flag (`by_human` / `allow_human_bar`) — any caller could
        # set one and bypass the HUMAN_TAKEOVER/NEEDS_HUMAN lock. It runs
        # the ordinary `execute_action` lock check (pre-acquire + inside
        # `serial_lock`), so a locked desktop rejects with zero execution.
        # Legitimate human typing goes through the UI human channel
        # (noVNC / control channel), not through this AI endpoint.
        return await rt.execute_action("type", body)

    @app.post("/act/press")
    async def act_press(request: Request) -> dict[str, Any]:
        body = await request.json()
        return await rt.execute_action("press", body)

    @app.post("/act/scroll")
    async def act_scroll(request: Request) -> dict[str, Any]:
        body = await request.json()
        return await rt.execute_action("scroll", body)

    @app.post("/act/scroll_to")
    async def act_scroll_to(request: Request) -> dict[str, Any]:
        body = await request.json()
        return await rt.execute_action("scroll_to", body)

    @app.post("/act/drag")
    async def act_drag(request: Request) -> dict[str, Any]:
        body = await request.json()
        return await rt.execute_action("drag", body)

    @app.post("/act/hover")
    async def act_hover(request: Request) -> dict[str, Any]:
        body = await request.json()
        return await rt.execute_action("hover", body)

    @app.post("/act/batch")
    async def act_batch(request: Request) -> dict[str, Any]:
        body = await request.json()
        steps = body.get("steps") or []
        if not isinstance(steps, list) or not steps:
            raise HTTPException(status_code=400, detail="'steps' must be a non-empty list of actions")
        if len(steps) > 80:
            raise HTTPException(status_code=400, detail="'steps' exceeds max batch size (80)")
        _raw_batch_timeout = body.get("timeout_s")
        try:
            _batch_timeout_s = float(_raw_batch_timeout) if _raw_batch_timeout is not None else None
        except (TypeError, ValueError):
            _batch_timeout_s = None
        return await rt.execute_batch(
            steps,
            verify=str(body.get("verify") or "end"),
            cadence_default=str(body.get("cadence") or "fast"),
            stop_on_error=bool(body.get("stop_on_error", True)),
            include_screenshot=bool(body.get("include_screenshot", False)),
            max_width=int(body.get("max_width") or 1280),
            timeout_s=_batch_timeout_s,
        )

    @app.post("/browser_eval")
    async def post_browser_eval(request: Request) -> dict[str, Any]:
        body = await request.json() if (await request.body()) else {}
        return await rt.browser_eval(
            expression=str(body.get("expression") or ""),
            world=str(body.get("world") or "isolated"),
            timeout_s=float(body.get("timeout_s") or 10.0),
        )

    async def _handle_ui_action_request(request: Request) -> dict[str, Any]:
        """Single shared `/ui_action` + `/act/ui_action` handler (one lock path)."""
        body = await request.json() if (await request.body()) else {}
        return await rt.ui_action(
            action=str(body.get("action") or "invoke"),
            ref=str(body["ref"]) if body.get("ref") else None,
            text=str(body["text"]) if body.get("text") else None,
            index=int(body.get("index") or 0),
            role=str(body["role"]) if body.get("role") else None,
            near_text=str(body["near_text"]) if body.get("near_text") else None,
            window_id=parse_http_window_id(body.get("window_id")),
            snapshot_id=str(body["snapshot_id"]) if body.get("snapshot_id") else None,
            action_name=str(body["action_name"]) if body.get("action_name") else None,
            value=body.get("value"),
            verify=str(body.get("verify") or "light"),
        )

    @app.post("/ui_action")
    async def post_ui_action(request: Request) -> dict[str, Any]:
        return await _handle_ui_action_request(request)

    @app.post("/act/ui_action")
    async def act_ui_action(request: Request) -> dict[str, Any]:
        return await _handle_ui_action_request(request)

    @app.post("/browser/open")
    async def browser_open(request: Request) -> dict[str, Any]:
        body = await request.json()
        url = str(body.get("url") or "about:blank")
        new_tab = bool(body.get("new_tab", False))
        mode = str(body.get("mode") or "stealth_cdp")
        wait_until = str(body.get("wait_until") or "settled")

        async def _do_open() -> dict[str, Any]:
            result = await rt.browser.open_url(url=url, new_tab=new_tab, mode=mode, wait_until=wait_until)
            # `bump_epoch=True` (switch/nav口径): cross-page navigation must
            # invalidate pre-open @eN snapshots under the epoch check too,
            # not only the advisory latest-snapshot flag.
            rt._mark_snapshot_stale("browser_open", bump_epoch=True)
            return result

        return await rt._guarded_ai_call(_do_open)

    @app.get("/browser/tabs")
    async def browser_tabs() -> dict[str, Any]:
        return await rt.browser.list_tabs()

    @app.post("/browser/switch_tab")
    async def browser_switch_tab(request: Request) -> dict[str, Any]:
        body = await request.json()

        async def _do_switch_tab() -> dict[str, Any]:
            result = await rt.browser.switch_tab(
                tab_id=body.get("tab_id"),
                index=body.get("index"),
                close=bool(body.get("close", False)),
            )
            # Mark stale only after a successful switch (browser_stop口径): a
            # marking before the await is cleared again by any observe minted
            # during the switch, leaving its (pre-switch) snapshot fresh.
            if not isinstance(result, dict) or result.get("ok", True):
                rt._mark_snapshot_stale("browser_switch_tab", bump_epoch=True)
            return result

        return await rt._guarded_ai_call(_do_switch_tab)

    @app.post("/browser/nav")
    async def browser_nav(request: Request) -> dict[str, Any]:
        body = await request.json()

        async def _do_nav() -> dict[str, Any]:
            result = await rt.browser.navigate_action(
                action=str(body.get("action") or "reload"),
                url=body.get("url"),
            )
            if not isinstance(result, dict) or result.get("ok", True):
                rt._mark_snapshot_stale("browser_nav", bump_epoch=True)
            return result

        return await rt._guarded_ai_call(_do_nav)

    @app.post("/browser/wait")
    async def browser_wait(request: Request) -> dict[str, Any]:
        body = await request.json() if (await request.body()) else {}
        return await rt.browser.wait_for(
            selector=body.get("selector"),
            text=body.get("text"),
            state=str(body.get("state") or "settled"),
            timeout_ms=int(body.get("timeout_ms") or 10000),
        )

    @app.post("/browser/downloads")
    async def browser_downloads(request: Request) -> dict[str, Any]:
        body = await request.json() if (await request.body()) else {}
        return await rt.browser.list_downloads(
            wait_for_new=bool(body.get("wait_for_new", False)),
            timeout_ms=int(body.get("timeout_ms") or 5000),
        )

    @app.post("/browser/stop")
    async def browser_stop() -> dict[str, Any]:
        async def _do_stop() -> dict[str, Any]:
            result = await rt.browser.stop()
            if not isinstance(result, dict) or result.get("ok", True):
                rt._mark_snapshot_stale("browser_stop")
            return result

        return await rt._guarded_ai_call(_do_stop)

    @app.get("/desktop/windows")
    async def desktop_windows() -> dict[str, Any]:
        wins = await rt.sway.list_windows()
        sw, sh = await rt.sway.get_screen_size()
        return {"ok": True, "windows": wins, "screen_size": [sw, sh]}

    @app.post("/desktop/window_focus")
    async def desktop_window_focus(request: Request) -> dict[str, Any]:
        body = await request.json()

        # Dual-use endpoint: the gateway UI (`/api/ui/resolution`) shares it
        # with the MCP `window_focus` AI tool, so the daemon cannot treat
        # it as a human-channel专有 path — every action (incl. `resolution`)
        # takes the same lock+serial守卫. Human window/resolution control
        # during takeover goes through noVNC/UI control instead.
        async def _do_window_focus() -> dict[str, Any]:
            try:
                res = await rt.sway.control_window(
                    window_id=body.get("window_id"),
                    pid=body.get("pid"),
                    app_id=body.get("app_id"),
                    title=body.get("title"),
                    action=str(body.get("action") or "focus"),
                    resolution=body.get("resolution"),
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

            if res.get("action") == "resolution" and res.get("ok"):
                # Resolution change invalidates every pre-change coordinate
                # space: bump the epoch so old `@eN` snapshots are void
                # under lookup/freshness, not merely flag-stale.
                rt._mark_snapshot_stale("window_resolution", bump_epoch=True)
                sw, sh = res["screen_size"]
                rt.coords.set_screen_size(sw, sh)
                await rt.input_client.set_extent(sw, sh)
                await rt.broadcast_event("state_changed", {"screen_size": [sw, sh]})
            else:
                rt._mark_snapshot_stale("window_focus")
            return res

        return await rt._guarded_ai_call(_do_window_focus)

    @app.post("/desktop/app_launch")
    async def desktop_app_launch(request: Request) -> dict[str, Any]:
        body = await request.json()

        async def _do_app_launch() -> dict[str, Any]:
            try:
                result = await rt.app_launcher.launch(
                    command=body.get("command"),
                    argv=body.get("argv"),
                    app_type=str(body.get("app_type") or "auto"),
                    cwd=body.get("cwd"),
                    env=body.get("env"),
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            if not isinstance(result, dict) or result.get("ok", True):
                rt._mark_snapshot_stale("desktop_app_launch")
            return result

        return await rt._guarded_ai_call(_do_app_launch)

    @app.post("/desktop/terminal_exec")
    async def desktop_terminal_exec(request: Request) -> dict[str, Any]:
        body = await request.json()
        # Job-status polls (job_id only, no command/argv) are read-only:
        # serialised like clipboard GET but not lock-gated. Spawning or
        # running a command is an AI action and takes the full守卫.
        _is_poll = bool(body.get("job_id")) and not body.get("command") and not body.get("argv")
        if _is_poll:
            return await rt._guarded_ai_call(lambda: rt.terminal_exec(body), check_lock=False)

        async def _do_terminal_exec() -> dict[str, Any]:
            return await rt.terminal_exec(body)

        return await rt._guarded_ai_call(_do_terminal_exec)

    @app.get("/desktop/clipboard")
    async def desktop_clipboard_get() -> dict[str, Any]:
        # Reading the clipboard is not an AI action: no `blocks_ai_actions`
        # gate, so the locked state remains readable. It still shares
        # `serial_lock` with SET below, so a GET can never interleave with
        # a SET (or a `type(preserve_clipboard=true)` save/restore) window.
        _serial = getattr(getattr(rt, "action_lock", None), "serial_lock", None)

        async def _get_clipboard() -> dict[str, Any]:
            txt = await rt.input_client.get_clipboard_text()
            return {"ok": True, "text": txt}

        if _serial is not None:
            async with _serial:
                return await _get_clipboard()
        return await _get_clipboard()

    @app.post("/desktop/clipboard")
    async def desktop_clipboard_set(request: Request) -> dict[str, Any]:
        body = await request.json()
        txt = str(body.get("text") or "")
        _lock = getattr(rt, "action_lock", None)
        if _lock is not None and getattr(_lock, "blocks_ai_actions", False):
            return {**rt._desktop_locked_result(), "length": 0}
        _serial = getattr(_lock, "serial_lock", None) if _lock is not None else None

        async def _set_clipboard() -> dict[str, Any]:
            # Re-check inside the serial lock: a takeover engaged while
            # this request queued must still reject with zero execution.
            # Holding `serial_lock` also serialises against
            # `type(preserve_clipboard=true)`, whose save/restore window
            # previously raced with a bare clipboard set.
            if _lock is not None and getattr(_lock, "blocks_ai_actions", False):
                return {**rt._desktop_locked_result(), "length": 0}
            ok = await rt.input_client.set_clipboard_text(txt)
            return {"ok": ok, "length": len(txt)}

        if _serial is not None:
            async with _serial:
                return await _set_clipboard()
        return await _set_clipboard()

    @app.post("/files/stage")
    async def files_stage(request: Request) -> dict[str, Any]:
        body = await request.json()
        return await asyncio.to_thread(rt.stage_files, body)

    @app.get("/traces")
    async def get_traces(limit: int = 80) -> dict[str, Any]:
        return {
            "ok": True,
            "traces": rt.traces.list_traces(limit=limit, include_thumbs=True),
            "recordings": rt.traces.list_recordings(),
        }

    @app.get("/traces/recording/{name}")
    async def get_trace_recording(name: str) -> Response:
        mp4_path = rt.traces.resolve_recording_path(name)
        if mp4_path is None:
            raise HTTPException(status_code=404, detail=f"Recording {name!r} not found")
        return FileResponse(mp4_path, media_type="video/mp4", filename=mp4_path.name)

    @app.websocket("/ws/events")
    async def ws_events(ws: WebSocket) -> None:
        if rt.daemon_token:
            tok = ws.headers.get("X-GhostDesk-Token") or ws.query_params.get("token")
            if not _verify_token(tok):
                await ws.close(code=4401)
                return

        await ws.accept()
        rt._ws_subscribers.add(ws)
        try:
            await ws.send_json(
                {
                    "type": "state_changed",
                    "timestamp": round(time.time(), 3),
                    "control_mode": rt.action_lock.mode,
                    "needs_human": rt.action_lock.mode == ControlMode.NEEDS_HUMAN.value,
                    "needs_human_reason": rt.action_lock.needs_human_reason,
                    "screen_size": [rt.coords.screen_w, rt.coords.screen_h],
                }
            )
            if rt.latest_snapshot is not None:
                await ws.send_json(
                    {
                        "type": "overlay_elements",
                        "timestamp": round(time.time(), 3),
                        "snapshot_id": rt.latest_snapshot.snapshot_id,
                        "mode_used": rt.latest_snapshot.mode_used,
                        "screen_size": rt.latest_snapshot.screen_size,
                        "elements": [e.to_dict() for e in rt.latest_snapshot.elements],
                    }
                )

            while True:
                # Keep connection alive and allow optional client ping frames
                msg = await ws.receive_text()
                if msg.strip().lower() == "ping":
                    await ws.send_json({"type": "pong", "timestamp": round(time.time(), 3)})
        except WebSocketDisconnect:
            pass
        except Exception:
            pass
        finally:
            rt._ws_subscribers.discard(ws)

    return app
