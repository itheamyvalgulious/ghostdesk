"""GhostDesk Container Sandbox Runtime Daemon (`ghostdesk-daemon`).

Exposes the authenticated loopback HTTP & WebSocket control plane (`127.0.0.1:44780`, header
`X-GhostDesk-Token`) orchestrating:
- `ActionLock` 3-state AI/human arbitration (`standalone`, `ai_auto`, `human_takeover`, `needs_human`)
- On-demand `WayvncManager` (`wayvnc 127.0.0.1 5900` with 60s idle auto-shutdown -> 0% idle VNC CPU)
- Unified multi-tier PerceptionEngine (`Browser L0 Pipe CDP / L0z Zero-CDP` -> `Desktop L1 Sway` ->
  `Desktop L2 isolated 1.5s AT-SPI2` -> `Fallback L3 pHash RapidOCR` -> `Fallback L4 SoM + Icons`)
- Humanized Wayland input actions (`click`, `type`, `press`, `scroll`, `drag`, `hover`) with
  pre-action `@eN` drift checks and post-action `VerifyEngine` + `TraceManager` recording
- Safe `/workspace` confined file staging (`/files/stage`) and `/desktop/terminal_exec`
- Real-time `/ws/events` event broadcast for the Web Desktop Console SVG overlay & Trace sidebar.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import collections
import contextlib
import ctypes
import hmac
import logging
import os
import re
import shlex
import shutil
import signal
import time
import uuid
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse

from ghostdesk.models import ControlMode, ElementSource, ObservationSnapshot, UIElement, VerifyResult
from ghostdesk.sandbox.browser.adapter import (
    INTERACTIVE_BROWSER_ROLES,
    BrowserAdapter,
    detect_hitl_challenge,
    sanitize_untrusted_text,
    wrap_untrusted_page_block,
)
from ghostdesk.sandbox.browser.launcher import ChromeLauncher
from ghostdesk.sandbox.coords import CoordinateMapper
from ghostdesk.sandbox.desktop.atspi import INTERACTIVE_ROLES as ATSPI_INTERACTIVE_ROLES
from ghostdesk.sandbox.desktop.atspi import AtspiCollector, DesktopAppLauncher
from ghostdesk.sandbox.desktop.ocr import RapidOcrEngine
from ghostdesk.sandbox.desktop.sway import SwayController
from ghostdesk.sandbox.input_client import HumanizedInputClient
from ghostdesk.sandbox.trace import TraceManager
from ghostdesk.sandbox.verify import VerifyEngine
from ghostdesk.sandbox.vision.som import SomAnnotator, compute_iou_and_containment

logger = logging.getLogger(__name__)

MAX_STAGE_BYTES = 128 * 1024 * 1024  # 128 MiB


class ActionLock:
    """Serial execution lock and 3-state AI / Human control arbitration."""

    def __init__(self, initial_mode: str = ControlMode.AI_AUTO.value) -> None:
        self.mode: str = (
            initial_mode
            if initial_mode in {m.value for m in ControlMode}
            else ControlMode.AI_AUTO.value
        )
        self.needs_human_reason: str = ""
        self.serial_lock = asyncio.Lock()
        self.resumed_event = asyncio.Event()
        if self.mode in (ControlMode.AI_AUTO.value, ControlMode.STANDALONE.value):
            self.resumed_event.set()
        self.stale_snapshot_epoch: int = 0

    @property
    def blocks_ai_actions(self) -> bool:
        return self.mode in (ControlMode.HUMAN_TAKEOVER.value, ControlMode.NEEDS_HUMAN.value)

    def set_mode(self, new_mode: str, reason: str = "") -> dict[str, Any]:
        valid = {m.value for m in ControlMode}
        if new_mode not in valid:
            raise ValueError(f"Invalid control mode {new_mode!r}; expected one of {sorted(valid)}")

        prev = self.mode
        self.mode = new_mode
        if new_mode in (ControlMode.NEEDS_HUMAN.value, ControlMode.HUMAN_TAKEOVER.value):
            self.needs_human_reason = reason or self.needs_human_reason or "Human operator active"
            self.resumed_event.clear()
        else:
            self.needs_human_reason = ""
            if prev in (ControlMode.HUMAN_TAKEOVER.value, ControlMode.NEEDS_HUMAN.value):
                # Invalidate pre-takeover @eN snapshots so AI re-observes fresh desktop state
                self.stale_snapshot_epoch += 1
            self.resumed_event.set()

        return {
            "previous_mode": prev,
            "control_mode": self.mode,
            "needs_human": self.mode == ControlMode.NEEDS_HUMAN.value,
            "needs_human_reason": self.needs_human_reason,
            "stale_snapshot_epoch": self.stale_snapshot_epoch,
        }


class WayvncManager:
    """On-demand `wayvnc 127.0.0.1 <port>` lifecycle manager with idle auto-termination."""

    def __init__(
        self,
        sway: SwayController,
        host: str | None = None,
        port: int | None = None,
        idle_sec: float | None = None,
    ) -> None:
        self.sway = sway
        self.host = (
            host
            or os.environ.get("GHOSTDESK_WAYVNC_HOST")
            or os.environ.get("GHOSTDESK_VNC_HOST")
            or "127.0.0.1"
        )
        self.port = int(
            port
            or os.environ.get("GHOSTDESK_WAYVNC_PORT")
            or os.environ.get("GHOSTDESK_VNC_PORT")
            or "5900"
        )
        self.idle_sec = float(
            idle_sec
            if idle_sec is not None
            else os.environ.get("GHOSTDESK_WAYVNC_IDLE_SEC", "60")
        )
        self._proc: asyncio.subprocess.Process | None = None
        self._clients: set[str] = set()
        self._anon_count: int = 0
        self._idle_task: asyncio.Task[None] | None = None
        self._lock = asyncio.Lock()

    @property
    def is_running(self) -> bool:
        return self._proc is not None and self._proc.returncode is None

    @property
    def active_viewer_count(self) -> int:
        return len(self._clients) + self._anon_count

    async def _wait_tcp_ready(self, timeout: float = 3.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(self.host, self.port),
                    timeout=0.35,
                )
                writer.close()
                with contextlib.suppress(Exception):
                    await writer.wait_closed()
                _ = reader
                return True
            except Exception:
                if self._proc is not None and self._proc.returncode is not None:
                    return False
                await asyncio.sleep(0.08)
        return self.is_running

    async def acquire(self, client_id: str | None = None) -> dict[str, Any]:
        async with self._lock:
            if self._idle_task is not None:
                self._idle_task.cancel()
                self._idle_task = None

            if client_id:
                self._clients.add(str(client_id))
            else:
                self._anon_count += 1

            started_now = False
            if not self.is_running:
                wayvnc_bin = shutil.which("wayvnc")
                if wayvnc_bin and self.sway.resolve_wayland_display():
                    env = dict(os.environ)
                    wdisp = self.sway.resolve_wayland_display()
                    if wdisp:
                        env["WAYLAND_DISPLAY"] = wdisp
                    env.setdefault("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")

                    # Do not pass `--socket=` (added in wayvnc 0.7; rejected by Debian 12 wayvnc 0.5)
                    self._proc = await asyncio.create_subprocess_exec(
                        wayvnc_bin,
                        self.host,
                        str(self.port),
                        stdout=asyncio.subprocess.DEVNULL,
                        stderr=asyncio.subprocess.DEVNULL,
                        env=env,
                    )
                    started_now = True
                    await self._wait_tcp_ready(timeout=3.0)

            return {
                "ok": self.is_running,
                "host": self.host,
                "port": self.port,
                "running": self.is_running,
                "started": started_now,
                "active_clients": self.active_viewer_count,
            }

    async def release(self, client_id: str | None = None) -> dict[str, Any]:
        async with self._lock:
            if client_id and client_id in self._clients:
                self._clients.discard(client_id)
            elif self._anon_count > 0:
                self._anon_count -= 1
            elif self._clients:
                self._clients.pop()

            if self.active_viewer_count == 0 and self._idle_task is None:
                self._idle_task = asyncio.create_task(self._idle_shutdown_timer())

            return {
                "ok": True,
                "running": self.is_running,
                "active_clients": self.active_viewer_count,
                "idle_shutdown_sec": self.idle_sec if self.active_viewer_count == 0 else None,
            }

    async def _idle_shutdown_timer(self) -> None:
        try:
            await asyncio.sleep(max(0.05, self.idle_sec))
            async with self._lock:
                self._idle_task = None
                if self.active_viewer_count == 0:
                    await self._terminate_locked()
        except asyncio.CancelledError:
            return

    async def _terminate_locked(self) -> None:
        if self._proc is not None and self._proc.returncode is None:
            try:
                self._proc.terminate()
                await asyncio.wait_for(self._proc.wait(), timeout=2.0)
            except Exception:
                with contextlib.suppress(Exception):
                    self._proc.kill()
                    await self._proc.wait()
        self._proc = None

    async def stop_now(self) -> None:
        async with self._lock:
            if self._idle_task is not None:
                self._idle_task.cancel()
                self._idle_task = None
            self._clients.clear()
            self._anon_count = 0
            await self._terminate_locked()


class GhostDeskDaemon:
    """Core Sandbox Runtime Coordinator uniting Perception, Grounding, Humanized Input, and Verify."""

    def __init__(
        self,
        workspace_dir: str | None = None,
        profile_dir: str | None = None,
        daemon_token: str | None = None,
    ) -> None:
        default_ws = os.environ.get(
            "GHOSTDESK_WORKSPACE_DIR",
            "/workspace" if os.path.isdir("/workspace") and os.access("/workspace", os.W_OK) else "/tmp/ghostdesk-workspace",
        )
        self.workspace_dir = Path(workspace_dir or default_ws).resolve()
        (self.workspace_dir / "uploads").mkdir(parents=True, exist_ok=True)
        (self.workspace_dir / "downloads").mkdir(parents=True, exist_ok=True)

        self.daemon_token = (
            daemon_token if daemon_token is not None else os.environ.get("GHOSTDESK_DAEMON_TOKEN", "")
        )

        initial_mode = os.environ.get("GHOSTDESK_INITIAL_CONTROL_MODE", ControlMode.AI_AUTO.value)
        self.action_lock = ActionLock(initial_mode=initial_mode)

        self.sway = SwayController()
        self.coords = CoordinateMapper()
        self.input_client = HumanizedInputClient(trajectory_callback=self._on_mouse_trajectory)
        self.atspi = AtspiCollector()
        self.app_launcher = DesktopAppLauncher(sway=self.sway)
        self.ocr = RapidOcrEngine()
        self.som = SomAnnotator()

        self.chrome_launcher = ChromeLauncher(
            profile_dir=profile_dir,
            download_dir=str(self.workspace_dir / "downloads"),
            sway=self.sway,
        )
        self.browser = BrowserAdapter(
            launcher=self.chrome_launcher,
            coords=self.coords,
            sway=self.sway,
            atspi=self.atspi,
            input_client=self.input_client,
        )
        self.verify_engine = VerifyEngine(sway=self.sway)
        self.traces = TraceManager(
            trace_dir=str(self.workspace_dir / "traces"),
            sway=self.sway,
        )
        self.wayvnc = WayvncManager(sway=self.sway)

        # Snapshot cache (`snapshot_id -> (epoch, ObservationSnapshot)`)
        self._snapshots: collections.OrderedDict[str, tuple[int, ObservationSnapshot]] = (
            collections.OrderedDict()
        )
        self.latest_snapshot: ObservationSnapshot | None = None
        self.last_screenshot_bytes: bytes | None = None
        self.last_screenshot_scale_size: tuple[int, int] | None = None

        self._ws_subscribers: set[WebSocket] = set()
        self._bg_jobs: dict[str, dict[str, Any]] = {}
        self._human_cleared_url: str = ""
        self._reaper_task: asyncio.Task[None] | None = None

    # ------------------------------------------------------------------
    # Real-Time WebSocket Event Bus (`/ws/events`)
    # ------------------------------------------------------------------

    async def broadcast_event(self, event_type: str, data: dict[str, Any]) -> None:
        if not self._ws_subscribers:
            return
        msg = {"type": event_type, "timestamp": round(time.time(), 3), **data}
        stale: list[WebSocket] = []
        for ws in list(self._ws_subscribers):
            try:
                await ws.send_json(msg)
            except Exception:
                stale.append(ws)
        for ws in stale:
            self._ws_subscribers.discard(ws)

    async def _on_mouse_trajectory(self, traj: dict[str, Any]) -> None:
        await self.broadcast_event("mouse_trajectory", traj)

    def _enable_subreaper(self) -> None:
        """Enable Linux `PR_SET_CHILD_SUBREAPER` so double-forked grandchildren are reaped cleanly."""
        try:
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            libc.prctl(36, 1, 0, 0, 0)  # PR_SET_CHILD_SUBREAPER = 36
        except Exception:
            pass

    def _reap_reparented_zombies(self) -> int:
        """Reap reparented zombie (`state == 'Z'`) grandchildren without touching active asyncio children."""
        if not os.path.isdir("/proc"):
            return 0
        my_pid = os.getpid()
        tracked: set[int] = set()
        for p in (
            self.chrome_launcher.proc,
            self.wayvnc._proc,
            self.traces._current_rec_proc,
            *(j.get("proc") for j in self._bg_jobs.values()),
        ):
            if p is not None and p.returncode is None:
                tracked.add(p.pid)
        reaped = 0
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            zpid = int(entry)
            if zpid in tracked or zpid == my_pid:
                continue
            try:
                with open(f"/proc/{zpid}/stat", "r", encoding="utf-8", errors="ignore") as fh:
                    raw = fh.read()
                rp = raw.rfind(")")
                if rp == -1:
                    continue
                fields = raw[rp + 2 :].split()
                if len(fields) >= 2 and fields[0] == "Z" and int(fields[1]) == my_pid:
                    wpid, _ = os.waitpid(zpid, os.WNOHANG)
                    if wpid == zpid:
                        reaped += 1
            except (ChildProcessError, OSError, ValueError):
                continue
        return reaped

    async def _reaper_loop(self) -> None:
        try:
            while True:
                await asyncio.sleep(0.5)
                self._reap_reparented_zombies()
        except asyncio.CancelledError:
            return

    async def startup(self) -> None:
        self._enable_subreaper()
        self._reaper_task = asyncio.create_task(self._reaper_loop())
        sw, sh = await self.sway.get_screen_size()
        self.coords.set_screen_size(sw, sh)
        await self.input_client.set_extent(sw, sh)
        if os.environ.get("GHOSTDESK_RING_RECORDER", "1") not in ("0", "false", "no"):
            await self.traces.start_ring_recorder(self.sway.default_output)

    async def shutdown(self) -> None:
        if self._reaper_task is not None:
            self._reaper_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._reaper_task
            self._reaper_task = None
        await self.traces.stop_ring_recorder()
        await self.wayvnc.stop_now()
        await self.app_launcher.cleanup_all()
        if self.browser.is_running:
            await self.browser.stop()
        await self.input_client.close()
        self._reap_reparented_zombies()

    # ------------------------------------------------------------------
    # Unified Perception (`Perceive -> @e1..@eN`)
    # ------------------------------------------------------------------

    @staticmethod
    def _normalize_active_window_dict(win: dict[str, Any] | None) -> dict[str, Any]:
        if not win:
            return {}
        d = dict(win)
        d.setdefault("title", str(win.get("name") or ""))
        return d

    @staticmethod
    def _dedup_merge_elements(primary: list[UIElement], secondary: list[UIElement]) -> list[UIElement]:
        merged = list(primary)
        for cand in secondary:
            duplicate = False
            for ex in merged:
                iou, c_in_ex = compute_iou_and_containment(cand.bbox_screen, ex.bbox_screen)
                if iou > 0.45 or (c_in_ex > 0.70 and cand.source in ("ocr", "vision")):
                    duplicate = True
                    break
            if not duplicate:
                merged.append(cand)
        return merged

    async def observe(
        self,
        mode: str = "auto",
        include_screenshot: bool = False,
        som: bool = False,
        max_elements: int = 120,
    ) -> ObservationSnapshot:
        req_mode = (mode or "auto").lower().strip()
        cap = max(1, min(int(max_elements or 120), 250))

        sw, sh = await self.sway.get_screen_size()
        self.coords.set_screen_size(sw, sh)

        windows = await self.sway.list_windows()
        active_win = next((w for w in windows if w.get("focused")), windows[0] if windows else None)
        active_win_norm = self._normalize_active_window_dict(active_win)

        app_label = f"{(active_win or {}).get('app_id') or ''} {(active_win or {}).get('window_class') or ''}".lower()
        chrome_focused = self.browser.is_running and (
            active_win is None
            or any(k in app_label for k in ("chrome", "chromium"))
        )
        # Detect native GTK file-chooser / modal portal floating over Chrome (Pitfall 7)
        win_title_low = str((active_win or {}).get("name") or "").strip().lower()
        is_file_dialog_title = any(
            t in win_title_low
            for t in (
                "open file",
                "open files",
                "save file",
                "save as",
                "choose file",
                "打开文件",
                "保存文件",
                "选择文件",
            )
        )
        has_native_dialog_over_chrome = bool(
            active_win
            and active_win.get("floating")
            and (not any(k in app_label for k in ("chrome", "chromium")) or is_file_dialog_title)
        )

        elements: list[UIElement] = []
        browser_state: dict[str, Any] = await self.browser.get_browser_state()
        if browser_state.get("tab_id") and "active_tab_id" not in browser_state:
            browser_state["active_tab_id"] = browser_state["tab_id"]

        needs_human = False
        needs_human_reason = ""
        mode_used = req_mode
        screenshot_bytes: bytes | None = None

        async def _ensure_screenshot() -> bytes:
            nonlocal screenshot_bytes
            if screenshot_bytes is None:
                screenshot_bytes, (cw, ch) = await self.sway.capture_screenshot(allow_placeholder=True)
                self.last_screenshot_bytes = screenshot_bytes
                self.coords.set_screen_size(cw, ch)
            return screenshot_bytes

        def _active_roi() -> list[int] | None:
            if active_win:
                r = active_win.get("rect") or {}
                rw, rh = int(r.get("width", 0)), int(r.get("height", 0))
                if rw > 16 and rh > 16:
                    return [int(r.get("x", 0)), int(r.get("y", 0)), rw, rh]
            return None

        if req_mode in ("auto", "browser") and (
            req_mode == "browser" or (chrome_focused and not has_native_dialog_over_chrome)
        ):
            b_els, b_state, nh, nh_reason = await self.browser.observe(max_elements=cap)
            if b_state.get("tab_id"):
                b_state["active_tab_id"] = b_state["tab_id"]
            browser_state = b_state
            elements = b_els
            needs_human = nh
            needs_human_reason = nh_reason
            mode_used = f"browser_{self.browser.mode}"

            # Also check if Chrome spawned a native GTK file-chooser dialog via AT-SPI2
            dialog_els, _ = await self.atspi.collect(
                sway_windows=windows,
                exclude_chrome=True,
                screen_size=(sw, sh),
            )
            if dialog_els:
                elements = self._dedup_merge_elements(dialog_els, elements)

            # Fallback to L3 RapidOCR + L4 Vision icon candidates if page is <canvas>/WebGL (< 3 interactive nodes)
            interactive_cnt = sum(1 for e in elements if e.role in INTERACTIVE_BROWSER_ROLES)
            if interactive_cnt < 3:
                raw_png = await _ensure_screenshot()
                roi = _active_roi()
                ocr_els, _ = await self.ocr.recognize(raw_png, roi=roi)
                elements = self._dedup_merge_elements(elements, ocr_els)
                icon_els = self.som.detect_icon_candidates(raw_png, existing_elements=elements, roi=roi)
                elements = self._dedup_merge_elements(elements, icon_els)
                mode_used = f"{mode_used}+ocr+vision"

        elif req_mode in ("auto", "desktop"):
            atspi_els, atspi_meta = await self.atspi.collect(
                sway_windows=windows,
                exclude_chrome=False,
                screen_size=(sw, sh),
            )
            elements = atspi_els
            mode_used = "desktop_atspi"
            interactive_cnt = sum(1 for e in elements if e.role in ATSPI_INTERACTIVE_ROLES)
            if interactive_cnt < 3 and not atspi_meta.get("timed_out"):
                raw_png = await _ensure_screenshot()
                ocr_els, _ = await self.ocr.recognize(raw_png, roi=_active_roi())
                elements = self._dedup_merge_elements(elements, ocr_els)
                mode_used = "desktop_atspi+ocr"

        elif req_mode == "ocr":
            raw_png = await _ensure_screenshot()
            ocr_els, _ = await self.ocr.recognize(raw_png, roi=_active_roi())
            elements = ocr_els
            mode_used = "ocr"

        elif req_mode == "visual":
            raw_png = await _ensure_screenshot()
            roi = _active_roi()
            if chrome_focused and self.browser.is_running:
                b_els, b_state, nh, nh_reason = await self.browser.observe(max_elements=cap)
                if b_state.get("tab_id"):
                    b_state["active_tab_id"] = b_state["tab_id"]
                browser_state = b_state
                elements = b_els
                needs_human = nh
                needs_human_reason = nh_reason
            else:
                atspi_els, _ = await self.atspi.collect(sway_windows=windows, screen_size=(sw, sh))
                elements = atspi_els

            ocr_els, _ = await self.ocr.recognize(raw_png, roi=roi)
            elements = self._dedup_merge_elements(elements, ocr_els)
            icon_els = self.som.detect_icon_candidates(raw_png, existing_elements=elements, roi=roi)
            elements = self._dedup_merge_elements(elements, icon_els)
            mode_used = "visual_som"
        else:
            raise HTTPException(status_code=400, detail=f"Unsupported observe mode: {req_mode!r}")

        # Assign sequential @e1 .. @eN handles within budget
        elements = elements[:cap]
        for idx, el in enumerate(elements, start=1):
            el.ref = f"@e{idx}"
            el.name = sanitize_untrusted_text(el.name, 140)
            if el.value is not None:
                el.value = sanitize_untrusted_text(str(el.value), 120)

        # Re-run HITL challenge scan across final merged element set (covers OCR/AT-SPI challenges too)
        if not needs_human:
            nh2, reason2 = detect_hitl_challenge(
                str(browser_state.get("url") or ""),
                str(browser_state.get("title") or active_win_norm.get("title") or ""),
                elements,
            )
            if nh2:
                needs_human = True
                needs_human_reason = reason2

        cur_url = str(browser_state.get("url") or "")
        if self._human_cleared_url and cur_url and cur_url != self._human_cleared_url:
            self._human_cleared_url = ""
        if needs_human and self._human_cleared_url and cur_url == self._human_cleared_url:
            needs_human = False
            needs_human_reason = ""

        if needs_human and self.action_lock.mode == ControlMode.AI_AUTO.value:
            self.action_lock.set_mode(ControlMode.NEEDS_HUMAN.value, reason=needs_human_reason)
            await self.broadcast_event(
                "needs_human",
                {"control_mode": self.action_lock.mode, "reason": needs_human_reason},
            )

        raw_table = "\n".join(el.compact_line() for el in elements)
        compact_table = wrap_untrusted_page_block(raw_table)

        screenshot_b64: str | None = None
        if include_screenshot or som:
            raw_png = await _ensure_screenshot()
            if som:
                out_png, out_w, out_h = self.som.annotate(raw_png, elements, max_width=1280)
            else:
                out_png, out_w, out_h = self.som.resize_image(raw_png, max_width=1280)
            self.last_screenshot_scale_size = (out_w, out_h)
            screenshot_b64 = base64.b64encode(out_png).decode("ascii")

        snap_id = f"snap_{uuid.uuid4().hex[:10]}"
        snapshot = ObservationSnapshot(
            snapshot_id=snap_id,
            timestamp=round(time.time(), 3),
            mode_used=mode_used,
            screen_size=[self.coords.screen_w, self.coords.screen_h],
            control_mode=self.action_lock.mode,
            active_window=active_win_norm,
            browser_state=browser_state,
            elements=elements,
            compact_table=compact_table,
            needs_human=needs_human or (self.action_lock.mode == ControlMode.NEEDS_HUMAN.value),
            needs_human_reason=needs_human_reason or self.action_lock.needs_human_reason,
            screenshot_b64=screenshot_b64,
            screenshot_mime="image/png",
        )

        self._snapshots[snap_id] = (self.action_lock.stale_snapshot_epoch, snapshot)
        while len(self._snapshots) > 8:
            self._snapshots.popitem(last=False)
        self.latest_snapshot = snapshot

        await self.broadcast_event(
            "overlay_elements",
            {
                "snapshot_id": snap_id,
                "mode_used": mode_used,
                "screen_size": snapshot.screen_size,
                "elements": [e.to_dict() for e in elements],
            },
        )
        return snapshot

    # ------------------------------------------------------------------
    # Target Grounding (`@eN`, semantic text, or `(x, y)`) + Pre-Action Drift Check
    # ------------------------------------------------------------------

    def _lookup_ref(self, ref: str, snapshot_id: str | None = None) -> UIElement:
        norm_ref = ref.strip()
        if not norm_ref.startswith("@"):
            norm_ref = f"@{norm_ref}"

        snap: ObservationSnapshot | None = None
        if snapshot_id:
            pair = self._snapshots.get(snapshot_id)
            if pair is None:
                raise HTTPException(status_code=409, detail=f"Unknown or expired snapshot_id {snapshot_id!r}; call observe first.")
            epoch, snap = pair
            if epoch != self.action_lock.stale_snapshot_epoch:
                raise HTTPException(
                    status_code=409,
                    detail=f"Snapshot {snapshot_id!r} is stale after human takeover; call observe first.",
                )
        else:
            if self.latest_snapshot is None:
                raise HTTPException(status_code=409, detail="No active observation snapshot; call observe first.")
            pair = self._snapshots.get(self.latest_snapshot.snapshot_id)
            if pair and pair[0] != self.action_lock.stale_snapshot_epoch:
                raise HTTPException(
                    status_code=409,
                    detail="Latest snapshot is stale after human takeover; call observe first.",
                )
            snap = self.latest_snapshot

        for el in snap.elements:
            if el.ref == norm_ref:
                return el
        raise HTTPException(status_code=404, detail=f"Element ref {norm_ref!r} not found in snapshot {snap.snapshot_id}")

    async def _resolve_target(
        self,
        ref: str | None = None,
        text: str | None = None,
        x: float | None = None,
        y: float | None = None,
        coord_space: str = "screen",
        snapshot_id: str | None = None,
        cadence: str = "normal",
    ) -> tuple[list[int] | None, tuple[float, float] | None, UIElement | None]:
        """Resolve `ref` / `text` / `(x, y)` into `(bbox_screen, explicit_xy, matched_element)`."""
        matched: UIElement | None = None

        if ref:
            matched = self._lookup_ref(ref, snapshot_id=snapshot_id)
        elif text:
            if self.latest_snapshot is None:
                await self.observe(mode="auto")
            assert self.latest_snapshot is not None
            needle = text.strip().lower()
            needle_nospace = re.sub(r"\s+", "", needle)
            # Exact name match first, then substring match, then whitespace-normalized OCR match
            exact_hits = [e for e in self.latest_snapshot.elements if e.name.strip().lower() == needle]
            sub_hits = [
                e
                for e in self.latest_snapshot.elements
                if needle in e.name.lower() or (e.value and needle in str(e.value).lower())
            ]
            nospace_hits = (
                [
                    e
                    for e in self.latest_snapshot.elements
                    if needle_nospace in re.sub(r"\s+", "", e.name.lower())
                    or (e.value and needle_nospace in re.sub(r"\s+", "", str(e.value).lower()))
                ]
                if needle_nospace
                else []
            )
            pool = exact_hits or sub_hits or nospace_hits
            if not pool:
                raise HTTPException(status_code=404, detail=f"No visible UI element matching text {text!r}")
            pool.sort(key=lambda e: (0 if e.role in INTERACTIVE_BROWSER_ROLES or e.role in ATSPI_INTERACTIVE_ROLES else 1))
            matched = pool[0]

        if matched is not None:
            # Pre-action drift check & offscreen auto-scroll!
            if matched.source == ElementSource.CDP_AX.value:
                matched = await self.browser.prepare_element_for_action(matched, cadence=cadence)
            elif matched.source == ElementSource.ATSPI.value:
                wins = await self.sway.list_windows()
                relocated = await self.atspi.relocate_element(matched.backend_handle, sway_windows=wins)
                if relocated is not None:
                    matched.bbox_screen = relocated
                    matched.center = [relocated[0] + relocated[2] // 2, relocated[1] + relocated[3] // 2]
            return (matched.bbox_screen, None, matched)

        if x is not None and y is not None:
            if coord_space in ("auto", "vlm", "screenshot") and self.last_screenshot_scale_size:
                sx, sy = self.coords.vlm_to_screen([float(x), float(y)], self.last_screenshot_scale_size)
                return (None, (float(sx), float(sy)), None)
            return (None, (float(x), float(y)), None)

        return (None, None, None)

    async def _post_verify_context(self) -> tuple[dict[str, Any], list[UIElement], bool, str]:
        """Lightweight post-action structural probe for `VerifyEngine`."""
        if self.browser.is_running and self.browser.mode == "stealth_cdp":
            els, bstate, nh, nh_reason = await self.browser.observe(max_elements=80)
            return (bstate, els, nh, nh_reason)
        wins = await self.sway.list_windows()
        els, _ = await self.atspi.collect(sway_windows=wins, screen_size=(self.coords.screen_w, self.coords.screen_h))
        bstate = await self.browser.get_browser_state()
        nh, nh_reason = detect_hitl_challenge(str(bstate.get("url") or ""), str(bstate.get("title") or ""), els)
        return (bstate, els, nh, nh_reason)

    async def execute_action(
        self,
        op_name: str,
        args: dict[str, Any],
        allow_during_human_takeover: bool = False,
    ) -> dict[str, Any]:
        """Execute an action inside `ActionLock` with pre-capture, humanized input, Verify, & Trace."""
        if self.action_lock.blocks_ai_actions and not allow_during_human_takeover:
            reason = self.action_lock.needs_human_reason or f"Desktop is currently in {self.action_lock.mode} mode"
            verify = VerifyResult(
                settled=True,
                changed=False,
                warnings=[reason],
                needs_human=True,
                needs_human_reason=reason,
            )
            return {
                "ok": False,
                "status": "needs_human",
                "needs_human": True,
                "control_mode": self.action_lock.mode,
                "reason": reason,
                "verify": verify.to_dict(),
            }

        async with self.action_lock.serial_lock:
            if self.action_lock.blocks_ai_actions and not allow_during_human_takeover:
                reason = self.action_lock.needs_human_reason or f"Desktop is in {self.action_lock.mode} mode"
                return {
                    "ok": False,
                    "status": "needs_human",
                    "needs_human": True,
                    "control_mode": self.action_lock.mode,
                    "reason": reason,
                }

            t0 = time.perf_counter()
            cadence = str(args.get("cadence") or "normal")
            bstate_pre = await self.browser.get_browser_state()
            awin_pre = await self.sway.get_active_window()
            pre_els = self.latest_snapshot.elements if self.latest_snapshot else []
            pre_state = await self.verify_engine.capture_pre_state(
                browser_state=bstate_pre,
                active_window=awin_pre,
                elements=pre_els,
            )

            await self.broadcast_event("action_started", {"op": op_name, "args": args})

            resolved_meta: dict[str, Any] = {}
            act_detail: dict[str, Any] = {}

            try:
                if op_name == "click":
                    bbox, xy, el = await self._resolve_target(
                        ref=args.get("ref"),
                        text=args.get("text"),
                        x=args.get("x"),
                        y=args.get("y"),
                        coord_space=str(args.get("coord_space") or "auto"),
                        snapshot_id=args.get("snapshot_id"),
                        cadence=cadence,
                    )
                    if bbox is None and xy is None:
                        raise HTTPException(status_code=400, detail="click requires ref, text, or (x, y)")
                    resolved_meta = {
                        "ref": el.ref if el else args.get("ref"),
                        "name": el.name if el else args.get("text"),
                        "bbox_screen": bbox,
                        "xy": list(xy) if xy else None,
                    }

                    backend = str(args.get("input_backend") or "compositor").lower()
                    if (
                        backend == "cdp"
                        and self.chrome_launcher.cdp is not None
                        and self.chrome_launcher.cdp.is_connected
                        and el is not None
                        and el.bbox_viewport is not None
                    ):
                        # Explicit opt-in CDP Input.dispatchMouseEvent path for pure speed tests
                        _, sid, _ = await self.browser._ensure_active_page_session(self.chrome_launcher.cdp)
                        vx = el.bbox_viewport[0] + el.bbox_viewport[2] * 0.5
                        vy = el.bbox_viewport[1] + el.bbox_viewport[3] * 0.5
                        btn = str(args.get("button") or "left")
                        await self.chrome_launcher.cdp.send(
                            "Input.dispatchMouseEvent",
                            {"type": "mouseMoved", "x": vx, "y": vy},
                            session_id=sid,
                        )
                        await self.chrome_launcher.cdp.send(
                            "Input.dispatchMouseEvent",
                            {"type": "mousePressed", "x": vx, "y": vy, "button": btn, "clickCount": 1},
                            session_id=sid,
                        )
                        await self.chrome_launcher.cdp.send(
                            "Input.dispatchMouseEvent",
                            {"type": "mouseReleased", "x": vx, "y": vy, "button": btn, "clickCount": 1},
                            session_id=sid,
                        )
                        act_detail = {"input_backend": "cdp", "viewport_xy": [round(vx, 2), round(vy, 2)]}
                    else:
                        act_detail = await self.input_client.click(
                            bbox_screen=bbox,
                            x=xy[0] if xy else None,
                            y=xy[1] if xy else None,
                            button=str(args.get("button") or "left"),
                            clicks=int(args.get("clicks") or 1),
                            modifiers=list(args.get("modifiers") or []),
                            exact=bool(args.get("exact", False)),
                            cadence=cadence,
                        )

                elif op_name == "hover":
                    bbox, xy, el = await self._resolve_target(
                        ref=args.get("ref"),
                        text=args.get("text"),
                        x=args.get("x"),
                        y=args.get("y"),
                        coord_space=str(args.get("coord_space") or "auto"),
                        snapshot_id=args.get("snapshot_id"),
                        cadence=cadence,
                    )
                    if bbox is None and xy is None:
                        raise HTTPException(status_code=400, detail="hover requires ref, text, or (x, y)")
                    resolved_meta = {"ref": el.ref if el else None, "bbox_screen": bbox, "xy": list(xy) if xy else None}
                    act_detail = await self.input_client.hover(
                        bbox_screen=bbox,
                        x=xy[0] if xy else None,
                        y=xy[1] if xy else None,
                        exact=bool(args.get("exact", False)),
                        cadence=cadence,
                    )

                elif op_name == "type":
                    if args.get("ref") or (args.get("x") is not None and args.get("y") is not None):
                        bbox, xy, el = await self._resolve_target(
                            ref=args.get("ref"),
                            x=args.get("x"),
                            y=args.get("y"),
                            coord_space=str(args.get("coord_space") or "auto"),
                            snapshot_id=args.get("snapshot_id"),
                            cadence=cadence,
                        )
                        resolved_meta = {"ref": el.ref if el else args.get("ref"), "bbox_screen": bbox}
                        await self.input_client.click(
                            bbox_screen=bbox,
                            x=xy[0] if xy else None,
                            y=xy[1] if xy else None,
                            cadence=cadence,
                        )
                        await asyncio.sleep(0.05)

                    raw_type_text = str(args.get("text") or "")
                    if raw_type_text.startswith("/workspace/") and not os.path.exists("/workspace"):
                        mapped_cand = (self.workspace_dir / raw_type_text[len("/workspace/") :]).resolve()
                        if str(mapped_cand).startswith(str(self.workspace_dir.resolve())) and mapped_cand.exists():
                            raw_type_text = str(mapped_cand)
                    act_detail = await self.input_client.type_text(
                        text=raw_type_text,
                        strategy=str(args.get("strategy") or "auto"),
                        cadence=cadence,
                        clear_first=bool(args.get("clear_first", False)),
                        submit=bool(args.get("submit", False)),
                    )

                elif op_name == "press":
                    keys = str(args.get("keys") or "")
                    if not keys:
                        raise HTTPException(status_code=400, detail="press requires non-empty 'keys'")
                    resolved_meta = {"keys": keys}
                    act_detail = await self.input_client.press(
                        keys=keys,
                        hold_ms=args.get("hold_ms"),
                        cadence=cadence,
                    )

                elif op_name == "scroll":
                    bbox, xy, el = await self._resolve_target(
                        ref=args.get("ref"),
                        x=args.get("x"),
                        y=args.get("y"),
                        snapshot_id=args.get("snapshot_id"),
                        cadence=cadence,
                    )
                    resolved_meta = {"ref": el.ref if el else args.get("ref"), "bbox_screen": bbox}
                    act_detail = await self.input_client.scroll(
                        dx=float(args.get("dx") or 0),
                        dy=float(args.get("dy") or 0),
                        bbox_screen=bbox,
                        x=xy[0] if xy else None,
                        y=xy[1] if xy else None,
                        cadence=cadence,
                    )

                elif op_name == "drag":
                    fbbox, fxy, fel = await self._resolve_target(
                        ref=args.get("from_ref"),
                        x=args.get("from_x"),
                        y=args.get("from_y"),
                        snapshot_id=args.get("snapshot_id"),
                        cadence=cadence,
                    )
                    tbbox, txy, tel = await self._resolve_target(
                        ref=args.get("to_ref"),
                        x=args.get("to_x"),
                        y=args.get("to_y"),
                        snapshot_id=args.get("snapshot_id"),
                        cadence=cadence,
                    )
                    if (fbbox is None and fxy is None) or (tbbox is None and txy is None):
                        raise HTTPException(
                            status_code=400,
                            detail="drag requires (from_ref or from_x/from_y) and (to_ref or to_x/to_y)",
                        )
                    resolved_meta = {
                        "from_ref": fel.ref if fel else args.get("from_ref"),
                        "to_ref": tel.ref if tel else args.get("to_ref"),
                    }
                    act_detail = await self.input_client.drag(
                        from_bbox=fbbox,
                        from_x=fxy[0] if fxy else None,
                        from_y=fxy[1] if fxy else None,
                        to_bbox=tbbox,
                        to_x=txy[0] if txy else None,
                        to_y=txy[1] if txy else None,
                        button=str(args.get("button") or "left"),
                        hold_ms=int(args.get("hold_ms") or 80),
                        cadence=cadence,
                    )
                else:
                    raise HTTPException(status_code=400, detail=f"Unknown action op {op_name!r}")

            except Exception as exc:
                latency_ms = (time.perf_counter() - t0) * 1000.0
                rec_name = await self.traces.seal_failure_recording(prefix=f"failure_{op_name}")
                err_msg = exc.detail if isinstance(exc, HTTPException) else str(exc)
                trace_entry = self.traces.record_step(
                    op=op_name,
                    args=args,
                    resolved_target=resolved_meta,
                    latency_ms=latency_ms,
                    before_png=pre_state.raw_png,
                    status="error",
                    error=str(err_msg),
                    recording_name=rec_name,
                )
                await self.broadcast_event(
                    "trace_added",
                    {k: v for k, v in trace_entry.items() if not k.startswith("thumb_")},
                )
                raise

            verify_res, after_png = await self.verify_engine.verify_post_action(
                pre_state,
                post_context_fn=self._post_verify_context,
                expect_change=(op_name != "hover"),
            )
            self.last_screenshot_bytes = after_png

            if (
                verify_res.needs_human
                and self._human_cleared_url
                and verify_res.url_after == self._human_cleared_url
            ):
                verify_res.needs_human = False
                verify_res.needs_human_reason = ""

            if verify_res.needs_human and self.action_lock.mode == ControlMode.AI_AUTO.value:
                self.action_lock.set_mode(
                    ControlMode.NEEDS_HUMAN.value,
                    reason=verify_res.needs_human_reason,
                )
                await self.broadcast_event(
                    "needs_human",
                    {"control_mode": self.action_lock.mode, "reason": verify_res.needs_human_reason},
                )

            rec_name: str | None = None
            if not verify_res.changed and op_name == "click" and bool(args.get("seal_on_unchanged", False)):
                rec_name = await self.traces.seal_failure_recording(prefix="unchanged_click")

            latency_ms = (time.perf_counter() - t0) * 1000.0
            verify_dict = verify_res.to_dict()
            trace_entry = self.traces.record_step(
                op=op_name,
                args=args,
                resolved_target=resolved_meta,
                latency_ms=latency_ms,
                verify_dict=verify_dict,
                before_png=pre_state.raw_png,
                after_png=after_png,
                status="needs_human" if verify_res.needs_human else "ok",
                recording_name=rec_name,
            )

            await self.broadcast_event("action_verified", {"op": op_name, "verify": verify_dict})
            await self.broadcast_event(
                "trace_added",
                {k: v for k, v in trace_entry.items() if not k.startswith("thumb_")},
            )

            return {
                "ok": True,
                "status": "needs_human" if verify_res.needs_human else "ok",
                "op": op_name,
                "control_mode": self.action_lock.mode,
                "action": act_detail,
                "target": resolved_meta,
                "verify": verify_dict,
                "recording": rec_name,
            }

    # ------------------------------------------------------------------
    # Confined `/workspace` File Staging & Terminal Execution
    # ------------------------------------------------------------------

    def stage_files(self, body: dict[str, Any]) -> dict[str, Any]:
        """Strictly confine `list` / `upload` / `download` / `delete` inside `self.workspace_dir`."""
        ws_root = self.workspace_dir.resolve()
        action = str(body.get("action") or "list").strip().lower()
        box = str(body.get("box") or "uploads").strip().lower()

        if box == "uploads":
            base_dir = (ws_root / "uploads").resolve()
        elif box == "downloads":
            base_dir = (ws_root / "downloads").resolve()
        elif box == "workspace":
            base_dir = ws_root
        else:
            raise HTTPException(status_code=400, detail=f"Unsupported box {box!r}")

        base_dir.mkdir(parents=True, exist_ok=True)

        def _ensure_confined(p: Path) -> Path:
            resolved = p.resolve()
            if resolved != ws_root and not str(resolved).startswith(str(ws_root) + os.sep):
                raise HTTPException(status_code=403, detail="Path traversal outside /workspace is forbidden")
            return resolved

        _ensure_confined(base_dir)

        if action == "list":
            items: list[dict[str, Any]] = []
            for entry in sorted(base_dir.iterdir(), key=lambda e: e.name):
                if entry.name.startswith("."):
                    continue
                try:
                    resolved = _ensure_confined(entry)
                    st = resolved.stat()
                except Exception:
                    continue
                rel = resolved.relative_to(ws_root).as_posix()
                items.append(
                    {
                        "name": entry.name,
                        "is_dir": resolved.is_dir(),
                        "size_bytes": int(st.st_size),
                        "mtime": round(float(st.st_mtime), 3),
                        "detected_mime": (
                            "inode/directory" if resolved.is_dir() else _sniff_file_mime(str(resolved))
                        ),
                        "container_path": f"/workspace/{rel}",
                        "sandbox_path": str(resolved),
                    }
                )
            return {"ok": True, "box": box, "files": items}

        raw_rel = str(body.get("filename") or body.get("path") or "").strip()
        if not raw_rel:
            raise HTTPException(status_code=400, detail="filename or path is required")

        # Reject explicit parent traversal attempts immediately
        norm_parts = Path(raw_rel).parts
        if ".." in norm_parts:
            raise HTTPException(status_code=403, detail="Path traversal ('..') is forbidden")

        if raw_rel.startswith("/workspace/"):
            sub_rel = raw_rel[len("/workspace/") :].lstrip("/")
            candidate = ws_root / sub_rel
        elif os.path.isabs(raw_rel):
            candidate = Path(raw_rel)
        else:
            if box in ("uploads", "downloads") and "/" in raw_rel.replace("\\", "/"):
                raise HTTPException(status_code=403, detail="Nested paths forbidden inside uploads/downloads box")
            candidate = base_dir / raw_rel

        target = _ensure_confined(candidate)
        if target == ws_root or target in (ws_root / "uploads", ws_root / "downloads"):
            raise HTTPException(status_code=400, detail="Target must be a file inside workspace")

        if action == "upload":
            b64 = str(body.get("content_b64") or "")
            try:
                raw_bytes = base64.b64decode(b64, validate=False)
            except Exception as exc:
                raise HTTPException(status_code=400, detail=f"Invalid base64 payload: {exc}") from exc
            if len(raw_bytes) > MAX_STAGE_BYTES:
                raise HTTPException(status_code=413, detail="File exceeds 128 MiB stage limit")

            _ensure_confined(target.parent)
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp_file = target.parent / f".{target.name}.{uuid.uuid4().hex[:6]}.tmp"
            tmp_file.write_bytes(raw_bytes)
            tmp_file.replace(target)
            rel = target.relative_to(ws_root).as_posix()
            return {
                "ok": True,
                "action": "upload",
                "filename": target.name,
                "size_bytes": len(raw_bytes),
                "container_path": f"/workspace/{rel}",
                "sandbox_path": str(target),
            }

        if action == "download":
            if not target.is_file():
                raise HTTPException(status_code=404, detail=f"File not found: {target.name}")
            data = target.read_bytes()
            if len(data) > MAX_STAGE_BYTES:
                raise HTTPException(status_code=413, detail="File exceeds 128 MiB stage limit")
            return {
                "ok": True,
                "action": "download",
                "filename": target.name,
                "size_bytes": len(data),
                "content_b64": base64.b64encode(data).decode("ascii"),
            }

        if action == "delete":
            if not target.exists():
                return {"ok": False, "action": "delete", "filename": target.name, "deleted": False}
            if target.is_dir():
                raise HTTPException(status_code=400, detail="Deleting directories is not permitted")
            target.unlink()
            return {"ok": True, "action": "delete", "filename": target.name, "deleted": True}

        raise HTTPException(status_code=400, detail=f"Unsupported file stage action {action!r}")

    async def terminal_exec(self, body: dict[str, Any]) -> dict[str, Any]:
        """Run a sync or background shell/argv command confined within `self.workspace_dir`."""
        job_id = str(body.get("job_id") or "").strip()
        if job_id and not body.get("command") and not body.get("argv"):
            job = self._bg_jobs.get(job_id)
            if not job:
                raise HTTPException(status_code=404, detail=f"Unknown background job_id {job_id!r}")
            proc: asyncio.subprocess.Process = job["proc"]
            return {
                "ok": True,
                "job_id": job_id,
                "running": proc.returncode is None,
                "returncode": proc.returncode,
                "stdout": "".join(job["stdout"])[-16384:],
                "stderr": "".join(job["stderr"])[-16384:],
            }

        ws_root = self.workspace_dir.resolve()
        raw_cwd = str(body.get("cwd") or str(ws_root))
        if raw_cwd == "/workspace":
            cwd_path = ws_root
        elif raw_cwd.startswith("/workspace/"):
            cwd_path = (ws_root / raw_cwd[len("/workspace/") :]).resolve()
        else:
            cwd_path = (ws_root / raw_cwd).resolve() if not os.path.isabs(raw_cwd) else Path(raw_cwd).resolve()

        if cwd_path != ws_root and not str(cwd_path).startswith(str(ws_root) + os.sep):
            raise HTTPException(status_code=403, detail="terminal_exec cwd must reside inside /workspace")
        cwd_path.mkdir(parents=True, exist_ok=True)

        argv = body.get("argv")
        command = body.get("command")
        if argv and isinstance(argv, list):
            cmd_list = [str(x) for x in argv]
            use_shell = False
        elif command:
            cmd_str = str(command)
            cmd_list = (
                ["/bin/bash", "--noprofile", "--norc", "-c", cmd_str]
                if shutil.which("bash")
                else ["/bin/sh", "-c", cmd_str]
            )
            use_shell = False
        else:
            raise HTTPException(status_code=400, detail="Either command or argv is required")
        _ = use_shell

        timeout_ms = max(100, min(int(body.get("timeout_ms") or 60000), 600000))
        background = bool(body.get("background", False))

        exec_env = {k: v for k, v in os.environ.items() if k not in ("BASH_ENV", "ENV")}
        exec_env["WORKSPACE"] = str(ws_root)
        proc = await asyncio.create_subprocess_exec(
            *cmd_list,
            cwd=str(cwd_path),
            env=exec_env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )

        if background:
            jid = job_id or f"job_{uuid.uuid4().hex[:8]}"
            out_chunks: collections.deque[str] = collections.deque(maxlen=128)
            err_chunks: collections.deque[str] = collections.deque(maxlen=128)
            self._bg_jobs[jid] = {"proc": proc, "stdout": out_chunks, "stderr": err_chunks}

            async def _drain(stream: asyncio.StreamReader | None, sink: collections.deque[str]) -> None:
                if stream is None:
                    return
                while True:
                    chunk = await stream.read(4096)
                    if not chunk:
                        break
                    sink.append(chunk.decode("utf-8", errors="replace"))

            asyncio.create_task(_drain(proc.stdout, out_chunks))
            asyncio.create_task(_drain(proc.stderr, err_chunks))
            return {"ok": True, "background": True, "job_id": jid, "pid": proc.pid}

        t0 = time.perf_counter()
        timed_out = False
        try:
            out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_ms / 1000.0)
        except asyncio.TimeoutError:
            timed_out = True
            with contextlib.suppress(OSError):
                os.killpg(proc.pid, signal.SIGKILL)
            with contextlib.suppress(Exception):
                proc.kill()
            out_b, err_b = await proc.communicate()

        return {
            "ok": not timed_out and (proc.returncode == 0),
            "returncode": proc.returncode,
            "timed_out": timed_out,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            "stdout": out_b.decode("utf-8", errors="replace")[-32768:],
            "stderr": err_b.decode("utf-8", errors="replace")[-32768:],
        }


def create_app(
    daemon: GhostDeskDaemon | None = None,
    daemon_token: str | None = None,
) -> FastAPI:
    """Construct the FastAPI application for the GhostDesk Container Sandbox Daemon."""
    rt = daemon or GhostDeskDaemon(daemon_token=daemon_token)

    @contextlib.asynccontextmanager
    async def _lifespan(_app: FastAPI):
        await rt.startup()
        try:
            yield
        finally:
            await rt.shutdown()

    app = FastAPI(title="GhostDesk Sandbox Runtime Daemon", version="0.1.0", lifespan=_lifespan)
    app.state.daemon = rt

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
            "screen_size": [sw, sh],
            "chrome_running": rt.browser.is_running,
            "browser_mode": rt.browser.mode,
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
            transition = rt.action_lock.set_mode(mode, reason=reason)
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
        snap = await rt.observe(
            mode=str(body.get("mode") or "auto"),
            include_screenshot=bool(body.get("include_screenshot", False)),
            som=bool(body.get("som", False)),
            max_elements=int(body.get("max_elements") or 120),
        )
        return snap.to_dict(include_raw_elements=True)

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
        rt.last_screenshot_bytes = png_bytes

        snap_id: str | None = rt.latest_snapshot.snapshot_id if rt.latest_snapshot else None
        if som:
            if rt.latest_snapshot is None:
                snap = await rt.observe(mode="auto", include_screenshot=False, som=False)
                snap_id = snap.snapshot_id
            els = rt.latest_snapshot.elements if rt.latest_snapshot else []
            reg_off = (int(region[0]), int(region[1])) if region and len(region) == 4 else (0, 0)
            out_png, out_w, out_h = rt.som.annotate(
                png_bytes,
                els,
                max_width=max_width,
                region_offset=reg_off,
            )
        else:
            out_png, out_w, out_h = rt.som.resize_image(png_bytes, max_width=max_width)

        if region is None:
            rt.last_screenshot_scale_size = (out_w, out_h)
        _ = (orig_w, orig_h)
        return {
            "ok": True,
            "image_b64": base64.b64encode(out_png).decode("ascii"),
            "mime": "image/png",
            "width": out_w,
            "height": out_h,
            "screen_size": [orig_w, orig_h],
            "snapshot_id": snap_id,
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

        cropped_png, actual_bbox = rt.som.crop_zoom(png_bytes, target_bbox, padding=padding)
        return {
            "ok": True,
            "image_b64": base64.b64encode(cropped_png).decode("ascii"),
            "mime": "image/png",
            "bbox_screen": actual_bbox,
            "width": actual_bbox[2],
            "height": actual_bbox[3],
        }

    @app.post("/act/click")
    async def act_click(request: Request) -> dict[str, Any]:
        body = await request.json()
        return await rt.execute_action("click", body)

    @app.post("/act/type")
    async def act_type(request: Request) -> dict[str, Any]:
        body = await request.json()
        # Allow Web Desktop Console's `[中文输入]` direct focal typing bar during human takeover
        is_human_bar = bool(body.get("by_human", False)) or (
            rt.action_lock.blocks_ai_actions
            and not body.get("ref")
            and body.get("x") is None
            and body.get("y") is None
            and bool(body.get("allow_human_bar", False))
        )
        return await rt.execute_action("type", body, allow_during_human_takeover=is_human_bar)

    @app.post("/act/press")
    async def act_press(request: Request) -> dict[str, Any]:
        body = await request.json()
        return await rt.execute_action("press", body)

    @app.post("/act/scroll")
    async def act_scroll(request: Request) -> dict[str, Any]:
        body = await request.json()
        return await rt.execute_action("scroll", body)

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
        if len(steps) > 25:
            raise HTTPException(status_code=400, detail="'steps' exceeds max batch size (25)")

        results: list[dict[str, Any]] = []
        default_cadence = str(body.get("cadence") or "fast")
        stop_on_error = bool(body.get("stop_on_error", True))

        for idx, raw_step in enumerate(steps):
            if not isinstance(raw_step, dict):
                continue
            op = str(raw_step.get("action") or raw_step.get("op") or "").strip().lower()
            if op == "wait":
                wait_ms = max(0, min(15000, int(raw_step.get("ms") or raw_step.get("wait_ms") or 200)))
                await asyncio.sleep(wait_ms / 1000.0)
                results.append({"step": idx, "action": "wait", "ok": True, "wait_ms": wait_ms})
                continue
            if op not in ("click", "type", "press", "scroll", "drag", "hover"):
                err_item = {"step": idx, "action": op, "ok": False, "error": f"Unsupported batch action: {op!r}"}
                results.append(err_item)
                if stop_on_error:
                    break
                continue

            step_payload = dict(raw_step)
            step_payload.setdefault("cadence", default_cadence)
            try:
                res = await rt.execute_action(op, step_payload)
                results.append({"step": idx, "action": op, **res})
                if (res.get("status") == "needs_human" or res.get("ok") is False) and stop_on_error:
                    break
            except HTTPException as exc:
                results.append({"step": idx, "action": op, "ok": False, "error": str(exc.detail)})
                if stop_on_error:
                    break

        out: dict[str, Any] = {
            "ok": all(r.get("ok", True) and r.get("status") != "needs_human" for r in results),
            "executed": len(results),
            "results": results,
        }
        if bool(body.get("include_screenshot", False)):
            max_w = int(body.get("max_width") or 1280)
            png_bytes, _ = await rt.sway.capture_screenshot(allow_placeholder=True)
            rt.last_screenshot_bytes = png_bytes
            resized_png, out_w, out_h = rt.som.resize_image(png_bytes, max_width=max_w)
            rt.last_screenshot_scale_size = (out_w, out_h)
            out["image_b64"] = base64.b64encode(resized_png).decode("ascii")
            out["mime"] = "image/png"
            out["width"] = out_w
            out["height"] = out_h
        return out

    @app.post("/browser/open")
    async def browser_open(request: Request) -> dict[str, Any]:
        body = await request.json()
        url = str(body.get("url") or "about:blank")
        new_tab = bool(body.get("new_tab", False))
        mode = str(body.get("mode") or "stealth_cdp")
        wait_until = str(body.get("wait_until") or "settled")
        return await rt.browser.open_url(url=url, new_tab=new_tab, mode=mode, wait_until=wait_until)

    @app.get("/browser/tabs")
    async def browser_tabs() -> dict[str, Any]:
        return await rt.browser.list_tabs()

    @app.post("/browser/switch_tab")
    async def browser_switch_tab(request: Request) -> dict[str, Any]:
        body = await request.json()
        return await rt.browser.switch_tab(
            tab_id=body.get("tab_id"),
            index=body.get("index"),
            close=bool(body.get("close", False)),
        )

    @app.post("/browser/nav")
    async def browser_nav(request: Request) -> dict[str, Any]:
        body = await request.json()
        return await rt.browser.navigate_action(
            action=str(body.get("action") or "reload"),
            url=body.get("url"),
        )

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
        return await rt.browser.stop()

    @app.get("/desktop/windows")
    async def desktop_windows() -> dict[str, Any]:
        wins = await rt.sway.list_windows()
        sw, sh = await rt.sway.get_screen_size()
        return {"ok": True, "windows": wins, "screen_size": [sw, sh]}

    @app.post("/desktop/window_focus")
    async def desktop_window_focus(request: Request) -> dict[str, Any]:
        body = await request.json()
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
            sw, sh = res["screen_size"]
            rt.coords.set_screen_size(sw, sh)
            await rt.input_client.set_extent(sw, sh)
            await rt.broadcast_event("state_changed", {"screen_size": [sw, sh]})
        return res

    @app.post("/desktop/app_launch")
    async def desktop_app_launch(request: Request) -> dict[str, Any]:
        body = await request.json()
        try:
            return await rt.app_launcher.launch(
                command=body.get("command"),
                argv=body.get("argv"),
                app_type=str(body.get("app_type") or "auto"),
                cwd=body.get("cwd"),
                env=body.get("env"),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/desktop/terminal_exec")
    async def desktop_terminal_exec(request: Request) -> dict[str, Any]:
        body = await request.json()
        return await rt.terminal_exec(body)

    @app.get("/desktop/clipboard")
    async def desktop_clipboard_get() -> dict[str, Any]:
        txt = await rt.input_client.get_clipboard_text()
        return {"ok": True, "text": txt}

    @app.post("/desktop/clipboard")
    async def desktop_clipboard_set(request: Request) -> dict[str, Any]:
        body = await request.json()
        txt = str(body.get("text") or "")
        ok = await rt.input_client.set_clipboard_text(txt)
        return {"ok": ok, "length": len(txt)}

    @app.post("/files/stage")
    async def files_stage(request: Request) -> dict[str, Any]:
        body = await request.json()
        return rt.stage_files(body)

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


def main(argv: list[str] | None = None) -> None:
    """CLI entrypoint for `ghostdesk-daemon`."""
    parser = argparse.ArgumentParser(description="GhostDesk Container Sandbox Runtime Daemon")
    parser.add_argument(
        "--host",
        default=os.environ.get("GHOSTDESK_DAEMON_HOST", "127.0.0.1"),
        help="Bind host (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("GHOSTDESK_DAEMON_PORT", "44780")),
        help="Bind port (default: 44780)",
    )
    parser.add_argument(
        "--log-level",
        default=os.environ.get("GHOSTDESK_LOG_LEVEL", "info"),
        help="Logging level (default: info)",
    )
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    app = create_app()
    uvicorn.run(app, host=args.host, port=args.port, log_level=args.log_level.lower())


if __name__ == "__main__":
    main()
