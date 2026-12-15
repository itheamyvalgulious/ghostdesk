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
import contextvars
import ctypes
import hmac
import inspect
import json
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

from ghostdesk.models import (
    ControlMode,
    ElementSource,
    ObservationSnapshot,
    UIElement,
    VerifyResult,
    sniff_file_mime,
)
from ghostdesk.sandbox.browser.adapter import (
    HITL_CHALLENGE_PATTERNS,
    INTERACTIVE_BROWSER_ROLES,
    BrowserAdapter,
    detect_hitl_challenge,
    sanitize_untrusted_text,
    wrap_untrusted_page_block,
)
from ghostdesk.sandbox.browser.launcher import ChromeLauncher
from ghostdesk.sandbox.coords import CoordinateMapper
from ghostdesk.sandbox.desktop.atspi import INTERACTIVE_ROLES as ATSPI_INTERACTIVE_ROLES
from ghostdesk.sandbox.desktop.atspi import (
    AtspiCollector,
    DesktopAppLauncher,
    text_segments_from_accessible,
)
from ghostdesk.sandbox.desktop.ocr import RapidOcrEngine
from ghostdesk.sandbox.desktop.sway import SwayController
from ghostdesk.sandbox.input_client import HumanizedInputClient
from ghostdesk.sandbox.trace import TraceManager
from ghostdesk.sandbox.verify import VerifyEngine
from ghostdesk.sandbox.vision.som import SomAnnotator, compute_iou_and_containment

from ghostdesk.sandbox.daemon_helpers import (
    CONTAINER_ROLES,
    MAX_BATCH_TIMEOUT_S,
    MAX_FOREGROUND_TERMINAL_TIMEOUT_MS,
    TERMINAL_APP_IDS,
    TERMINAL_KILL_GRACE_S,
    _DEDUP_INTERACTIVE_ROLES,
    _FILE_DIALOG_TITLE_HINTS,
    _NATIVE_ROLE_ALIASES,
    _OFFSCREEN_BBOX_RE,
    _native_element_key,
    _rect_clipped_to,
    _rect_intersection_area,
    _rect_intersects,
    _rect_union_area,
    allow_no_auth_from_env,
    cluster_ocr_paragraphs,
    compute_snapshot_freshness,
    css_viewport_point_to_physical,
    daemon_compact_line,
    diff_native_elements,
    element_is_checked,
    filter_elements_by_region,
    filter_text_by_query,
    is_chrome_window_dict,
    is_terminal_window_dict,
    needs_visual_blind_spot,
    normalize_observe_request,
    normalize_verify_mode,
    parse_http_window_id,
    parse_layout_metrics_scroll,
    resolve_batch_timeout_s,
    resolve_observe_channel,
    resolve_scroll_args,
    sanitize_eval_value,
    scroll_target_y,
    search_native_elements,
    select_dialog_window,
    validate_daemon_token,
)
from ghostdesk.sandbox.daemon_routes import create_app as _routes_create_app

logger = logging.getLogger(__name__)

MAX_STAGE_BYTES = 128 * 1024 * 1024  # 128 MiB

# Set by `execute_batch` while it owns `ActionLock.serial_lock` for the whole
# batch: inner steps (same task/context) skip re-acquiring the non-reentrant
# lock, while concurrent actions in other tasks still queue behind the batch.
_SERIAL_HELD_BY_BATCH: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "ghostdesk_serial_held_by_batch", default=False
)


class ExternalChildTracker:
    """Lightweight registry of in-flight asyncio child pids spawned outside the daemon core.

    `swaymsg`/`grim` (sway controller) and `wl-copy`/`wl-paste`/`wtype`/
    one-shot helpers (input client) are direct children of the daemon whose
    exit codes belong to the asyncio child watcher. The subreaper must
    never `waitpid` them, so spawn points register on spawn and unregister
    once the proc is reaped. One tracker instance is created by the daemon
    and injected into both controllers at construction time.
    """

    def __init__(self) -> None:
        self._pids: set[int] = set()

    @staticmethod
    def _pid_of(proc_or_pid: Any) -> int | None:
        pid = getattr(proc_or_pid, "pid", proc_or_pid)
        try:
            value = int(pid)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return None
        return value if value > 0 else None

    def register_proc(self, proc: Any) -> None:
        pid = self._pid_of(proc)
        if pid is not None:
            self._pids.add(pid)

    def unregister_proc(self, proc: Any) -> None:
        pid = self._pid_of(proc)
        if pid is not None:
            self._pids.discard(pid)

    # Generic aliases (controllers duck-type either spelling).
    def register(self, proc_or_pid: Any) -> None:
        self.register_proc(proc_or_pid)

    def unregister(self, proc_or_pid: Any) -> None:
        self.unregister_proc(proc_or_pid)

    def track(self, proc_or_pid: Any) -> None:
        self.register_proc(proc_or_pid)

    def untrack(self, proc_or_pid: Any) -> None:
        self.unregister_proc(proc_or_pid)

    def pids(self) -> set[int]:
        return set(self._pids)

    def __contains__(self, pid: object) -> bool:
        return pid in self._pids

    def __iter__(self):  # type: ignore[no-untyped-def]
        return iter(list(self._pids))

    def __len__(self) -> int:
        return len(self._pids)


class ActionLock:
    """Serial execution lock and 3-state AI / Human control arbitration."""

    def __init__(self, initial_mode: str = ControlMode.AI_AUTO.value) -> None:
        self.mode: str = (
            initial_mode
            if initial_mode in {m.value for m in ControlMode}
            else ControlMode.AI_AUTO.value
        )
        self.needs_human_reason: str = ""
        self.lock_origin: str | None = None
        self.locked_since: float | None = None
        self.serial_lock = asyncio.Lock()
        self.resumed_event = asyncio.Event()
        if self.mode in (ControlMode.AI_AUTO.value, ControlMode.STANDALONE.value):
            self.resumed_event.set()
        self.stale_snapshot_epoch: int = 0

    @property
    def blocks_ai_actions(self) -> bool:
        return self.mode in (ControlMode.HUMAN_TAKEOVER.value, ControlMode.NEEDS_HUMAN.value)

    @property
    def lock_diagnostics(self) -> dict[str, Any]:
        """Diagnostics for blocked/needs_human responses (mirrors host reviewer fields)."""
        locked = self.mode in (ControlMode.NEEDS_HUMAN.value, ControlMode.HUMAN_TAKEOVER.value)
        return {
            "desktop_locked_by_previous_event": locked,
            "lock_origin": self.lock_origin if locked else None,
            "locked_since": self.locked_since if locked else None,
            "unlock_hint": (
                "A human must take over on /ui (takeover) and click [Hand back to AI] before "
                "agent actions resume; do not restart the environment."
                if locked
                else None
            ),
        }

    def set_mode(
        self,
        new_mode: str,
        reason: str = "",
        *,
        origin: str | None = None,
        locked_since: float | None = None,
    ) -> dict[str, Any]:
        valid = {m.value for m in ControlMode}
        if new_mode not in valid:
            raise ValueError(f"Invalid control mode {new_mode!r}; expected one of {sorted(valid)}")

        prev = self.mode
        was_locked = prev in (ControlMode.HUMAN_TAKEOVER.value, ControlMode.NEEDS_HUMAN.value)
        self.mode = new_mode
        if new_mode in (ControlMode.NEEDS_HUMAN.value, ControlMode.HUMAN_TAKEOVER.value):
            self.needs_human_reason = reason or self.needs_human_reason or "Human operator active"
            if not was_locked or origin:
                # Fresh lock (or explicit re-origin from the host reviewer): stamp origin/time.
                # A bare re-assert of the same lock keeps the original origin and time.
                self.lock_origin = origin or f"daemon:{new_mode}"
                self.locked_since = float(locked_since) if locked_since is not None else time.time()
            self.resumed_event.clear()
        else:
            self.needs_human_reason = ""
            self.lock_origin = None
            self.locked_since = None
            if was_locked:
                # Invalidate pre-takeover @eN snapshots so AI re-observes fresh desktop state
                self.stale_snapshot_epoch += 1
            self.resumed_event.set()

        return {
            "previous_mode": prev,
            "control_mode": self.mode,
            "needs_human": self.mode == ControlMode.NEEDS_HUMAN.value,
            "needs_human_reason": self.needs_human_reason,
            "stale_snapshot_epoch": self.stale_snapshot_epoch,
            **self.lock_diagnostics,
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

    # Bounded retention for completed background jobs (still pollable via
    # `terminal_exec` job_id polls); in-flight jobs are never evicted.
    _BG_JOBS_DONE_MAX = 50

    # Default bounded grace for reaping a killed terminal child (see
    # `TERMINAL_KILL_GRACE_S`); instances/tests may override via the
    # `_terminal_kill_grace_s` attribute.
    _TERMINAL_KILL_GRACE_S = TERMINAL_KILL_GRACE_S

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

        self.daemon_token = validate_daemon_token(
            daemon_token if daemon_token is not None else os.environ.get("GHOSTDESK_DAEMON_TOKEN", "")
        )
        # Only reachable when the explicit local-dev override allowed an
        # empty token (see `validate_daemon_token`); authenticated
        # deployments always carry a non-empty token here.
        self.allow_no_auth = not str(self.daemon_token or "").strip()

        initial_mode = os.environ.get("GHOSTDESK_INITIAL_CONTROL_MODE", ControlMode.AI_AUTO.value)
        self.action_lock = ActionLock(initial_mode=initial_mode)

        # Shared in-flight child registry injected into the sway/input
        # controllers: their one-shot spawns (swaymsg/grim/wl-copy/wtype)
        # register here so the subreaper never steals their exit codes.
        self._external_children = ExternalChildTracker()
        self.sway = SwayController(child_tracker=self._external_children)
        self.coords = CoordinateMapper()
        self.input_client = HumanizedInputClient(
            trajectory_callback=self._on_mouse_trajectory,
            child_tracker=self._external_children,
        )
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
        # Set by navigation / scroll / window changes so `screenshot` can honestly
        # report `snapshot_stale` instead of implying aged @eN refs are reusable.
        self._snapshot_invalidated: bool = False
        # Monotonic generation bumped on every `_mark_snapshot_stale`:
        # an `observe` that started before a concurrent flag-only mark
        # (click/type/scroll/ui_action, no epoch bump) must not clear
        # the flag when it commits a snapshot straddling that action.
        self._snapshot_stale_generation: int = 0
        self.last_screenshot_bytes: bytes | None = None
        self.last_screenshot_scale_size: tuple[int, int] | None = None

        self._ws_subscribers: set[WebSocket] = set()
        self._bg_jobs: dict[str, dict[str, Any]] = {}
        # Completed background jobs moved out of `_bg_jobs` on exit, kept
        # only as the bounded most-recent pollable records (oldest evicted).
        self._bg_jobs_done: collections.OrderedDict[str, dict[str, Any]] = collections.OrderedDict()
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

    def _ensure_external_tracker(self) -> ExternalChildTracker:
        tracker = getattr(self, "_external_children", None)
        if not isinstance(tracker, ExternalChildTracker):
            tracker = ExternalChildTracker()
            self._external_children = tracker  # type: ignore[attr-defined]
        return tracker

    def _track_external_proc(self, proc: Any) -> None:
        """Register an in-flight daemon-spawned proc (terminal fg/bg) with the tracker."""
        try:
            self._ensure_external_tracker().register_proc(proc)
        except Exception:  # pragma: no cover - defensive (bare fakes)
            pass

    def _untrack_external_proc(self, proc: Any) -> None:
        tracker = getattr(self, "_external_children", None)
        if tracker is None:
            return
        try:
            tracker.unregister_proc(proc)
        except Exception:  # pragma: no cover - defensive (bare fakes)
            pass

    def _external_child_pids(self) -> set[int]:
        """In-flight one-shot child pids from the shared tracker + controller-local sets."""
        collected: set[int] = set()

        def _harvest(src: Any) -> None:
            if src is None:
                return
            pids_fn = getattr(src, "pids", None)
            values: Any = None
            if callable(pids_fn):
                try:
                    values = pids_fn()
                except Exception:  # pragma: no cover - defensive
                    values = None
            elif isinstance(src, (set, frozenset, list, tuple)):
                values = src
            elif hasattr(src, "_pids"):
                values = getattr(src, "_pids")
            if values is None:
                return
            try:
                for v in values:
                    try:
                        collected.add(int(v))
                    except (TypeError, ValueError):
                        continue
            except TypeError:  # pragma: no cover - defensive
                return

        _harvest(getattr(self, "_external_children", None))
        for ctrl_name in ("sway", "input_client", "atspi"):
            ctrl = getattr(self, ctrl_name, None)
            _harvest(getattr(ctrl, "child_tracker", None))
            _harvest(getattr(ctrl, "_inflight_child_pids", None))
            # AT-SPI collector one-shot children (spawned in-process by the
            # collector): their exit codes belong to the collector's await,
            # so the subreaper must never waitpid them either.
            _harvest(getattr(ctrl, "_inflight_one_shot_pids", None))
            _harvest(getattr(ctrl, "_inflight_one_shot_child_pids", None))
            tracked_fn = getattr(ctrl, "tracked_child_pids", None)
            if callable(tracked_fn):
                try:
                    _harvest(tracked_fn())
                except Exception:  # pragma: no cover - defensive
                    pass
        return collected

    def _tracked_child_pids(self) -> set[int]:
        """Pids of live direct children the subreaper must never `waitpid` (exit codes belong to asyncio).

        Includes the resident AT-SPI worker (`self.atspi._proc`): if the
        reaper stole its exit, the collector could never `wait()` it cleanly.
        Also includes launched desktop apps (`app_launcher._spawned_procs`,
        aligned with Native R16's launcher tracking table) and every
        in-flight one-shot child registered by the sway/input/atspi spawn
        points (the AT-SPI collector's `_inflight_one_shot_pids`) plus the
        daemon's own terminal procs (shared external tracker).
        """
        tracked: set[int] = set()
        bg_procs = [
            j.get("proc") if isinstance(j, dict) else None
            for j in (getattr(self, "_bg_jobs", None) or {}).values()
        ]
        launcher_procs = list(
            getattr(getattr(self, "app_launcher", None), "_spawned_procs", None) or []
        )
        procs: tuple[Any, ...] = (
            getattr(getattr(self, "chrome_launcher", None), "proc", None),
            getattr(getattr(self, "wayvnc", None), "_proc", None),
            getattr(getattr(self, "atspi", None), "_proc", None),
            getattr(getattr(self, "traces", None), "_current_rec_proc", None),
            *bg_procs,
            *launcher_procs,
        )
        for p in procs:
            if p is None or getattr(p, "returncode", None) is not None:
                continue
            try:
                tracked.add(int(p.pid))
            except (TypeError, ValueError, AttributeError):
                continue
        tracked |= self._external_child_pids()
        return tracked

    def _reap_reparented_zombies(self) -> int:
        """Reap reparented zombie (`state == 'Z'`) grandchildren without touching active asyncio children."""
        if not os.path.isdir("/proc"):
            return 0
        my_pid = os.getpid()
        tracked = self._tracked_child_pids()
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

    @staticmethod
    def _compact_line(el: UIElement) -> str:
        """One `observe` table line; offscreen elements lose their misleading bbox.

        Offscreen CDP/AX boxes often map to negative or far-beyond-screen pixels, which made
        agents click bogus coordinates. They keep the `[offscreen]` state tag (and their `@eN`
        ref) but report `@[offscreen]` instead of a bbox — click them by `ref` so the adapter
        scrolls them into view first.
        """
        return daemon_compact_line(el)

    def _is_chrome_window(self, win: dict[str, Any] | None) -> bool:
        """Whether a Sway window dict is the Chrome browser window (pure-ish)."""
        launcher_pid = getattr(getattr(self.browser, "launcher", None), "pid", None) if getattr(self, "browser", None) is not None else None
        return is_chrome_window_dict(win, launcher_pid)

    @staticmethod
    def _is_terminal_window(win: dict[str, Any] | None) -> bool:
        """Whether a Sway window dict is a terminal window (pure)."""
        return is_terminal_window_dict(win)

    def _desktop_locked_result(self) -> dict[str, Any]:
        """`needs_human`/`desktop_locked` rejection shared by the lock-gated
        entry points (`ui_action`, batch, `browser_eval`-style fields):
        `ok`/`status`/`error_code`/`error`/`needs_human`/`control_mode` plus a
        settled `VerifyResult` and the lock diagnostics spread."""
        lock = getattr(self, "action_lock", None)
        reason = ""
        mode: Any = None
        if lock is not None:
            reason = getattr(lock, "needs_human_reason", "") or f"Desktop is in {getattr(lock, 'mode', '?')} mode"
            mode = getattr(lock, "mode", None)
        return {
            "ok": False,
            "status": "needs_human",
            "error_code": "desktop_locked",
            "error": reason,
            "reason": reason,
            "needs_human": True,
            "control_mode": mode,
            "verify": VerifyResult(
                settled=True,
                changed=False,
                warnings=[reason],
                needs_human=True,
                needs_human_reason=reason,
                # Locked rejection happens before any URL capture in this
                # action: the URL was never observed, so publish the `None`
                # unknown sentinel, not a real empty `""` page.
                url_before=None,
                url_after=None,
            ).to_dict(),
            **(lock.lock_diagnostics if lock is not None and isinstance(getattr(lock, "lock_diagnostics", None), dict) else {}),
        }

    async def _guarded_ai_call(self, fn: Any, *, check_lock: bool = True) -> Any:
        """Run `fn` (a zero-arg async callable) under the AI-action守卫口径.

        Pre-acquire `blocks_ai_actions` check -> `serial_lock` -> hold-lock
        re-check -> `fn()` (the existing `ui_action`/`browser_eval` shape):
        a locked desktop returns the `_desktop_locked_result()`口径 with
        zero execution, and the body runs serialised against every other
        action. `fn` must be the locked inner body: it runs with the lock
        already held and must not re-acquire `serial_lock`.
        `check_lock=False` is for read-only status polls (clipboard GET
       口径): still serialised, never lock-gated.
        """
        lock = getattr(self, "action_lock", None)
        if check_lock and lock is not None and getattr(lock, "blocks_ai_actions", False):
            return self._desktop_locked_result()
        serial = getattr(lock, "serial_lock", None) if lock is not None else None
        if serial is None:
            return await fn()
        async with serial:
            if check_lock and lock is not None and getattr(lock, "blocks_ai_actions", False):
                return self._desktop_locked_result()
            return await fn()

    @staticmethod
    def _window_rect(win: dict[str, Any] | None) -> dict[str, Any]:
        if not win:
            return {}
        rect = win.get("content_rect_screen") or win.get("rect") or {}
        return rect if isinstance(rect, dict) else {}

    async def _resolve_scroll_viewport_px(self, *, unit: str, explicit: Any = None) -> float | None:
        """Resolve the visible page height used by `unit='viewport'` scrolling.

        The *currently focused* window decides: Chrome focused -> live browser
        CSS viewport / Chrome content height; a native window focused -> that
        window's height (never the Chrome viewport behind it). Priority:
        explicit `viewport_px` > focused-window geometry > screen height.
        """
        if explicit is not None:
            try:
                value = float(explicit)
                if value > 0:
                    return value
            except (TypeError, ValueError):
                pass
        if str(unit or "").strip().lower() not in ("viewport", "page", "pages", "screen"):
            return None
        awin: dict[str, Any] | None = None
        try:
            awin = await self.sway.get_active_window()
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("viewport_px via active window failed: %s", exc)
        if awin and not self._is_chrome_window(awin):
            # Native (non-Chrome) window focused: its own height is the viewport.
            aheight = float(self._window_rect(awin).get("height") or 0)
            if aheight > 0:
                return aheight
            return float(getattr(self.coords, "screen_h", 0) or 1080)
        # Chrome focused (or focus unknown): live CSS viewport first.
        try:
            size = await self.browser.viewport_css_size()
            if size and float(size[1]) > 0:
                return float(size[1])
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("viewport_px via CDP failed: %s", exc)
        if awin:
            aheight = float(self._window_rect(awin).get("height") or 0)
            if aheight > 0:
                return aheight
        try:
            win = await self.sway.find_chrome_window(self.browser.launcher.pid)
            height = float(self._window_rect(win).get("height") or 0)
            if height > 0:
                return height
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("viewport_px via sway window failed: %s", exc)
        return float(getattr(self.coords, "screen_h", 0) or 1080)

    async def _resolve_scroll_viewport_width_px(self, *, unit: str, explicit: Any = None) -> float | None:
        """Resolve the visible page width used by horizontal `unit='viewport'` scrolling.

        Mirror of `_resolve_scroll_viewport_px` on the width axis (R20): the
        CSS viewport width (R14 `viewport_width_px`口径) decides for Chrome,
        the focused native window's own width for native targets. Priority:
        explicit `viewport_width_px` > focused-window geometry > screen width.
        Horizontal amounts must never be scaled by the viewport height.
        """
        if explicit is not None:
            try:
                value = float(explicit)
                if value > 0:
                    return value
            except (TypeError, ValueError):
                pass
        if str(unit or "").strip().lower() not in ("viewport", "page", "pages", "screen"):
            return None
        awin: dict[str, Any] | None = None
        try:
            awin = await self.sway.get_active_window()
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("viewport_width_px via active window failed: %s", exc)
        if awin and not self._is_chrome_window(awin):
            awidth = float(self._window_rect(awin).get("width") or 0)
            if awidth > 0:
                return awidth
            return float(getattr(self.coords, "screen_w", 0) or 1920)
        try:
            size = await self.browser.viewport_css_size()
            if size and float(size[0]) > 0:
                return float(size[0])
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("viewport_width_px via CDP failed: %s", exc)
        if awin:
            awidth = float(self._window_rect(awin).get("width") or 0)
            if awidth > 0:
                return awidth
        try:
            win = await self.sway.find_chrome_window(self.browser.launcher.pid)
            width = float(self._window_rect(win).get("width") or 0)
            if width > 0:
                return width
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("viewport_width_px via sway window failed: %s", exc)
        return float(getattr(self.coords, "screen_w", 0) or 1920)

    def _mark_snapshot_stale(self, reason: str = "", *, bump_epoch: bool = False) -> None:
        self._snapshot_invalidated = True
        # Every mark advances the generation (even repeat marks while
        # already invalidated): an in-flight `observe` compares against
        # the generation captured at its start and must stay stale if
        # any mark landed mid-probe. `getattr` default keeps bare
        # test doubles that bypass `__init__` working.
        try:
            self._snapshot_stale_generation = int(getattr(self, "_snapshot_stale_generation", 0) or 0) + 1
        except Exception:  # pragma: no cover - defensive (bare fakes)
            pass
        if bump_epoch:
            # Epoch-scoped invalidation (browser nav/tab switch only): the
            # flag above only describes the *latest* snapshot for the
            # screenshot freshness check, while `_snapshots` pair epochs
            # also gate ref lookup. Bumping the epoch at completion time
            # makes every snapshot minted before completion — including
            # one born mid-navigation — stale under both checks.
            _lock = getattr(self, "action_lock", None)
            try:
                _lock.stale_snapshot_epoch = int(getattr(_lock, "stale_snapshot_epoch", 0)) + 1  # type: ignore[union-attr]
            except Exception:  # pragma: no cover - defensive (bare fakes)
                pass
        logger.debug("snapshot marked stale (%s)", reason or "changed")

    @staticmethod
    def _resolve_target_window(
        windows: list[dict[str, Any]],
        window_id: int | None = None,
        *,
        overview: bool = False,
    ) -> dict[str, Any] | None:
        """Pick the observe target window (pure): explicit id > active (focused) > first."""
        if window_id is not None:
            for win in windows or []:
                if win.get("id") == window_id:
                    return win
            return None
        if overview:
            return None
        for win in windows or []:
            if win.get("focused"):
                return win
        for win in windows or []:
            if win.get("visible", True):
                return win
        return (windows[0] if windows else None)

    @staticmethod
    def _format_native_table(elements: list[UIElement]) -> str:
        """Grouped native table: window/group headers with indentation + native actions."""
        lines: list[str] = []
        current_group: tuple[str, ...] = ()
        for el in elements:
            handle = el.backend_handle or {}
            group_path = tuple(str(g) for g in (handle.get("group_path") or []))
            if not group_path:
                # Frame fallback (R10): records that carry only the window/
                # frame title (or its group_title) still belong to that
                # group; OCR/vision elements with neither fall into the
                # default (ungrouped) bucket below.
                _frame = str(handle.get("frame_title") or handle.get("group_title") or "")
                if _frame:
                    group_path = (_frame,)
            if group_path != current_group:
                if group_path:
                    lines.append(f"## {' / '.join(group_path)}")
                current_group = group_path
            indent = "  " if group_path else ""
            line = f"{indent}{GhostDeskDaemon._compact_line(el)}"
            actions = [str(a) for a in (handle.get("actions") or []) if str(a)]
            if actions:
                line = f"{line} actions={','.join(actions)}"
            lines.append(line)
        return "\n".join(lines)

    def _adapter_base_snapshot_id(self, base_snapshot_id: str | None) -> str | None:
        """Translate a daemon `snap_*` id to the adapter `bsnap_*` id for browser diff."""
        if not base_snapshot_id:
            if self.latest_snapshot is not None:
                meta = self.latest_snapshot.meta or {}
                return meta.get("adapter_snapshot_id") or None
            return None
        if str(base_snapshot_id).startswith("bsnap_"):
            return str(base_snapshot_id)
        pair = self._snapshots.get(str(base_snapshot_id))
        if pair is not None:
            _epoch, snap = pair
            return (snap.meta or {}).get("adapter_snapshot_id") or None
        if self.latest_snapshot is not None and self.latest_snapshot.snapshot_id == str(base_snapshot_id):
            return (self.latest_snapshot.meta or {}).get("adapter_snapshot_id") or None
        return None

    @staticmethod
    def _extract_scroll_fields(state: dict[str, Any], src: Any) -> None:
        """Fill still-missing scroll fields from one dict (top-level or coverage)."""
        if not isinstance(src, dict):
            return

        def _set(key: str, value: Any) -> None:
            if state.get(key) is None and value is not None:
                try:
                    state[key] = float(value)
                except (TypeError, ValueError):
                    pass

        _set("scroll_y", src.get("scroll_y"))
        _set("doc_height", src.get("doc_height") if src.get("doc_height") is not None else src.get("scroll_height"))
        _set("viewport_h", src.get("viewport_h"))
        cov = src.get("coverage") if isinstance(src.get("coverage"), dict) else None
        if cov:
            _set("scroll_y", cov.get("scroll_y"))
            _set("doc_height", cov.get("doc_height") if cov.get("doc_height") is not None else cov.get("scroll_height"))
            _set("viewport_h", cov.get("viewport_h"))
        vp_css = src.get("viewport_css")
        if state.get("viewport_w") is None and isinstance(vp_css, (list, tuple)) and len(vp_css) >= 2:
            _set("viewport_w", vp_css[0])
            _set("viewport_h", vp_css[1])

    async def _fetch_live_scroll_metrics(self) -> dict[str, Any]:
        """Live `Page.getLayoutMetrics` geometry via the adapter/CDP client (daemon-side).

        Used only to fill fields the adapter's `get_browser_state()` did not
        carry. Tries, in order: adapter `_page_geometry`, a direct
        `get_layout_metrics` on the CDP client, then a browser-level
        `get_layout_metrics`/`viewport_css_size` helper. Returns parsed
        fields with `None` for anything unavailable.
        """
        parsed: dict[str, Any] = {"scroll_y": None, "doc_height": None, "viewport_h": None}
        browser = getattr(self, "browser", None)
        if browser is None or not getattr(browser, "is_running", False):
            # Still allow fakes that omit is_running but expose metrics helpers.
            if browser is None:
                return parsed
        cdp = getattr(getattr(browser, "launcher", None), "cdp", None) or getattr(browser, "cdp", None)
        sid: Any = None
        if cdp is not None:
            for name in ("_resolve_page_session", "_ensure_active_page_session"):
                fn = getattr(browser, name, None)
                if callable(fn):
                    try:
                        res = await fn(cdp)
                        if isinstance(res, (list, tuple)) and len(res) >= 2:
                            sid = res[1]
                        break
                    except Exception:
                        continue
        # 1) Adapter already-parsed geometry.
        geo_fn = getattr(browser, "_page_geometry", None)
        if callable(geo_fn) and cdp is not None and sid is not None:
            try:
                geo = await geo_fn(cdp, sid)
                got = parse_layout_metrics_scroll(geo)
                for k, v in got.items():
                    if parsed.get(k) is None and v is not None:
                        parsed[k] = v
                if parsed.get("scroll_y") is not None:
                    return parsed
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("live scroll geometry via _page_geometry failed: %s", exc)
        # 2) Raw CDP Page.getLayoutMetrics.
        metrics_fn = getattr(cdp, "get_layout_metrics", None) if cdp is not None else None
        if callable(metrics_fn):
            try:
                try:
                    metrics = await metrics_fn(sid)
                except TypeError:
                    metrics = await metrics_fn()
                got = parse_layout_metrics_scroll(metrics)
                for k, v in got.items():
                    if parsed.get(k) is None and v is not None:
                        parsed[k] = v
                if parsed.get("scroll_y") is not None:
                    return parsed
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("live scroll geometry via CDP failed: %s", exc)
        # 3) Browser-level helpers (fakes / future adapter surface).
        direct_fn = getattr(browser, "get_layout_metrics", None)
        if callable(direct_fn):
            try:
                try:
                    metrics = await direct_fn(sid)
                except TypeError:
                    metrics = await direct_fn()
                got = parse_layout_metrics_scroll(metrics)
                for k, v in got.items():
                    if parsed.get(k) is None and v is not None:
                        parsed[k] = v
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("live scroll geometry via browser failed: %s", exc)
        if parsed.get("viewport_h") is None:
            try:
                size = await browser.viewport_css_size()
                if size and float(size[1]) > 0:
                    parsed["viewport_h"] = float(size[1])
                    if parsed.get("viewport_w") is None and float(size[0]) > 0:
                        parsed["viewport_w"] = float(size[0])
            except Exception:
                pass
        return parsed

    @staticmethod
    def _container_backend_id(container: Any) -> Any:
        """Adapter identity of a scroll container (`backendNodeId` spelling first)."""
        if not isinstance(container, dict):
            return None
        for key in ("backendNodeId", "backend_node_id", "id"):
            if container.get(key) is not None:
                return container.get(key)
        return None

    @classmethod
    def _resolve_container_scroll_metrics(
        cls, container: dict[str, Any], containers: Any
    ) -> dict[str, Any] | None:
        """Container-口径 scroll metrics for one detected container (pure-ish).

        A *present* adapter `scroll_containers` list is authoritative: the
        target is matched by backend id and its live offsets win. When the
        target is absent from that list (removed/re-scrolled out, or an
        empty list from a fresh probe), `None` is returned instead of
        replaying the observe-time copy of the container — recycling its
        stale `scroll_y` would masquerade as a live container reading.
        Only without any list (legacy/non-fresh caller) does the target
        dict itself serve as the metrics source. Returns `scroll_y` /
        `doc_height` (= `scroll_height`) / `viewport_h` (= `client_height`)
        plus the matched backend id, or `None` when no metrics are known.
        """
        if not isinstance(container, dict):
            return None
        bid = cls._container_backend_id(container)

        def _f(src: dict[str, Any], key: str) -> float | None:
            value = src.get(key)
            if value is None:
                return None
            try:
                return float(value)
            except (TypeError, ValueError):
                return None

        if isinstance(containers, list):
            match: dict[str, Any] | None = None
            if bid is not None:
                for cand in containers:
                    if isinstance(cand, dict) and cls._container_backend_id(cand) == bid:
                        match = cand
                        break
            if match is None:
                return None
            src: dict[str, Any] = {**container, **match}
            if _f(match, "scroll_y") is None:
                # The fresh dict has no live offset: the observe-time
                # `scroll_y` in `container` must not survive the merge.
                src.pop("scroll_y", None)
        else:
            src = container

        scroll_y = _f(src, "scroll_y")
        doc_h = _f(src, "scroll_height")
        if doc_h is None:
            doc_h = _f(src, "doc_height")
        vp_h = _f(src, "client_height")
        if vp_h is None:
            vp_h = _f(src, "viewport_h")
        if scroll_y is None and doc_h is None:
            return None
        return {
            "scroll_y": scroll_y,
            "doc_height": doc_h,
            "viewport_h": vp_h,
            "backend_id": bid,
        }

    def _window_chrome_identity(self, win: Any) -> bool | None:
        """Tri-state Chrome identity of a window dict: `True`/`False` only
        when the dict carries identifying app info, else `None` (unknown)."""
        if not isinstance(win, dict) or not win:
            return None
        if not (win.get("app_id") or win.get("window_class") or win.get("pid") is not None):
            return None
        try:
            return bool(self._is_chrome_window(win))
        except Exception:  # pragma: no cover - defensive
            return None

    def _snapshot_channel_is_chrome(self, snap: Any) -> bool | None:
        """Tri-state channel of a snapshot: Chrome (`True`) / native (`False`)
        / unknown (`None`, legacy bare records keep the pre-R15 fallback)."""
        if snap is None:
            return None
        aw = getattr(snap, "active_window", None)
        ident = self._window_chrome_identity(aw if isinstance(aw, dict) else None)
        if ident is not None:
            return ident
        bstate = getattr(snap, "browser_state", None)
        if isinstance(bstate, dict) and (
            bstate.get("url")
            or bstate.get("tab_id")
            or bstate.get("scroll_containers")
            or bstate.get("viewport_css")
            or bstate.get("adapter_snapshot_id")
        ):
            return True
        _snap_meta = getattr(snap, "meta", None)
        if isinstance(_snap_meta, dict) and _snap_meta.get("adapter_snapshot_id"):
            return True
        mode_used = str(getattr(snap, "mode_used", "") or "").lower()
        if "browser" in mode_used:
            return True
        if any(k in mode_used for k in ("native", "atspi", "desktop", "ocr", "visual")):
            return False
        srcs = {
            str(getattr(el, "source", "") or "")
            for el in (getattr(snap, "elements", None) or [])
            if el is not None
        }
        if any(s == ElementSource.CDP_AX.value for s in srcs):
            return True
        if srcs and srcs <= {ElementSource.ATSPI.value, ElementSource.OCR.value, ElementSource.VISION.value, "dialog"}:
            return False
        meta = getattr(snap, "meta", None)
        if isinstance(meta, dict) and isinstance(meta.get("sources"), dict):
            mkeys = {str(k) for k in meta.get("sources") or {}}
            if ElementSource.CDP_AX.value in mkeys:
                return True
            if mkeys and mkeys <= {ElementSource.ATSPI.value, ElementSource.OCR.value, ElementSource.VISION.value, "dialog"}:
                return False
        return None

    async def _current_channel_is_chrome(
        self, *, window_id: Any = None, snapshot_is_chrome: bool | None = None
    ) -> bool | None:
        """Tri-state channel of the *current* scroll target (live Sway focus,
        or the explicit `window_id` when given). `None` when neither live
        windows nor an explicit known window can prove the channel."""
        sway = getattr(self, "sway", None)
        list_fn = getattr(sway, "list_windows", None) if sway is not None else None
        windows: Any = None
        if callable(list_fn):
            try:
                windows = await list_fn()
            except Exception:  # pragma: no cover - defensive (bare fakes)
                windows = None
        if isinstance(windows, list) and windows:
            if window_id is not None:
                for win in windows:
                    if isinstance(win, dict) and (win.get("id") == window_id or str(win.get("id")) == str(window_id)):
                        ident = self._window_chrome_identity(win)
                        if ident is not None:
                            return ident
                        # Known window without app identity: an id match with
                        # the snapshot is the matching (配套) case, not proof
                        # of a channel switch.
                        return snapshot_is_chrome
                # Explicit target not in the live list: cannot prove a switch.
                return snapshot_is_chrome
            win = self._resolve_target_window(list(windows), None)
            ident = self._window_chrome_identity(win)
            if ident is not None:
                return ident
            return None
        if isinstance(windows, list):
            # Live list is authoritatively empty: no current channel to
            # contradict the snapshot (legacy fallback preserved).
            return snapshot_is_chrome
        browser = getattr(self, "browser", None)
        if browser is not None and getattr(browser, "is_running", None) is True:
            return True
        return None

    async def _snapshot_scroll_fallback_mismatched(
        self, snap: Any, *, window_id: Any = None
    ) -> bool:
        """Whether the latest snapshot's scroll geometry belongs to the other
        channel (Chrome snapshot vs native target or vice versa). Only a
        proven mismatch blocks the snapshot fallback; unknown identity on
        either side keeps the legacy behaviour for bare records."""
        snap_chrome = self._snapshot_channel_is_chrome(snap)
        if snap_chrome is None:
            return False
        current = await self._current_channel_is_chrome(
            window_id=window_id, snapshot_is_chrome=snap_chrome
        )
        if current is None:
            return False
        return bool(snap_chrome != current)

    async def _fetch_browser_state_for_scroll(self, *, fresh: bool = False) -> dict[str, Any]:
        """`get_browser_state` for scroll probes, honouring `fresh=` when offered.

        R20 fresh接线: container/percent paths pass `fresh=True` so the
        adapter re-captures its DOM index instead of replaying observe-time
        scroll containers. Legacy fakes without a `fresh` parameter (inspect
        finds neither `fresh`/`refresh` nor `**kwargs`) fall back to the
        no-arg call instead of crashing.
        """
        browser = getattr(self, "browser", None)
        fn = getattr(browser, "get_browser_state", None)
        if fn is None:
            return {}
        if not fresh:
            return await fn()
        try:
            params = inspect.signature(fn).parameters
        except (TypeError, ValueError):
            params = {}
        accepts_fresh = (
            "fresh" in params
            or "refresh" in params
            or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        )
        if not accepts_fresh:
            return await fn()
        try:
            if "fresh" in params or "refresh" not in params:
                return await fn(fresh=True)
            return await fn(refresh=True)  # pragma: no cover - refresh-only fakes
        except TypeError:
            return await fn()

    async def _capture_scroll_state(
        self, container: dict[str, Any] | None = None, *, window_id: Any = None, fresh: bool = False
    ) -> dict[str, Any]:
        """Real current scroll probe: live browser state, then live layout
        metrics for missing fields, and only then the latest snapshot.

        With `container` (an embedded scroll container targeted by this
        scroll), the reported `scroll_y` / `doc_height` / `viewport_h` /
        `at_top` / `at_bottom` switch to the *container's*口径 (matched by
        backend id in the fresh adapter `scroll_containers`, tagged with
        `scroll_mode="container"`) so before/after comparisons describe the
        thing that actually scrolled instead of the untouched main document.
        A container hit without metrics keeps the main-document values but
        is explicitly labelled `scroll_mode="container_no_metrics"` (never
        silently presented as main-document口径 for a container wheel).
        The same label applies when a present fresh `scroll_containers`
        list no longer contains the target: its observe-time `scroll_y` is
        not recycled as a live container reading.
        The snapshot fallback is channel-gated: a Chrome snapshot never
        supplies geometry for a native target (and vice versa).
        """
        state: dict[str, Any] = {"scroll_y": None, "doc_height": None, "viewport_h": None, "viewport_w": None}
        bstate: dict[str, Any] = {}
        # R20: a container probe or an explicit fresh request (percent
        # iteration) must re-capture the adapter index, not replay the
        # observe-time containers.
        _want_fresh = bool(fresh) or isinstance(container, dict)
        try:
            bstate = await self._fetch_browser_state_for_scroll(fresh=_want_fresh)
        except Exception:
            bstate = {}
        self._extract_scroll_fields(state, bstate)
        if isinstance(bstate, dict) and isinstance(bstate.get("scroll_containers"), list):
            state["scroll_containers"] = bstate.get("scroll_containers")
        if state["scroll_y"] is None or state["doc_height"] is None or state["viewport_h"] is None:
            live = await self._fetch_live_scroll_metrics()
            for key in ("scroll_y", "doc_height", "viewport_h", "viewport_w"):
                if state.get(key) is None and live.get(key) is not None:
                    state[key] = live.get(key)
        if state["scroll_y"] is None and getattr(self, "latest_snapshot", None) is not None:
            # Channel gate (R15): a stale Chrome snapshot must not lend its
            # doc_height to a native percent target (which then wheels to a
            # phantom range instead of `native_scroll_percent_unsupported`),
            # and a native snapshot must not lend geometry to the browser.
            if not await self._snapshot_scroll_fallback_mismatched(
                self.latest_snapshot, window_id=window_id
            ):
                snap_bstate = self.latest_snapshot.browser_state or {}
                snap_cov = (self.latest_snapshot.meta or {}).get("coverage") or {}
                self._extract_scroll_fields(state, snap_bstate)
                self._extract_scroll_fields(state, snap_cov if isinstance(snap_cov, dict) else {})
                if state.get("scroll_containers") is None and isinstance(snap_bstate, dict):
                    state["scroll_containers"] = snap_bstate.get("scroll_containers")
        # Aliases consumers expect.
        if state.get("doc_height") is not None:
            state["scroll_height"] = state["doc_height"]
        if isinstance(container, dict):
            metrics = self._resolve_container_scroll_metrics(container, state.get("scroll_containers"))
            if metrics is not None:
                # Keep the main-document values reachable for geometry maths.
                state["main_scroll_y"] = state.get("scroll_y")
                state["scroll_y"] = metrics["scroll_y"]
                state["doc_height"] = metrics["doc_height"]
                state["viewport_h"] = metrics["viewport_h"]
                if metrics["doc_height"] is not None:
                    state["scroll_height"] = metrics["doc_height"]
                else:
                    state.pop("scroll_height", None)
                state["scroll_mode"] = "container"
                state["scroll_container_id"] = metrics["backend_id"]
                # Alias key consumers ask for by container id (R15口径统一).
                state["container_id"] = metrics["backend_id"]
            else:
                # Container hit (wheel already aimed at it) but no metrics
                # from either source: the values below are the main
                # document's, so label the fallback honestly instead of
                # presenting them as a plain main-document scroll.
                state["main_scroll_y"] = state.get("scroll_y")
                state["scroll_mode"] = "container_no_metrics"
                _cid = self._container_backend_id(container)
                state["scroll_container_id"] = _cid
                state["container_id"] = _cid
        scroll_y = state["scroll_y"]
        doc_h = state["doc_height"]
        vp_h = state["viewport_h"]
        state["at_top"] = (scroll_y is not None and scroll_y <= 0.5)
        state["at_bottom"] = (
            scroll_y is not None and doc_h is not None and vp_h is not None and (scroll_y + vp_h) >= (doc_h - 0.5)
        )
        return state

    @staticmethod
    def _container_doc_rect(container: dict[str, Any]) -> list[float] | None:
        """Document-coords rect of a scroll container (adapter emits `bbox_doc`)."""
        for key in ("bbox_doc", "bbox", "rect"):
            rect = container.get(key)
            if isinstance(rect, (list, tuple)) and len(rect) == 4:
                try:
                    return [float(rect[0]), float(rect[1]), float(rect[2]), float(rect[3])]
                except (TypeError, ValueError):
                    continue
        return None

    def _detect_scroll_container(
        self,
        *,
        window_id: Any = None,
        windows: list[dict[str, Any]] | None = None,
        target_win: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        """Innermost scrollable container containing the viewport centre (from latest snapshot).

        Chrome gate: the snapshot's Chrome containers are only applicable when
        the *current* target window is Chrome — an explicit `window_id` naming
        a Chrome window, or Chrome focused (live `windows` when supplied, else
        the snapshot's active window when it carries identifying app info).
        A native focused/explicit target returns `None` so window scrolling
        falls back to the window-centre path instead of wheeling over stale
        Chrome coordinates.
        """
        snap = getattr(self, "latest_snapshot", None)
        if snap is None:
            return None
        win: dict[str, Any] | None = target_win if isinstance(target_win, dict) else None
        wid: int | None = None
        if window_id is not None:
            try:
                wid = int(window_id)  # type: ignore[arg-type]
            except (TypeError, ValueError):
                return None
        if win is None and wid is not None:
            if windows:
                win = next((w for w in windows if isinstance(w, dict) and w.get("id") == wid), None)
            if win is None:
                aw = snap.active_window if isinstance(getattr(snap, "active_window", None), dict) else {}
                if aw.get("id") == wid and (aw.get("app_id") or aw.get("window_class") or aw.get("pid") is not None):
                    win = aw
                else:
                    return None
        if win is None and windows:
            win = self._resolve_target_window(list(windows), None)
        if win is None:
            aw = snap.active_window if isinstance(getattr(snap, "active_window", None), dict) else {}
            if aw and (aw.get("app_id") or aw.get("window_class") or aw.get("pid") is not None):
                win = aw
            else:
                return None
        if not self._is_chrome_window(win):
            return None
        bstate = snap.browser_state or {}
        containers = bstate.get("scroll_containers") or []
        if not isinstance(containers, list) or not containers:
            return None
        # Centre of the CSS viewport in document coords.
        vp = bstate.get("viewport_css") or [0, 0]
        try:
            vw, vh = float(vp[0] or 0), float(vp[1] or 0)
        except (TypeError, ValueError, IndexError):
            vw = vh = 0.0
        scroll_y = float(bstate.get("scroll_y") or 0.0)
        cx, cy = vw * 0.5, scroll_y + vh * 0.5
        # Nested containers can both contain the centre: the innermost
        # (smallest-area) one is the scroller that actually receives the
        # wheel, so it wins over list order; equal areas keep list order.
        hits: list[tuple[float, int, dict[str, Any]]] = []
        for idx, container in enumerate(containers):
            if not isinstance(container, dict):
                continue
            rect = self._container_doc_rect(container)
            if rect is None:
                continue
            rx, ry, rw, rh = rect
            if rx <= cx <= rx + rw and ry <= cy <= ry + rh:
                hits.append((max(0.0, rw) * max(0.0, rh), idx, container))
        if hits:
            hits.sort(key=lambda hit: (hit[0], hit[1]))
            return hits[0][2]
        # Centre missed every embedded container: never hijack the first one.
        # `None` falls back to main-document centre scrolling, so a wheel
        # aimed at the page body cannot silently move to a sidebar scroller.
        return None

    async def _detect_scroll_container_live(self, window_id: Any = None) -> dict[str, Any] | None:
        """Live-focus variant of `_detect_scroll_container`: fetch the current
        Sway windows first so the Chrome gate decides on today's focus, not
        the (possibly stale) observe-time active window."""
        windows: list[dict[str, Any]] | None = None
        try:
            windows = await self.sway.list_windows()
        except Exception:  # pragma: no cover - defensive
            windows = None
        return self._detect_scroll_container(window_id=window_id, windows=windows)

    def _chrome_page_offsets(
        self,
        scroll_state: dict[str, Any] | None = None,
        container: dict[str, Any] | None = None,
    ) -> tuple[float, float, float]:
        """`(chrome_left_offset, chrome_top_offset, dpr)` for CSS->physical mapping.

        Priority: explicit per-call dicts > the coords calibration cached by
        the adapter (`last_browser_calibration`, derived from Sway
        `content_rect_screen` + CDP layout metrics) > latest snapshot
        `browser_state` (`dpr`/`chrome_top_offset`). Defaults: no toolbar
        offset, DPR 1.0 when nothing is known.
        """
        for src in (scroll_state, container):
            if isinstance(src, dict) and any(k in src for k in ("chrome_top_offset", "chrome_left_offset", "dpr")):
                try:
                    dpr = float(src.get("dpr") or 1.0)
                except (TypeError, ValueError):
                    dpr = 1.0
                return (
                    float(src.get("chrome_left_offset") or 0.0),
                    float(src.get("chrome_top_offset") or 0.0),
                    dpr if dpr > 0 else 1.0,
                )
        cal = getattr(getattr(self, "coords", None), "last_browser_calibration", None)
        if cal is not None:
            try:
                dpr = float(getattr(cal, "dpr", 1.0) or 1.0)
            except (TypeError, ValueError):
                dpr = 1.0
            return (
                float(getattr(cal, "chrome_left_offset", 0.0) or 0.0),
                float(getattr(cal, "chrome_top_offset", 0.0) or 0.0),
                dpr if dpr > 0 else 1.0,
            )
        snap = getattr(self, "latest_snapshot", None)
        bstate = (snap.browser_state or {}) if snap is not None else {}
        if isinstance(bstate, dict) and any(k in bstate for k in ("chrome_top_offset", "chrome_left_offset", "dpr")):
            try:
                dpr = float(bstate.get("dpr") or 1.0)
            except (TypeError, ValueError):
                dpr = 1.0
            return (
                float(bstate.get("chrome_left_offset") or 0.0),
                float(bstate.get("chrome_top_offset") or 0.0),
                dpr if dpr > 0 else 1.0,
            )
        return (0.0, 0.0, 1.0)

    async def _scroll_point_for_container(
        self, container: dict[str, Any] | None, *, scroll_state: dict[str, Any] | None = None
    ) -> tuple[float, float] | None:
        """Physical screen point at a scroll container's centre (wheel target).

        The container centre is in CSS document coords; converting it needs
        `- main_scroll_y`, then Chrome's top toolbar offset and DPR scaling
        on top of the Sway window origin — otherwise the wheel lands on the
        tab/address strip instead of the page viewport.
        """
        if not container:
            return None
        # No `center_screen`/`center` early return: a precomputed centre would
        # bypass the window-origin / Chrome-offset / DPR conversion below and
        # land the wheel on the wrong physical point. Every container goes
        # through the one unified `css_viewport_point_to_physical` path.
        rect = self._container_doc_rect(container)
        if rect is None:
            return None
        doc_cx, doc_cy = rect[0] + rect[2] * 0.5, rect[1] + rect[3] * 0.5
        main_scroll_y = 0.0
        if scroll_state and scroll_state.get("scroll_y") is not None:
            main_scroll_y = float(scroll_state.get("scroll_y") or 0.0)
        elif getattr(self, "latest_snapshot", None) is not None:
            main_scroll_y = float((self.latest_snapshot.browser_state or {}).get("scroll_y") or 0.0)
        # CSS viewport coords of the container centre.
        vx, vy = doc_cx, doc_cy - main_scroll_y
        # Physical point: focused window content origin + Chrome toolbar
        # offset + CSS viewport point scaled by DPR. The toolbar/DPR terms
        # only apply when the wheel lands on the Chrome window itself.
        for getter_name in ("get_active_window",):
            try:
                win = await getattr(self.sway, getter_name)()
            except Exception:
                win = None
            wrect = self._window_rect(win or {})
            if wrect.get("width") and wrect.get("height"):
                if self._is_chrome_window(win):
                    left_off, top_off, dpr = self._chrome_page_offsets(
                        scroll_state=scroll_state, container=container
                    )
                else:
                    left_off, top_off, dpr = 0.0, 0.0, 1.0
                px, py = css_viewport_point_to_physical(
                    vx,
                    vy,
                    window_x=float(wrect.get("x", 0) or 0),
                    window_y=float(wrect.get("y", 0) or 0),
                    chrome_top_offset=top_off,
                    chrome_left_offset=left_off,
                    dpr=dpr,
                )
                sw = float(getattr(self.coords, "screen_w", 0) or 0)
                sh = float(getattr(self.coords, "screen_h", 0) or 0)
                if sw > 0:
                    px = min(max(px, 0.0), sw)
                if sh > 0:
                    py = min(max(py, 0.0), sh)
                return (px, py)
        try:
            win = await self.sway.find_chrome_window(self.browser.launcher.pid)
        except Exception:
            win = None
        wrect = self._window_rect(win or {})
        if wrect.get("width") and wrect.get("height"):
            left_off, top_off, dpr = self._chrome_page_offsets(scroll_state=scroll_state, container=container)
            return css_viewport_point_to_physical(
                vx,
                vy,
                window_x=float(wrect.get("x", 0) or 0),
                window_y=float(wrect.get("y", 0) or 0),
                chrome_top_offset=top_off,
                chrome_left_offset=left_off,
                dpr=dpr,
            )
        return (vx, vy)

    async def shutdown(self) -> None:
        if getattr(self, "_reaper_task", None) is not None:
            self._reaper_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._reaper_task
            self._reaper_task = None
        # Terminate in-flight background terminal jobs (bounded, retired
        # to the pollable done store) before the rest of teardown.
        with contextlib.suppress(Exception):
            await self._terminate_bg_jobs()
        await self.traces.stop_ring_recorder()
        with contextlib.suppress(Exception):
            await self.atspi.close()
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
    def _dedup_merge_elements(
        primary: list[UIElement],
        secondary: list[UIElement],
        stats: dict[str, Any] | None = None,
    ) -> list[UIElement]:
        """Merge `secondary` into `primary`, dropping duplicates.

        Duplicate iff IoU > 0.45, or (cand mostly inside ex AND cand is ocr/vision AND
        ex is not a container role AND the cand/ex area ratio is between 0.25 and 3.0
        AND (ex has a non-empty name/value OR ex is an interactive leaf role)).
        Containment inside a container (e.g. a full-screen `window`) never duplicates
        an OCR/vision candidate on its own. When `stats` is given it is mutated with
        `dedup_dropped` / `dedup_kept_secondary` counters.
        """
        if stats is not None:
            stats.setdefault("dedup_dropped", 0)
            stats.setdefault("dedup_kept_secondary", 0)

        def _area(box: Any) -> float:
            try:
                return max(0.0, float(box[2])) * max(0.0, float(box[3]))
            except (TypeError, ValueError, IndexError):
                return 0.0

        merged = list(primary)
        for cand in secondary:
            duplicate = False
            cand_area = _area(cand.bbox_screen)
            for ex in merged:
                iou, c_in_ex = compute_iou_and_containment(cand.bbox_screen, ex.bbox_screen)
                if iou > 0.45:
                    duplicate = True
                    break
                if (
                    c_in_ex > 0.70
                    and cand.source in ("ocr", "vision")
                    and ex.role not in CONTAINER_ROLES
                    and cand_area > 0
                ):
                    ex_area = _area(ex.bbox_screen)
                    if ex_area > 0:
                        ratio = cand_area / ex_area
                        has_name_or_value = bool(str(ex.name or "").strip()) or (
                            ex.value is not None and bool(str(ex.value).strip())
                        )
                        if 0.25 <= ratio <= 3.0 and (
                            has_name_or_value or ex.role in _DEDUP_INTERACTIVE_ROLES
                        ):
                            duplicate = True
                            break
            if duplicate:
                if stats is not None:
                    stats["dedup_dropped"] = int(stats.get("dedup_dropped", 0)) + 1
            else:
                merged.append(cand)
                if stats is not None:
                    stats["dedup_kept_secondary"] = int(stats.get("dedup_kept_secondary", 0)) + 1
        return merged

    async def observe(
        self,
        mode: str = "auto",
        include_screenshot: bool = False,
        som: bool = False,
        max_elements: int = 120,
        view: str = "auto",
        text_offset: int = 0,
        text_max_chars: int = 6000,
        text_scope: str = "document",
        *,
        scope: str | None = None,
        window_id: int | None = None,
        region: list[int] | None = None,
        diff: bool = False,
        base_snapshot_id: str | None = None,
        offset: int | None = None,
        max_chars: int | None = None,
        query: str | None = None,
        include_controls: bool = True,
    ) -> ObservationSnapshot:
        # Epoch守门 (commit below): captured before any await so a
        # nav/takeover epoch bump completing mid-observe is detectable when
        # this snapshot commits — concurrently minted state must not clear
        # the stale flag for a snapshot that straddles the change.
        _observe_epoch_start = int(getattr(getattr(self, "action_lock", None), "stale_snapshot_epoch", 0) or 0)
        # Flag-only stale generation at probe start (click/type/scroll/
        # ui_action marks carry no epoch bump): captured alongside the
        # epoch so the commit below can refuse to clear the stale flag
        # when any such mark landed while this observe was in flight.
        _observe_stale_gen_start = int(getattr(self, "_snapshot_stale_generation", 0) or 0)
        raw_mode_in = str(mode or "auto").strip().lower()
        eff_scope = scope
        if eff_scope is None and raw_mode_in == "text":
            eff_scope = text_scope
        norm = normalize_observe_request(mode=raw_mode_in, scope=eff_scope, view=view)
        req_mode = norm["mode"]
        resolved_scope = norm["scope"]
        # Whether the caller pinned scope themselves (concrete scope arg,
        # or a scope-bearing view); an unpinned default must stay
        # distinguishable from an explicit pin for the adapter below.
        scope_explicit = bool(norm.get("scope_explicit"))
        overview = bool(norm["overview"])
        eff_offset = int(offset) if offset is not None else int(text_offset or 0)
        eff_max_chars = int(max_chars) if max_chars is not None else int(text_max_chars or 6000)
        cap = max(1, min(int(max_elements or 120), 250))

        sw, sh = await self.sway.get_screen_size()
        self.coords.set_screen_size(sw, sh)

        windows = await self.sway.list_windows()
        # Explicit window_id must exist: never silently fall back to all windows.
        if window_id is not None:
            try:
                window_id = int(window_id)  # type: ignore[arg-type]
            except (TypeError, ValueError) as exc:
                raise HTTPException(
                    status_code=400,
                    detail={"error_code": "invalid_window_id", "error": f"window_id must be an integer: {window_id!r}"},
                ) from exc
            if not any(w.get("id") == window_id for w in windows or []):
                raise HTTPException(
                    status_code=404,
                    detail={
                        "error_code": "window_not_found",
                        "error": f"No Sway window with id {window_id}",
                        "window_id": window_id,
                        "known_window_ids": [w.get("id") for w in windows or []],
                    },
                )
        active_win = next((w for w in windows if w.get("focused")), windows[0] if windows else None)
        active_win_norm = self._normalize_active_window_dict(active_win)
        # Baseline for native diff: explicit base snapshot, else the previous latest.
        prev_snapshot = self.latest_snapshot
        base_snap: ObservationSnapshot | None = None
        if base_snapshot_id:
            pair = self._snapshots.get(str(base_snapshot_id))
            if pair is not None:
                base_snap = pair[1]
        if base_snap is None and diff:
            base_snap = prev_snapshot

        app_label = f"{(active_win or {}).get('app_id') or ''} {(active_win or {}).get('window_class') or ''}".lower()
        chrome_focused = self.browser.is_running and (
            active_win is None
            or any(k in app_label for k in ("chrome", "chromium"))
        )
        # Detect native GTK file-chooser / modal portal floating over Chrome (Pitfall 7).
        # sway.conf floats `foot` by default, so *any* floating window is not a
        # dialog signal: only the single non-terminal, non-Chrome floating
        # window (`select_dialog_window`) qualifies, and only it is AT-SPI
        # scanned (by window_id) below. With no qualified dialog there are zero
        # AT-SPI calls on the browser channel (the 200-350ms tax stays dead).
        _chrome_pid_for_dialog = getattr(getattr(getattr(self, "browser", None), "launcher", None), "pid", None)
        dialog_win = select_dialog_window(windows, chrome_pid=_chrome_pid_for_dialog)
        has_native_dialog_over_chrome = bool(
            active_win
            and active_win.get("floating")
            and not self._is_terminal_window(active_win)
            and not any(k in app_label for k in ("chrome", "chromium"))
        )

        elements: list[UIElement] = []
        browser_state: dict[str, Any] = await self.browser.get_browser_state()
        if browser_state.get("tab_id") and "active_tab_id" not in browser_state:
            browser_state["active_tab_id"] = browser_state["tab_id"]

        needs_human = False
        needs_human_reason = ""
        mode_used = req_mode
        screenshot_bytes: bytes | None = None
        preserve_refs = False
        preserve_all_refs = False
        table_raw: str | None = None
        text_table_raw: str | None = None
        native_grouped = False
        dialog_lines: list[str] = []

        async def _ensure_screenshot() -> bytes:
            nonlocal screenshot_bytes
            if screenshot_bytes is None:
                screenshot_bytes, (cw, ch) = await self.sway.capture_screenshot(allow_placeholder=True)
                self.last_screenshot_bytes = screenshot_bytes
                self.coords.set_screen_size(cw, ch)
            return screenshot_bytes

        def _win_roi(win: dict[str, Any] | None) -> list[int] | None:
            if region:
                return [int(region[0]), int(region[1]), int(region[2]), int(region[3])]
            if win:
                r = win.get("rect") or {}
                rw, rh = int(r.get("width", 0)), int(r.get("height", 0))
                if rw > 16 and rh > 16:
                    return [int(r.get("x", 0)), int(r.get("y", 0)), rw, rh]
            return None

        def _active_roi() -> list[int] | None:
            return _win_roi(active_win)

        meta: dict[str, Any] = {
            "sources": {},
            "view": str(view or "auto"),
            "mode": req_mode,
            "scope": resolved_scope,
            "overview": overview,
            "window_id": window_id,
            "region": list(region) if region else None,
            "diff": bool(diff),
            "base_snapshot_id": base_snapshot_id,
            "adapter_snapshot_id": None,
            "query": query,
            "include_controls": bool(include_controls),
            "offset": eff_offset,
            "max_chars": eff_max_chars,
            "visual_blind_spot": None,
            "ocr_raw_count": 0,
            "ocr_kept_count": 0,
            "dedup_dropped": 0,
            "dedup_kept_secondary": 0,
            "atspi_count": 0,
            "atspi_timed_out": False,
            "coverage": None,
            "browser_coverage": None,
            "skipped_frames": 0,
        }
        dedup_stats: dict[str, Any] = {}
        ocr_last_meta: dict[str, Any] = {}

        def _record_atspi(els: list[UIElement], atspi_meta_any: Any) -> None:
            meta["atspi_count"] = int(meta.get("atspi_count", 0)) + len(els)
            if isinstance(atspi_meta_any, dict) and "timed_out" in atspi_meta_any:
                meta["atspi_timed_out"] = bool(atspi_meta_any.get("timed_out"))
            if isinstance(atspi_meta_any, dict):
                meta["atspi"] = dict(atspi_meta_any)

        async def _recognize_ocr(roi: list[int] | None) -> list[UIElement]:
            nonlocal ocr_last_meta
            try:
                ocr_png = await _ensure_screenshot()
                ocr_els, ocr_meta_any = await self.ocr.recognize(ocr_png, roi=roi)
            except Exception as exc:
                # OCR is a supplementary channel: a missing `rapidocr`
                # install, engine init failure, or inference error on a
                # loaded engine must degrade to an empty result with an
                # explicit meta marker, never fail the whole observe
                # with a bare 500. `CancelledError` is a
                # `BaseException` and still propagates.
                _ocr_err = f"{exc.__class__.__name__}: {exc}"[:500]
                logger.warning(
                    "OCR unavailable (observe mode=%s, roi=%s): %s",
                    req_mode,
                    roi,
                    _ocr_err,
                )
                meta["ocr_unavailable"] = True
                meta["ocr_error"] = _ocr_err
                meta["ocr_empty"] = True
                meta["ocr_raw_count"] = 0
                ocr_last_meta = {"unavailable": True, "error": _ocr_err, "count": 0}
                meta["ocr"] = dict(ocr_last_meta)
                meta["ocr_last_meta"] = meta["ocr"]
                return []
            if isinstance(ocr_meta_any, dict):
                ocr_last_meta = ocr_meta_any
                meta["ocr"] = dict(ocr_meta_any)
                meta["ocr_last_meta"] = meta["ocr"]
            meta["ocr_raw_count"] = len(ocr_els)
            if not ocr_els:
                meta["ocr_empty"] = True
                logger.warning(
                    "OCR returned 0 elements (observe mode=%s, roi=%s); recording ocr_empty in snapshot meta",
                    req_mode,
                    roi,
                )
            return ocr_els

        def _merge_ocr(current: list[UIElement], ocr_els: list[UIElement]) -> list[UIElement]:
            merged = self._dedup_merge_elements(current, ocr_els, stats=dedup_stats)
            meta["ocr_kept_count"] = int(meta.get("ocr_kept_count", 0)) + max(0, len(merged) - len(current))
            return merged

        async def _browser_observe(cap_local: int) -> tuple[list[UIElement], dict[str, Any], bool, str]:
            try:
                return await self.browser.observe(max_elements=cap_local, view=view)
            except TypeError:
                return await self.browser.observe(max_elements=cap_local)

        target_win: dict[str, Any] | None = None
        if not overview:
            target_win = self._resolve_target_window(windows, window_id)
        target_pid = int(target_win.get("pid")) if target_win and target_win.get("pid") is not None else None
        eff_window_id = window_id if window_id is not None else (target_win.get("id") if target_win else None)

        # An explicit native window_id wins over Chrome focus: never route a
        # native-window observation through the browser channel just because
        # Chrome happens to be focused.
        explicit_native_target = bool(
            window_id is not None and target_win is not None and not self._is_chrome_window(target_win)
        )
        branch_mode = req_mode
        # Focus-aware routing (pure `resolve_observe_channel`): explicit
        # markdown/text with a focused non-Chrome native window reads the
        # native text channel even when Chrome runs in the background; an
        # explicit Chrome window_id still wins the browser channel; `auto`
        # keeps the chrome-focused heuristic.
        observe_channel = resolve_observe_channel(
            req_mode=req_mode,
            browser_running=bool(self.browser.is_running),
            active_win=active_win,
            target_win=target_win,
            window_id=window_id,
            chrome_pid=getattr(getattr(self.browser, "launcher", None), "pid", None),
            chrome_focused=bool(chrome_focused or self._is_chrome_window(active_win)),
            has_native_dialog_over_chrome=has_native_dialog_over_chrome,
        )
        meta["observe_channel"] = observe_channel
        if observe_channel == "native_text":
            branch_mode = "markdown"
        elif explicit_native_target and branch_mode in ("browser", "auto"):
            branch_mode = "desktop"
        meta["branch_mode"] = branch_mode
        use_browser_channel = observe_channel == "browser" and not explicit_native_target

        if use_browser_channel:
            adapter_mode = req_mode if req_mode in ("markdown", "browser") else "auto"
            adapter_scope = resolved_scope if resolved_scope in ("main", "viewport", "document") else (
                "main" if adapter_mode == "markdown" else "viewport"
            )
            if adapter_mode == "auto" and not scope_explicit:
                # Unpinned auto: forward the "auto" sentinel, not the
                # pre-resolved "viewport" default above. The adapter's
                # auto->markdown selection re-defaults an unpinned scope
                # to "main"; sending the concrete default would pin it
                # (its _scope_explicit check) and lose that re-default.
                # Explicit scope/view pins (scope_explicit) and non-auto
                # adapter modes keep the concrete scope resolved above.
                adapter_scope = "auto"
            result: dict[str, Any] = {}
            try:
                result = await self.browser.observe_page(
                    mode=adapter_mode,
                    scope=adapter_scope,
                    view=view,
                    max_elements=cap,
                    offset=eff_offset,
                    max_chars=eff_max_chars,
                    query=query,
                    include_controls=include_controls,
                    diff=bool(diff),
                    base_snapshot_id=self._adapter_base_snapshot_id(base_snapshot_id) if diff else None,
                )
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("adapter observe_page failed, legacy fallback: %s", exc)
                result = {}
            if result.get("ok"):
                registry = self.browser.current_ref_elements()
                seen_refs: set[str] = set()
                deduped_registry: list[UIElement] = []
                for reg_el in registry:
                    if reg_el.ref and reg_el.ref not in seen_refs:
                        seen_refs.add(reg_el.ref)
                        deduped_registry.append(reg_el)
                is_markdown_result = (
                    str(result.get("mode") or "") == "markdown"
                    or adapter_mode == "markdown"
                    or req_mode == "markdown"
                )
                if is_markdown_result:
                    # Markdown snapshots keep the adapter registry verbatim
                    # (all @eN refs lookup-able/clickable); the display budget
                    # applies to the rendered markdown text, not the registry.
                    elements = list(deduped_registry)
                    preserve_all_refs = True
                else:
                    elements = deduped_registry[:cap]
                meta["registry_total"] = len(deduped_registry)
                meta["display_cap"] = cap
                preserve_refs = True
                b_state = dict(result.get("browser_state") or {})
                if b_state.get("tab_id") and "active_tab_id" not in b_state:
                    b_state["active_tab_id"] = b_state["tab_id"]
                browser_state = b_state
                needs_human = bool(result.get("needs_human"))
                needs_human_reason = str(result.get("needs_human_reason") or "")
                mode_used = str(result.get("mode_used") or f"browser_{adapter_mode}")
                meta["adapter_snapshot_id"] = result.get("snapshot_id")
                effective_scope = adapter_scope
                if isinstance(result.get("coverage"), dict):
                    meta["coverage"] = result.get("coverage")
                    meta["browser_coverage"] = result.get("coverage")
                    # Actual scope the adapter applied (e.g. the
                    # auto->markdown "main" re-default), when it reports
                    # one via coverage; the daemon pre-resolved default
                    # must not overwrite it in meta.
                    _cov_scope = result["coverage"].get("scope")
                    if isinstance(_cov_scope, str) and _cov_scope in ("main", "viewport", "document"):
                        effective_scope = _cov_scope
                        meta["scope"] = _cov_scope
                if effective_scope == "auto":
                    _result_scope = result.get("scope")
                    if isinstance(_result_scope, str) and _result_scope in (
                        "main",
                        "viewport",
                        "document",
                    ):
                        effective_scope = _result_scope
                        meta["scope"] = _result_scope
                    else:
                        effective_scope = resolved_scope
                if isinstance(result.get("diff"), dict):
                    meta["diff_payload"] = result.get("diff")
                raw_table = result.get("compact_table")
                if raw_table is None and result.get("markdown"):
                    raw_table = str(result.get("markdown"))
                table_raw = str(raw_table or "")
                if result.get("mode") == "markdown" or adapter_mode == "markdown":
                    mm = result.get("markdown_meta") or {}
                    meta["text"] = {
                        "total_chars": int(mm.get("total_chars") or 0),
                        "offset": int(mm.get("offset") or eff_offset),
                        "next_offset": mm.get("next_offset"),
                        "truncated": bool(mm.get("truncated")),
                        # Effective scope from the adapter's coverage
                        # (falling back to its result scope / the concrete
                        # scope sent), never the "auto" sentinel or the
                        # daemon's pre-resolved default when the adapter
                        # re-defaulted it (auto->markdown -> main).
                        "scope": effective_scope,
                        "source": "browser_markdown",
                    }
                # Browser-channel `region` post-filter (Phase 3 known-gap fix):
                # filter the structured elements by screen bbox and re-render the
                # grouped table from the subset. Adapter refs/registry are not
                # renumbered (kept elements retain their `@eN`), so click-by-ref
                # still resolves through the snapshot. Markdown mode is exempt:
                # its table is document text, not the element list.
                if region and adapter_mode != "markdown" and result.get("mode") != "markdown":
                    region_before = len(elements)
                    filtered = filter_elements_by_region(elements, region)
                    if len(filtered) != region_before:
                        elements = filtered
                        meta["region_filtered"] = {
                            "before": region_before,
                            "after": len(filtered),
                            "region": [int(v) for v in region],
                        }
                        try:
                            table_raw = self.browser.format_browser_table(elements)
                        except Exception as exc:  # pragma: no cover - defensive
                            logger.debug("region table re-render failed: %s", exc)
            else:
                b_els, b_state, nh, nh_reason = await _browser_observe(cap)
                if b_state.get("tab_id"):
                    b_state["active_tab_id"] = b_state["tab_id"]
                browser_state = b_state
                elements = b_els
                needs_human = nh
                needs_human_reason = nh_reason
                mode_used = f"browser_{self.browser.mode}"

            # Native GTK file-chooser check: only a qualified floating dialog
            # (non-terminal, non-Chrome) triggers an AT-SPI scan, scoped to that
            # single window by window_id so foot/background-app controls never
            # leak into the Chrome element table. No qualified dialog -> zero
            # AT-SPI calls (kills the 200-350ms cold-start tax on browser observe).
            if dialog_win is not None and self.browser.is_running:
                meta["dialog_window_id"] = dialog_win.get("id")
                dialog_els, dialog_meta = await self.atspi.collect(
                    sway_windows=windows,
                    exclude_chrome=True,
                    window_id=dialog_win.get("id"),
                    screen_size=(sw, sh),
                )
                _record_atspi(dialog_els, dialog_meta)
                dialog_els = [e for e in dialog_els if e.role in ("dialog", "window", "button", "textbox", "link", "treeitem", "listitem")]
                if region:
                    dialog_els = filter_elements_by_region(dialog_els, region)
                if dialog_els:
                    if preserve_refs:
                        max_ref = 0
                        for reg_el in elements:
                            m = re.match(r"^@e(\d+)$", str(reg_el.ref or ""))
                            if m:
                                max_ref = max(max_ref, int(m.group(1)))
                        for d_el in dialog_els:
                            max_ref += 1
                            d_el.ref = f"@e{max_ref}"
                        dialog_lines = [self._compact_line(d_el) for d_el in dialog_els]
                        elements = [*dialog_els, *elements]
                    else:
                        elements = self._dedup_merge_elements(dialog_els, elements, stats=dedup_stats)

            interactive_cnt = sum(1 for e in elements if e.role in INTERACTIVE_BROWSER_ROLES)
            is_markdown_channel = bool(
                preserve_all_refs
                or req_mode == "markdown"
                or adapter_mode == "markdown"
                or str(result.get("mode") or "") == "markdown"
                or str(result.get("mode_used") or "").endswith("markdown")
            )
            if interactive_cnt < 3 and not is_markdown_channel:
                raw_png = await _ensure_screenshot()
                roi = _active_roi()
                ocr_els = await _recognize_ocr(roi)
                _before_ocr_len = len(elements)
                elements = _merge_ocr(elements, ocr_els)
                ocr_added = elements[_before_ocr_len:]
                icon_els = await asyncio.to_thread(
                    self.som.detect_icon_candidates, raw_png, existing_elements=elements, roi=roi
                )
                _before_icon_len = len(elements)
                elements = self._dedup_merge_elements(elements, icon_els, stats=dedup_stats)
                icon_added = elements[_before_icon_len:]
                mode_used = f"{mode_used}+ocr+vision"
                # Fusion, not replacement (same口径 as the markdown channel's
                # exemption above): the adapter's compact_table and `@eN`
                # refs survive the supplement. OCR/icon survivors are
                # appended elements — they receive fresh refs past every
                # adapter ref (registry total included, so display-capped
                # snapshots cannot collide with off-display adapter refs)
                # and their compact lines append to the adapter table
                # instead of the table being discarded.
                fused_added = [*ocr_added, *icon_added]
                if fused_added and preserve_refs:
                    _fuse_start = max(
                        self._next_ref_number(elements),
                        int(meta.get("registry_total") or 0),
                    )
                    for _fused_el in fused_added:
                        _fuse_start += 1
                        _fused_el.ref = f"@e{_fuse_start}"
                    if table_raw is not None:
                        _extra_lines = "\n".join(self._compact_line(el) for el in fused_added)
                        table_raw = f"{table_raw}\n{_extra_lines}" if table_raw else _extra_lines
                    meta["browser_blind_spot_fused"] = {
                        "ocr_added": len(ocr_added),
                        "icon_added": len(icon_added),
                    }
            elif is_markdown_channel:
                # Pure-article markdown stays prose: never let the OCR blind-spot
                # supplement destroy the markdown body or the adapter refs.
                meta["visual_blind_spot_skipped_markdown"] = True

        elif branch_mode in ("auto", "desktop"):
            atspi_els, atspi_meta = await self.atspi.collect(
                sway_windows=windows,
                exclude_chrome=False,
                target_pid=target_pid,
                window_id=eff_window_id,
                screen_size=(sw, sh),
            )
            _record_atspi(atspi_els, atspi_meta)
            if region:
                atspi_els = [e for e in atspi_els if _rect_intersects(e.bbox_screen, region)]
            elements = atspi_els
            mode_used = "desktop_atspi"
            native_grouped = True
            roi = _win_roi(target_win)
            # Explicit `region` is the caller's ROI verbatim: never deduct
            # the ~80px title strip from it (coverage + OCR ROI follow the
            # explicit region). The 80px exclusion applies only to the
            # default window-derived body ROI.
            blind = needs_visual_blind_spot(
                elements, roi, top_exclude_px=0 if region else 80
            )
            meta["visual_blind_spot"] = blind
            if blind["trigger"] or meta.get("atspi_timed_out"):
                raw_png = await _ensure_screenshot()
                body_roi = blind.get("body_roi") or roi
                ocr_els = await _recognize_ocr(body_roi)
                elements = _merge_ocr(elements, ocr_els)
                icon_els = await asyncio.to_thread(
                    self.som.detect_icon_candidates, raw_png, existing_elements=elements, roi=body_roi
                )
                elements = self._dedup_merge_elements(elements, icon_els, stats=dedup_stats)
                mode_used = "desktop_atspi+ocr+som"
                # R10: visual blind-spot supplementation must not drop the
                # native group structure. The merged element set (AT-SPI
                # grouped elements + OCR/icon supplements, which carry no
                # group_path and land in the default group) still renders
                # through `_format_native_table` below.

        elif branch_mode in ("markdown", "text"):
            # R10 single-traversal reuse: with controls requested, collect
            # once with text (per-node cap 20000 in atspi). When that
            # collection carries usable body text and nothing was truncated
            # (per-node text or traversal), build the paginated body from
            # the collected records — mirroring the extract_text worker's
            # segment rule — and skip the second full traversal. Truncated
            # or text-less collections fall back to extract_text (which
            # walks deeper / up to 1000 nodes) exactly as before.
            _reused_ctrl_els: list[UIElement] | None = None
            text_res: dict[str, Any] | None = None
            if include_controls:
                _ctrl_els, _ctrl_meta = await self.atspi.collect(
                    sway_windows=windows,
                    target_pid=target_pid,
                    window_id=eff_window_id,
                    screen_size=(sw, sh),
                    include_text=True,
                )
                _record_atspi(_ctrl_els, _ctrl_meta)
                _reused_ctrl_els = _ctrl_els
                # Single segment口径: reuse the centre function (its
                # name-fallback role set includes "label", which the old
                # inline loop dropped) so this path, the collect fallback
                # and `extract_text` can no longer drift apart.
                _seg_res = text_segments_from_accessible(
                    _ctrl_els, offset=eff_offset, max_chars=eff_max_chars
                )
                _meta_dict = _ctrl_meta if isinstance(_ctrl_meta, dict) else {}
                _text_truncated = bool(_meta_dict.get("text_truncated")) or any(
                    bool((_el.backend_handle or {}).get("text_truncated")) for _el in _ctrl_els
                )
                _traversal_truncated = bool(
                    _meta_dict.get("traversal_truncated")
                    or _meta_dict.get("truncated")
                    or _meta_dict.get("timed_out")
                    or _meta_dict.get("partial")
                )
                if int(_seg_res.get("segment_count") or 0) > 0 and not _text_truncated and not _traversal_truncated:
                    text_res = {
                        **_seg_res,
                        "source": "atspi_collect_reuse",
                        "text_truncated": False,
                    }
            if text_res is None:
                text_res = await self.atspi.extract_text(
                    sway_windows=windows,
                    target_pid=target_pid,
                    window_id=eff_window_id,
                    offset=eff_offset,
                    max_chars=eff_max_chars,
                    screen_size=(sw, sh),
                )
            text_slice = str(text_res.get("text") or "")
            total_chars = int(text_res.get("total_chars") or 0)
            truncated = bool(text_res.get("truncated"))
            if text_slice or total_chars > 0:
                mode_used = "desktop_text"
                meta["text"] = {
                    "total_chars": total_chars,
                    "offset": int(text_res.get("offset") or eff_offset),
                    "next_offset": text_res.get("next_offset"),
                    "truncated": truncated,
                    "scope": resolved_scope,
                    "source": str(text_res.get("source") or "atspi_text"),
                }
                text_table_raw = text_slice
                elements = []
                if include_controls:
                    if _reused_ctrl_els is not None:
                        # Already collected above (reuse or pre-extract
                        # attempt): never traverse a second time.
                        elements = _reused_ctrl_els
                    else:
                        ctrl_els, ctrl_meta = await self.atspi.collect(
                            sway_windows=windows,
                            target_pid=target_pid,
                            window_id=eff_window_id,
                            screen_size=(sw, sh),
                        )
                        _record_atspi(ctrl_els, ctrl_meta)
                        elements = ctrl_els
            else:
                ocr_els = await _recognize_ocr(_win_roi(target_win))
                meta["ocr_kept_count"] = len(ocr_els)
                full_text = cluster_ocr_paragraphs(ocr_els)
                total_chars = len(full_text)
                text_slice = full_text[eff_offset : eff_offset + eff_max_chars] if eff_max_chars > 0 else ""
                truncated = (eff_offset + len(text_slice)) < total_chars
                mode_used = "desktop_text_ocr"
                meta["text"] = {
                    "total_chars": total_chars,
                    "offset": eff_offset,
                    "next_offset": (eff_offset + len(text_slice)) if truncated else None,
                    "truncated": truncated,
                    "scope": resolved_scope,
                    "source": "ocr_paragraphs",
                }
                text_table_raw = text_slice
                elements = ocr_els
            # Native markdown/text honours `query` like the browser channel:
            # keep only matching text blocks (unfiltered text_slice above
            # still feeds HITL detection; no query means no filtering).
            if query and text_table_raw:
                filtered_text = filter_text_by_query(text_table_raw, query)
                if filtered_text != text_table_raw:
                    text_table_raw = filtered_text
                    if isinstance(meta.get("text"), dict):
                        meta["text"] = {**meta["text"], "query_filtered": True}
            if not needs_human and text_slice:
                _text_url = str(browser_state.get("url") or "")
                _text_title = str(browser_state.get("title") or active_win_norm.get("title") or "")
                try:
                    _nh_text, _reason_text = detect_hitl_challenge(
                        _text_url, _text_title, [], extra_texts=[text_slice]
                    )
                except TypeError:
                    _nh_text, _reason_text = False, ""
                    for _pattern, _pattern_reason in HITL_CHALLENGE_PATTERNS:
                        if _pattern.search(text_slice):
                            _nh_text, _reason_text = True, _pattern_reason
                            break
                if _nh_text:
                    needs_human = True
                    needs_human_reason = _reason_text

        elif req_mode == "ocr":
            await _ensure_screenshot()
            ocr_els = await _recognize_ocr(_win_roi(target_win))
            meta["ocr_kept_count"] = len(ocr_els)
            elements = ocr_els
            mode_used = "ocr"

        elif req_mode == "visual":
            raw_png = await _ensure_screenshot()
            roi = _win_roi(target_win)
            if chrome_focused and self.browser.is_running:
                b_els, b_state, nh, nh_reason = await _browser_observe(cap)
                if b_state.get("tab_id"):
                    b_state["active_tab_id"] = b_state["tab_id"]
                browser_state = b_state
                elements = b_els
                needs_human = nh
                needs_human_reason = nh_reason
            else:
                atspi_els, atspi_meta_vis = await self.atspi.collect(
                    sway_windows=windows,
                    target_pid=target_pid,
                    window_id=eff_window_id,
                    screen_size=(sw, sh),
                )
                _record_atspi(atspi_els, atspi_meta_vis)
                elements = atspi_els

            ocr_els = await _recognize_ocr(roi)
            elements = _merge_ocr(elements, ocr_els)
            icon_els = await asyncio.to_thread(
                self.som.detect_icon_candidates, raw_png, existing_elements=elements, roi=roi
            )
            elements = self._dedup_merge_elements(elements, icon_els, stats=dedup_stats)
            mode_used = "visual_som"

        else:
            raise HTTPException(status_code=400, detail=f"Unsupported observe mode: {req_mode!r}")

        if not preserve_all_refs:
            elements = elements[:cap]
        if preserve_refs:
            for el in elements:
                el.name = sanitize_untrusted_text(el.name, 140)
                if el.value is not None:
                    el.value = sanitize_untrusted_text(str(el.value), 120)
        else:
            for idx, el in enumerate(elements, start=1):
                el.ref = f"@e{idx}"
                el.name = sanitize_untrusted_text(el.name, 140)
                if el.value is not None:
                    el.value = sanitize_untrusted_text(str(el.value), 120)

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
            self.action_lock.set_mode(
                ControlMode.NEEDS_HUMAN.value,
                reason=needs_human_reason,
                origin="daemon:hitl_challenge",
            )
            await self.broadcast_event(
                "needs_human",
                {
                    "control_mode": self.action_lock.mode,
                    "reason": needs_human_reason,
                    **self.action_lock.lock_diagnostics,
                },
            )

        if text_table_raw is not None:
            raw_table = text_table_raw
            if elements and include_controls:
                ctrl_lines = "\n".join(self._compact_line(el) for el in elements)
                if ctrl_lines:
                    raw_table = f"{raw_table}\n{ctrl_lines}" if raw_table else ctrl_lines
            compact_table = wrap_untrusted_page_block(raw_table)
        elif table_raw is not None:
            full_raw = table_raw
            if dialog_lines:
                full_raw = "\n".join([*dialog_lines, full_raw]) if full_raw else "\n".join(dialog_lines)
            # No `[BEGIN...` passthrough: no producer emits a pre-wrapped
            # table, and page/native text starting with `[BEGIN` must not
            # bypass the central isolation boundary.
            compact_table = wrap_untrusted_page_block(full_raw)
        elif diff and not preserve_refs and branch_mode in ("auto", "desktop"):
            base_els = list(base_snap.elements) if base_snap is not None else []
            diff_lines, diff_payload = diff_native_elements(base_els, elements)
            meta["diff_payload"] = diff_payload
            compact_table = wrap_untrusted_page_block("\n".join(diff_lines))
        elif native_grouped:
            compact_table = wrap_untrusted_page_block(self._format_native_table(elements))
        else:
            raw_table = "\n".join(self._compact_line(el) for el in elements)
            compact_table = wrap_untrusted_page_block(raw_table)

        screenshot_b64: str | None = None
        if include_screenshot:
            raw_png = await _ensure_screenshot()
            if som:
                out_png, out_w, out_h = await asyncio.to_thread(
                    self.som.annotate, raw_png, elements, max_width=1280
                )
            else:
                out_png, out_w, out_h = await asyncio.to_thread(
                    self.som.resize_image, raw_png, max_width=1280
                )
            self.last_screenshot_scale_size = (out_w, out_h)
            screenshot_b64 = base64.b64encode(out_png).decode("ascii")
        elif som:
            # R10: no screenshot was requested, so drawing the annotated
            # SoM image on the daemon would be pure waste (the MCP layer
            # only attaches an image when include_screenshot=True). Skip
            # capture+annotate entirely; element coordinates are already
            # carried statelessly in the snapshot elements/meta.
            meta["som_skipped"] = True

        meta["sources"] = dict(collections.Counter(str(el.source) for el in elements))
        meta["dedup_dropped"] = int(dedup_stats.get("dedup_dropped", 0))
        meta["dedup_kept_secondary"] = int(dedup_stats.get("dedup_kept_secondary", 0))
        _coverage = browser_state.get("coverage") if isinstance(browser_state, dict) else None
        if _coverage is not None and meta.get("coverage") is None:
            meta["coverage"] = _coverage
            meta["browser_coverage"] = _coverage
        if isinstance(meta.get("coverage"), dict) and meta["coverage"].get("skipped_frames") is not None:
            meta["skipped_frames"] = int(meta["coverage"].get("skipped_frames") or 0)
        elif isinstance(browser_state, dict) and browser_state.get("skipped_frames") is not None:
            meta["skipped_frames"] = int(browser_state.get("skipped_frames") or 0)
        if ocr_last_meta:
            meta["ocr"] = dict(ocr_last_meta)
            meta["ocr_last_meta"] = meta["ocr"]
        meta["lock"] = self.action_lock.lock_diagnostics
        # R10 epoch carry: the snapshot record itself remembers the daemon
        # stale_snapshot_epoch it was minted at (mirrors the `_snapshots`
        # pair epoch), so freshness checks can detect a takeover hand-back.
        meta["snapshot_epoch"] = int(_observe_epoch_start)
        meta["snapshot_stale_generation"] = int(_observe_stale_gen_start)
        # Commit-time supersession check (no awaits between here and the
        # install below): if the epoch or the flag-only generation moved
        # while this probe was in flight, a concurrent action/nav already
        # superseded this snapshot — it must not overwrite `latest_snapshot`.
        _epoch_now = int(getattr(getattr(self, "action_lock", None), "stale_snapshot_epoch", 0) or 0)
        _gen_now = int(getattr(self, "_snapshot_stale_generation", 0) or 0)
        _snapshot_superseded = _epoch_now != _observe_epoch_start or _gen_now != _observe_stale_gen_start
        if _snapshot_superseded:
            meta["snapshot_superseded"] = True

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
            meta=meta,
        )

        # Epoch+generation守门 (R20): only an installable snapshot enters
        # the bounded pair store. A superseded snapshot (epoch or
        # generation moved mid-probe) is returned to its caller with
        # `meta["snapshot_superseded"]` but never inserted into
        # `_snapshots` — inserting it used to let generation-only
        # superseded ids pass the epoch gate as fresh on explicit lookup
        # and evict the live `latest_snapshot` pair from the 8-capacity
        # store (silently skipping later epoch校验).
        # `observe` does not hold `serial_lock`, so a concurrent
        # nav/takeover (epoch) or click/type/scroll/ui_action completion
        # (generation) during the probe supersedes this snapshot: keep the
        # newer `latest_snapshot` (element lists for click(text)/ui_find
        # must never regress to this straddling probe) and leave the
        # stale flag set. Stored pair epoch is the start epoch for
        # installable snapshots, so a later takeover still reports stale.
        if not _snapshot_superseded:
            self._snapshots[snap_id] = (_observe_epoch_start, snapshot)
            while len(self._snapshots) > 8:
                self._snapshots.popitem(last=False)
            self.latest_snapshot = snapshot
            self._snapshot_invalidated = False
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


    def _next_ref_number(self, elements: list[UIElement]) -> int:
        max_ref = 0
        for el in elements:
            m = re.match(r"^@e(\d+)$", str(el.ref or ""))
            if m:
                max_ref = max(max_ref, int(m.group(1)))
        return max_ref

    @staticmethod
    def _is_dialog_origin_element(el: UIElement, dialog_window_id: Any = None) -> bool:
        """Whether a snapshot element came from the merged native-dialog scan.

        Browser-channel snapshots merge exactly one non-browser source: the
        AT-SPI scan scoped to the qualified floating dialog window
        (`meta["dialog_window_id"]`). Its elements are `atspi`-source records
        whose `backend_handle.window_id` names that dialog window (the file
        chooser scan filters to a single window). Explicit dialog markers in
        the handle/source are honoured too, so a marked element survives even
        when the snapshot meta lost the window id.
        """
        handle = getattr(el, "backend_handle", None)
        if not isinstance(handle, dict):
            handle = {}
        if handle.get("dialog") or handle.get("from_dialog") or handle.get("dialog_origin"):
            return True
        if str(getattr(el, "source", "") or "") == "dialog":
            return True
        if dialog_window_id is None:
            return False
        if handle.get("window_id") is not None and str(handle.get("window_id")) == str(dialog_window_id):
            return True
        # Fourth criterion (R15 narrowed): an `atspi` element only counts as
        # dialog-origin when its recorded window *is* the dialog window.
        # Any `atspi` element of any other (or no) window must not be
        # preserved as a dialog element on a browser ui_find merge.
        return (
            str(getattr(el, "source", "") or "") == "atspi"
            and handle.get("window_id") is not None
            and str(handle.get("window_id")) == str(dialog_window_id)
        )

    def _raise_if_latest_snapshot_stale(self, context: str = "ui_find") -> None:
        """409 when the latest snapshot predates a human-takeover epoch bump.

        Snapshots are stored with the `stale_snapshot_epoch` at creation;
        after a takeover hand-back the epoch moves on and the old snapshot's
        `@eN` refs are void. Registering fresh finds into it would resurrect
        dead refs, so callers must re-observe first. Unregistered snapshots
        (no epoch on record) are treated as current, mirroring `_lookup_ref`.
        """
        snap = getattr(self, "latest_snapshot", None)
        if snap is None:
            return
        snapshots = getattr(self, "_snapshots", None) or {}
        pair = snapshots.get(snap.snapshot_id) if isinstance(snapshots, dict) else None
        if pair is None:
            # R20: a missing pair must not silently skip the epoch gate —
            # fall back to the epoch carried on the snapshot record itself
            # (`meta["snapshot_epoch"]`, set by every installable observe).
            _meta = getattr(snap, "meta", None)
            _meta_epoch = _meta.get("snapshot_epoch") if isinstance(_meta, dict) else None
            if _meta_epoch is None:
                return
            try:
                pair = (int(_meta_epoch), snap)
            except (TypeError, ValueError):
                return
        current_epoch = getattr(getattr(self, "action_lock", None), "stale_snapshot_epoch", pair[0])
        if pair[0] == current_epoch:
            return
        raise HTTPException(
            status_code=409,
            detail={
                "ok": False,
                "status_code": 409,
                "error_code": "stale_snapshot_epoch",
                "error": (
                    f"Latest snapshot {snap.snapshot_id!r} is stale: stale_snapshot_epoch "
                    f"changed ({pair[0]} -> {current_epoch}) after human takeover; "
                    f"{context} did not modify it. Call observe first to mint a fresh snapshot."
                ),
                "snapshot_id": snap.snapshot_id,
                "latest_snapshot_id": snap.snapshot_id,
                "snapshot_epoch": pair[0],
                "stale_snapshot_epoch": current_epoch,
                "hint": "call observe first",
            },
        )

    @staticmethod
    def _native_nearby_controls(
        matched: UIElement,
        elements: list[UIElement],
        *,
        cap: int = 5,
        max_distance_px: float = 400.0,
    ) -> list[UIElement]:
        """Neighbour controls of a native `ui_find` match (pure).

        Mirrors the browser `ui_find` contract (finder.py `_nearby_controls`):
        controls sharing the match's container, ranked by proximity, capped at
        five. The native tree exposes direct-parent locators instead of DOM
        ancestors, so same-parent siblings (grouped by `parent_path`, ordered
        by `sibling_index`) stand in for the container. Elements without a
        `parent_path` (OCR-only / un-structured records) fall back to spatial
        proximity so the field is never silently empty on those sources.
        """

        def _handle(el: UIElement) -> dict[str, Any]:
            handle = el.backend_handle
            return handle if isinstance(handle, dict) else {}

        def _is_control(el: UIElement) -> bool:
            handle = _handle(el)
            return (
                el.role in ATSPI_INTERACTIVE_ROLES
                or bool(handle.get("actions"))
                or bool(handle.get("action_entries"))
            )

        def _parent_path(el: UIElement) -> tuple[int, ...] | None:
            raw = _handle(el).get("parent_path")
            if not isinstance(raw, (list, tuple)) or not raw:
                return None
            try:
                return tuple(int(v) for v in raw)
            except (TypeError, ValueError):
                return None

        def _sibling_index(el: UIElement) -> int | None:
            raw = _handle(el).get("sibling_index")
            if isinstance(raw, bool):
                return None
            try:
                return int(raw) if raw is not None else None
            except (TypeError, ValueError):
                return None

        parent = _parent_path(matched)
        if parent is not None:
            matched_sib = _sibling_index(matched)
            siblings: list[tuple[float, int, UIElement]] = []
            for order, el in enumerate(elements):
                if el is matched or not _is_control(el) or _parent_path(el) != parent:
                    continue
                sib = _sibling_index(el)
                dist = (
                    float(abs(sib - matched_sib))
                    if sib is not None and matched_sib is not None
                    else float("inf")
                )
                siblings.append((dist, order, el))
            siblings.sort(key=lambda item: (item[0], item[1]))
            return [el for _dist, _order, el in siblings[:cap]]

        # No container locator (OCR fallback / legacy records): rank every
        # interactive control by cheap screen-space proximity instead.
        cx, cy = float(matched.center[0]), float(matched.center[1])
        spatial: list[tuple[float, int, UIElement]] = []
        for order, el in enumerate(elements):
            if el is matched or not _is_control(el):
                continue
            dx = abs(float(el.center[0]) - cx)
            dy = abs(float(el.center[1]) - cy)
            dist = dy + 0.25 * dx
            if dist > max_distance_px:
                continue
            spatial.append((dist, order, el))
        spatial.sort(key=lambda item: (item[0], item[1]))
        return [el for _dist, _order, el in spatial[:cap]]

    async def _ensure_snapshot_for_found(self, found: list[UIElement], mode_used: str) -> ObservationSnapshot:
        """Register freshly found elements into the latest snapshot (or mint one).

        Raises a structured 409 (`stale_snapshot_epoch`) without touching the
        snapshot when the latest snapshot was invalidated by a takeover.
        """
        if self.latest_snapshot is not None:
            self._raise_if_latest_snapshot_stale(context="_ensure_snapshot_for_found")
            start = self._next_ref_number(self.latest_snapshot.elements)
            for el in found:
                if el.ref and any(existing.ref == el.ref for existing in self.latest_snapshot.elements):
                    continue
                start += 1
                el.ref = f"@e{start}"
                self.latest_snapshot.elements.append(el)
            return self.latest_snapshot
        snap_id = f"snap_{uuid.uuid4().hex[:10]}"
        for idx, el in enumerate(found, start=1):
            el.ref = f"@e{idx}"
        awin = await self.sway.get_active_window() if hasattr(self, "sway") else None
        snapshot = ObservationSnapshot(
            snapshot_id=snap_id,
            timestamp=round(time.time(), 3),
            mode_used=mode_used,
            screen_size=[self.coords.screen_w, self.coords.screen_h],
            control_mode=self.action_lock.mode,
            active_window=self._normalize_active_window_dict(awin),
            browser_state={},
            elements=list(found),
            compact_table="",
            needs_human=False,
            needs_human_reason="",
            meta={
                "source": "ui_find",
                "snapshot_epoch": int(self.action_lock.stale_snapshot_epoch),
            },
        )
        self._snapshots[snap_id] = (self.action_lock.stale_snapshot_epoch, snapshot)
        while len(self._snapshots) > 8:
            self._snapshots.popitem(last=False)
        self.latest_snapshot = snapshot
        return snapshot

    async def ui_find(
        self,
        *,
        text: str | None = None,
        pattern: str | None = None,
        role: str | None = None,
        selector: str | None = None,
        checked: Any = "any",
        near_text: str | None = None,
        in_viewport: bool = False,
        window_id: int | None = None,
        offset: int = 0,
        limit: int = 20,
    ) -> dict[str, Any]:
        """Unified whole-page / whole-window search (`ui_find`).

        Browser targets delegate to the adapter's zero-JS `ui_find` (refs are the
        adapter registry verbatim); native targets search the full target-window
        AT-SPI tree (beyond the 250-node render cap) with a viewport-OCR fallback.
        Never scrolls; matches are registered into the current snapshot as `@eN`.
        """
        # Flag-only stale generation at find start (mirrors `observe`):
        # the completion-time flag clears below must not overwrite a
        # concurrent action's mark that landed while this find ran.
        _ui_find_stale_gen_start = int(getattr(self, "_snapshot_stale_generation", 0) or 0)
        has_criterion = bool(text or pattern or role or selector or near_text) or (
            isinstance(checked, bool) or str(checked or "any").strip().lower() not in ("", "any", "all", "none")
        )
        if not has_criterion:
            return {
                "ok": False,
                "error": "ui_find requires at least one of text/pattern/role/selector/checked/near_text",
                "total": 0,
                "matches": [],
                "elements": [],
                "source": "none",
                "truncated": False,
            }
        if pattern:
            try:
                re.compile(str(pattern), re.IGNORECASE)
            except re.error as exc:
                return {
                    "ok": False,
                    "error_code": "invalid_pattern",
                    "error": f"Invalid ui_find pattern {pattern!r}: {exc}",
                    "total": 0,
                    "matches": [],
                    "elements": [],
                    "source": "none",
                    "truncated": False,
                }
        # Never append `@eN` to a snapshot voided by a human takeover: reject
        # up front (and again at write time in `_ensure_snapshot_for_found` /
        # the browser-branch registry swap) with a structured 409.
        self._raise_if_latest_snapshot_stale(context="ui_find")
        windows = await self.sway.list_windows()
        if window_id is not None:
            try:
                window_id = int(window_id)  # type: ignore[arg-type]
            except (TypeError, ValueError):
                return {
                    "ok": False,
                    "error_code": "invalid_window_id",
                    "error": f"window_id must be an integer: {window_id!r}",
                    "total": 0,
                    "matches": [],
                    "elements": [],
                    "source": "none",
                    "truncated": False,
                }
            if not any(w.get("id") == window_id for w in windows or []):
                return {
                    "ok": False,
                    "error_code": "window_not_found",
                    "error": f"No Sway window with id {window_id}",
                    "window_id": window_id,
                    "known_window_ids": [w.get("id") for w in windows or []],
                    "total": 0,
                    "matches": [],
                    "elements": [],
                    "source": "none",
                    "truncated": False,
                }
        active_win = next((w for w in windows if w.get("focused")), windows[0] if windows else None)
        target_win = self._resolve_target_window(windows, window_id)

        browser_ok = bool(self.browser.is_running) and getattr(self.browser, "mode", "") != "zero_cdp"
        use_browser = bool(browser_ok and (
            self._is_chrome_window(target_win)
            or (window_id is None and (active_win is None or self._is_chrome_window(active_win)))
        ))
        if use_browser:
            try:
                result = await self.browser.ui_find(
                    text=text,
                    pattern=pattern,
                    role=role,
                    selector=selector,
                    checked=checked,
                    near_text=near_text,
                    in_viewport=bool(in_viewport),
                    offset=int(offset or 0),
                    limit=int(limit or 20),
                )
            except re.error as exc:
                return {
                    "ok": False,
                    "error_code": "invalid_pattern",
                    "error": f"Invalid ui_find pattern {pattern!r}: {exc}",
                    "total": 0,
                    "matches": [],
                    "elements": [],
                    "source": "browser",
                    "truncated": False,
                }
            result = dict(result)
            # Browser path: adapter's `truncated` (DOM whole-document index
            # pagination口径) passes through verbatim; no native scan meta
            # is fabricated onto this route.
            result["source"] = "browser"
            if result.get("ok"):
                # Epoch may have moved while the browser search ran: re-check
                # immediately before swapping the registry into the snapshot.
                self._raise_if_latest_snapshot_stale(context="ui_find")
                registry = self.browser.current_ref_elements()
                seen: set[str] = set()
                uniq: list[UIElement] = []
                for reg_el in registry:
                    if reg_el.ref and reg_el.ref not in seen:
                        seen.add(reg_el.ref)
                        uniq.append(reg_el)
                if self.latest_snapshot is not None:
                    # Merge, don't overwrite: adapter refs stay verbatim
                    # (never renumbered), and dialog-origin elements already
                    # merged into this snapshot (native file-chooser scan)
                    # are retained after them so their refs stay lookup-able.
                    # A retained dialog element whose ref collides with an
                    # adapter ref is renumbered *past* the adapter maximum —
                    # the adapter numbering itself is never touched.
                    dialog_window_id = (self.latest_snapshot.meta or {}).get("dialog_window_id")
                    preserved = [
                        el
                        for el in self.latest_snapshot.elements
                        if self._is_dialog_origin_element(el, dialog_window_id)
                    ]
                    merged = list(uniq)
                    if preserved:
                        adapter_refs = {el.ref for el in uniq if el.ref}
                        max_ref = self._next_ref_number(merged)
                        for el in preserved:
                            if el.ref and el.ref in adapter_refs:
                                max_ref += 1
                                el.ref = f"@e{max_ref}"
                                adapter_refs.add(el.ref)
                            merged.append(el)
                    self.latest_snapshot.elements = merged
                    # The snapshot registry changed *now*: honest timestamps
                    # keep `snapshot_age_ms` from reporting ui_find-fresh
                    # refs as aged by the original observe.
                    self.latest_snapshot.timestamp = round(time.time(), 3)
                    self.latest_snapshot.meta = {
                        **(self.latest_snapshot.meta or {}),
                        "adapter_snapshot_id": result.get("snapshot_id"),
                    }
                    result["snapshot_id"] = self.latest_snapshot.snapshot_id
                else:
                    snap = await self._ensure_snapshot_for_found([], "ui_find")
                    snap.elements = uniq
                    snap.meta = {**(snap.meta or {}), "adapter_snapshot_id": result.get("snapshot_id")}
                    result["snapshot_id"] = snap.snapshot_id
                # The registry now reflects the latest page state (merged
                # above, or freshly minted in the else branch), so a prior
                # click/type/press/drag advisory invalidation no longer
                # applies. Epoch is untouched: refs stay reusable (R14).
                # Generation gate (symmetric with `observe`): only clear
                # when no flag-only stale mark landed while this find ran
                # — a concurrent action completing mid-find must stay
                # stale instead of being overwritten back to fresh.
                if int(getattr(self, "_snapshot_stale_generation", 0) or 0) == _ui_find_stale_gen_start:
                    self._snapshot_invalidated = False
                result["elements"] = [e.to_dict() for e in (result.get("elements") or [])]
            return result

        # Native route: full target-window tree, then OCR fallback on the viewport.
        target_pid = int(target_win.get("pid")) if target_win and target_win.get("pid") is not None else None
        eff_window_id = window_id if window_id is not None else (target_win.get("id") if target_win else None)
        sw, sh = await self.sway.get_screen_size()
        all_els, _meta = await self.atspi.collect(
            sway_windows=windows,
            target_pid=target_pid,
            window_id=eff_window_id,
            screen_size=(sw, sh),
            max_nodes=5000,
            # Full-text collection (same as the observe markdown route):
            # without it the worker drops pure-text label/static/paragraph
            # nodes and long text is only searchable via the name, which is
            # truncated at 160 chars upstream.
            include_text=True,
        )
        # Surface collect completeness verbatim at the top level (only keys
        # collect actually returned — missing keys are never fabricated).
        # `truncated` below is pagination OR scan truncation, so a capped /
        # timed-out scan can no longer masquerade as a complete-tree total.
        _meta_dict = _meta if isinstance(_meta, dict) else {}
        _scan_meta: dict[str, Any] = {
            _k: _meta_dict[_k]
            for _k in (
                "traversal_truncated",
                "text_truncated",
                "partial",
                "partial_count",
                "timed_out",
                "visited_nodes",
                "max_visited_nodes",
                "max_nodes",
                "max_depth",
                "records_capped",
                "visited_capped",
                "child_truncated",
                "child_truncated_count",
                "child_capped",
                "raw_depth_capped",
                "eff_depth_capped",
                "raw_depth_pruned_count",
                "eff_depth_pruned_count",
                "max_children_per_node",
                "frame_title_missing",
                "worker_stream_error",
                "resident_stream_error",
                "one_shot_stream_error",
                "worker_bad_line_count",
                "bad_line_count",
                "resident_bad_line_count",
                "one_shot_bad_line_count",
            )
            if _k in _meta_dict
        }
        try:
            _child_truncated_count = int(_meta_dict.get("child_truncated_count") or 0)
        except (TypeError, ValueError):
            _child_truncated_count = 0
        _scan_truncated = bool(
            _meta_dict.get("truncated")
            or _meta_dict.get("traversal_truncated")
            or _meta_dict.get("text_truncated")
            or _meta_dict.get("partial")
            or _meta_dict.get("timed_out")
            or _meta_dict.get("records_capped")
            or _meta_dict.get("visited_capped")
            or _meta_dict.get("child_truncated")
            or _child_truncated_count > 0
            or _meta_dict.get("child_capped")
            or _meta_dict.get("raw_depth_capped")
            or _meta_dict.get("eff_depth_capped")
        )
        warnings: list[str] = []
        if selector:
            warnings.append("selector is browser-only; ignored on the native route")
        pairs_result = search_native_elements(
            all_els,
            text=text,
            pattern=pattern,
            role=role,
            checked=checked,
            near_text=near_text,
            in_viewport=bool(in_viewport),
            screen_size=(sw, sh),
        )
        if isinstance(pairs_result, dict):
            # Structured invalid-pattern error from the search itself.
            return {
                **pairs_result,
                **_scan_meta,
                "truncated": bool(pairs_result.get("truncated") or _scan_truncated),
                "source": "atspi",
                "window_id": eff_window_id,
            }
        pairs = pairs_result
        source = "atspi"
        # Pool the neighbour lookup draws from: the AT-SPI scan normally, or
        # the OCR elements when the OCR fallback produced the matches (the
        # AT-SPI scan yielded none, so it holds no usable neighbours).
        _nearby_pool: list[UIElement] = all_els
        if not pairs:
            roi: list[int] | None = None
            roi_win = target_win or active_win
            if roi_win:
                r = roi_win.get("rect") or {}
                if int(r.get("width", 0)) > 16 and int(r.get("height", 0)) > 16:
                    roi = [int(r.get("x", 0)), int(r.get("y", 0)), int(r.get("width", 0)), int(r.get("height", 0))]
            try:
                ocr_png, _sz = await self.sway.capture_screenshot(allow_placeholder=True)
                ocr_els, _ocr_meta = await self.ocr.recognize(ocr_png, roi=roi)
                ocr_pairs = search_native_elements(
                    ocr_els,
                    text=text,
                    pattern=pattern,
                    role=role,
                    checked=checked,
                    near_text=near_text,
                    in_viewport=bool(in_viewport),
                    screen_size=(sw, sh),
                )
                if isinstance(ocr_pairs, dict):
                    warnings.append(str(ocr_pairs.get("error") or ocr_pairs.get("error_code") or "invalid pattern"))
                else:
                    pairs = ocr_pairs
                if pairs:
                    source = "ocr_fallback"
                    self.last_screenshot_bytes = ocr_png
                    _nearby_pool = list(ocr_els)
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("ui_find OCR fallback failed: %s", exc)
                warnings.append(f"OCR fallback unavailable: {exc}")
        total = len(pairs)
        if _scan_truncated:
            if source == "ocr_fallback":
                warnings.append(
                    "AT-SPI scan incomplete (truncated/partial/timed_out/capped); "
                    "matches shown via OCR fallback, but the AT-SPI scan is not a "
                    "verified whole-window total"
                )
            elif total == 0:
                warnings.append(
                    "AT-SPI scan incomplete (truncated/partial/timed_out/capped): "
                    "0 matches in the scanned portion does not prove the target is absent; "
                    "total=0 is the scanned-portion count, not a verified whole-window total"
                )
            else:
                warnings.append(
                    "AT-SPI scan incomplete (truncated/partial/timed_out/capped): "
                    f"total={total} is the match count in the scanned portion only, "
                    "not a verified whole-window total"
                )
        start = max(0, int(offset or 0))
        page_limit = max(1, int(limit or 20))
        page_pairs = pairs[start : start + page_limit]
        page_els = [el for el, _info in page_pairs]
        # Resolve each match's nearby controls *before* registration so the
        # neighbour elements get real `@eN` refs in the same snapshot pass and
        # are immediately click/action-able (not just decorative metadata).
        nearby_by_match: dict[int, list[UIElement]] = {}
        extra_els: list[UIElement] = []
        extra_ids: set[int] = set()
        for el, _info in page_pairs:
            neighbors = self._native_nearby_controls(el, _nearby_pool)
            nearby_by_match[id(el)] = neighbors
            for neighbor in neighbors:
                if id(neighbor) in extra_ids:
                    continue
                extra_ids.add(id(neighbor))
                extra_els.append(neighbor)
        register_els = list(page_els) + [
            el for el in extra_els if id(el) not in {id(pe) for pe in page_els}
        ]
        snap = await self._ensure_snapshot_for_found(register_els, "ui_find_native")
        # Native ui_find likewise registered freshly scanned elements into
        # the snapshot (append or fresh mint), so clear the advisory stale
        # flag here too; epoch untouched, same R14 semantics as browser.
        # Same generation gate as the browser branch / `observe`: a
        # concurrent mark landing mid-scan must not be cleared away.
        if int(getattr(self, "_snapshot_stale_generation", 0) or 0) == _ui_find_stale_gen_start:
            self._snapshot_invalidated = False
        matches: list[dict[str, Any]] = []
        for el, info in page_pairs:
            ref = el.ref or ""
            m = re.match(r"^@e(\d+)$", ref)
            matches.append(
                {
                    "ref": ref,
                    "ref_index": (int(m.group(1)) - 1) if m else -1,
                    "role": info["role"],
                    "name": info["name"],
                    "value": info.get("value"),
                    "checked": info.get("checked"),
                    "context": info.get("context", ""),
                    "group_title": info.get("group_title", ""),
                    "scroll_percent": None,
                    "in_viewport": bool(info.get("in_viewport")),
                    "bbox_screen": list(el.bbox_screen),
                    "center": list(el.center),
                    "distance_px": info.get("distance_px"),
                    "actions": info.get("actions", []),
                    "nearby_controls": [
                        {
                            "ref": neighbor.ref or "",
                            "role": neighbor.role,
                            "name": neighbor.name,
                            "checked": element_is_checked(neighbor),
                        }
                        for neighbor in nearby_by_match.get(id(el), [])
                        if neighbor.ref
                    ],
                }
            )
        return {
            "ok": True,
            "total": total,
            "offset": start,
            "limit": page_limit,
            "count": len(matches),
            "matches": matches,
            "elements": [e.to_dict() for e in page_els],
            "truncated": bool((start + page_limit) < total or _scan_truncated),
            **_scan_meta,
            "source": source,
            "snapshot_id": snap.snapshot_id,
            "window_id": eff_window_id,
            "warnings": warnings,
            "query": {
                "text": text,
                "pattern": pattern,
                "role": role,
                "selector": selector,
                "checked": checked,
                "near_text": near_text,
                "in_viewport": bool(in_viewport),
            },
        }

    # ------------------------------------------------------------------
    # Phase 3 dual track: gated `browser_eval` + native semantic `ui_action`
    # ------------------------------------------------------------------

    async def browser_eval(
        self,
        expression: str | None = None,
        *,
        world: str = "isolated",
        timeout_s: float = 10.0,
    ) -> dict[str, Any]:
        """Execute `browser_eval` with no JS content screening (R26).

        The agent has full browser control once the desktop ActionLock
        passes: there is no allow_js_eval/env-var switch at this layer.
        Only the desktop lock, serialisation, structured error handling
        and result sanitisation/truncation apply below.
        """
        lock = getattr(self, "action_lock", None)
        if lock is not None and getattr(lock, "blocks_ai_actions", False):
            return self._desktop_locked_result()
        browser = getattr(self, "browser", None)
        eval_fn = getattr(browser, "browser_eval", None) if browser is not None else None
        if eval_fn is None:
            return {
                "ok": False,
                "status": "error",
                "error_code": "browser_eval_unavailable",
                "error": "Browser adapter does not expose browser_eval",
                "allow_js_eval": True,
            }

        async def _run_eval() -> dict[str, Any]:
            try:
                out = await eval_fn(str(expression or ""), world=str(world or "isolated"), timeout_s=timeout_s)
            except Exception as exc:  # page-script/transport errors must not crash the daemon
                return {
                    "ok": False,
                    "status": "error",
                    "error_code": "eval_failed",
                    "error": sanitize_untrusted_text(f"browser_eval failed: {exc}", 2000),
                    "allow_js_eval": True,
                }
            if not isinstance(out, dict):
                return {"ok": False, "error_code": "eval_failed", "error": "browser_eval returned a non-dict result"}
            return out

        # Serialise with every other daemon action; a locked desktop keeps the
        # established needs_human semantics instead of touching CDP.
        serial = getattr(lock, "serial_lock", None) if lock is not None else None
        if serial is not None:
            async with serial:
                if lock is not None and getattr(lock, "blocks_ai_actions", False):
                    return self._desktop_locked_result()
                result = await _run_eval()
        else:
            result = await _run_eval()
        result = dict(result)
        # Non-string page-controlled values pass the daemon sanitizer too
        # (recursively); numeric/bool results are preserved by the helper.
        if "value" in result:
            result["value"] = sanitize_eval_value(result.get("value"))
        if isinstance(result.get("error"), str):
            result["error"] = sanitize_untrusted_text(result["error"], 2000)
        result.setdefault("allow_js_eval", True)
        return result

    async def ui_action(
        self,
        *,
        action: str = "invoke",
        ref: str | None = None,
        text: str | None = None,
        index: int = 0,
        role: str | None = None,
        near_text: str | None = None,
        window_id: int | None = None,
        snapshot_id: str | None = None,
        action_name: str | None = None,
        value: Any = None,
        verify: str | None = "light",
    ) -> dict[str, Any]:
        """Native semantic action (`invoke`/`set_value`) on one AT-SPI element.

        Target resolution: `ref` (latest snapshot, preferred) or `text` substring
        searched over the active/target window's full AT-SPI tree (`index`-th
        hit). The action itself runs in the resident AT-SPI worker (one-shot
        fallback, 1.5s SIGKILL self-heal) via `AtspiCollector.perform_action`.
        Unsupported interfaces return a structured error with the element's
        role/actions — never a silent success. Post-action verification is
        light by default (`verify=full|light|none`).
        """
        lock = getattr(self, "action_lock", None)
        if lock is not None and getattr(lock, "blocks_ai_actions", False):
            return self._desktop_locked_result()
        serial = getattr(lock, "serial_lock", None) if lock is not None else None
        if serial is not None:
            async with serial:
                return await self._ui_action_locked(
                    action=action,
                    ref=ref,
                    text=text,
                    index=index,
                    role=role,
                    near_text=near_text,
                    window_id=window_id,
                    snapshot_id=snapshot_id,
                    action_name=action_name,
                    value=value,
                    verify=verify,
                )
        return await self._ui_action_locked(
            action=action,
            ref=ref,
            text=text,
            index=index,
            role=role,
            near_text=near_text,
            window_id=window_id,
            snapshot_id=snapshot_id,
            action_name=action_name,
            value=value,
            verify=verify,
        )

    async def _ui_action_locked(
        self,
        *,
        action: str = "invoke",
        ref: str | None = None,
        text: str | None = None,
        index: int = 0,
        role: str | None = None,
        near_text: str | None = None,
        window_id: int | None = None,
        snapshot_id: str | None = None,
        action_name: str | None = None,
        value: Any = None,
        verify: str | None = "light",
    ) -> dict[str, Any]:
        # Hold-lock re-check: the caller may have queued on `serial_lock`
        # before the desktop lock engaged (`ui_action` checks pre-acquire;
        # `execute_action`/`browser_eval` re-check inside the lock). Never
        # perform the AT-SPI action after a queued lock trigger.
        _lock_now = getattr(self, "action_lock", None)
        if _lock_now is not None and getattr(_lock_now, "blocks_ai_actions", False):
            return self._desktop_locked_result()
        kind = str(action or "invoke").strip().lower()
        verify_mode = str(verify or "light").strip().lower()
        if verify_mode not in ("full", "light", "none"):
            verify_mode = "light"

        def _fail(
            error_code: str,
            error: str,
            *,
            target: dict[str, Any] | None = None,
            result: dict[str, Any] | None = None,
        ) -> dict[str, Any]:
            return {
                "ok": False,
                "status": "error",
                "error_code": error_code,
                "error": error,
                "action": kind,
                "target": target or {},
                "role": (target or {}).get("role", ""),
                "actions": list((target or {}).get("actions") or []),
                "result": result,
                "action_result": result,
                "verify": VerifyResult(
                    settled=True,
                    changed=False,
                    warnings=[f"verify skipped: {error_code}"],
                    # Every `_fail` call site is pre-capture validation /
                    # target resolution: no pre-state exists yet, so the
                    # URL is unknown (`None`), never an observed `""`.
                    url_before=None,
                    url_after=None,
                ).to_dict(),
            }

        if kind not in ("invoke", "set_value"):
            return _fail(
                "unsupported_action",
                f"Unsupported ui_action action {kind!r}; expected 'invoke' or 'set_value'",
                target={"ref": ref, "actions": []},
            )
        if kind == "set_value" and value is None:
            return _fail(
                "value_required",
                "ui_action(action='set_value') requires a 'value' argument",
                target={"ref": ref, "actions": []},
            )

        el: UIElement | None = None
        resolution = ""
        _target_search_meta: dict[str, Any] = {}
        if ref:
            try:
                el = self._lookup_ref(str(ref), snapshot_id=snapshot_id)
                resolution = "ref"
            except Exception as exc:
                detail = getattr(exc, "detail", None) or str(exc)
                return _fail("ref_not_found", str(detail), target={"ref": str(ref), "actions": []})
        elif text:
            try:
                windows = await self.sway.list_windows()
            except Exception:
                windows = []
            if window_id is not None and not any(w.get("id") == window_id for w in windows or []):
                return _fail(
                    "window_not_found",
                    f"No Sway window with id {window_id}",
                    target={"text": text, "window_id": window_id, "actions": []},
                )
            target_win = self._resolve_target_window(windows, window_id)
            target_pid = int(target_win.get("pid")) if target_win and target_win.get("pid") is not None else None
            eff_window_id = window_id if window_id is not None else (target_win.get("id") if target_win else None)
            try:
                sw, sh = await self.sway.get_screen_size()
            except Exception:
                sw, sh = int(getattr(self.coords, "screen_w", 1920) or 1920), int(getattr(self.coords, "screen_h", 1080) or 1080)
            try:
                all_els, _meta = await self.atspi.collect(
                    sway_windows=windows,
                    target_pid=target_pid,
                    window_id=eff_window_id,
                    screen_size=(sw, sh),
                    max_nodes=5000,
                    include_text=True,
                )
            except Exception as exc:
                return _fail("target_search_failed", f"AT-SPI full-tree search failed: {exc}", target={"text": text, "actions": []})
            # Full-tree search completeness (verbatim keys only): a capped /
            # timed-out scan must not read as a definitive not-found below.
            _search_meta_dict = _meta if isinstance(_meta, dict) else {}
            _target_search_meta = {
                _k: _search_meta_dict[_k]
                for _k in ("truncated", "partial")
                if _k in _search_meta_dict
            }
            pairs_result = search_native_elements(
                all_els,
                text=text,
                role=role,
                near_text=near_text,
                screen_size=(sw, sh),
            )
            if isinstance(pairs_result, dict):
                _search_fail = _fail(
                    str(pairs_result.get("error_code") or "invalid_pattern"),
                    str(pairs_result.get("error") or "Invalid pattern"),
                    target={"text": text, "role": role, "actions": [], **_target_search_meta},
                )
                _search_fail.update(_target_search_meta)
                return _search_fail
            pairs = pairs_result
            want = max(0, int(index or 0))
            if want >= len(pairs):
                _not_found = _fail(
                    "target_not_found",
                    f"No AT-SPI element matching text {text!r} (index {want}, total {len(pairs)})",
                    target={"text": text, "role": role, "total": len(pairs), "actions": [], **_target_search_meta},
                )
                _not_found.update(_target_search_meta)
                return _not_found
            el = pairs[want][0]
            resolution = "text_full_tree"
            try:
                await self._ensure_snapshot_for_found([el], "ui_action")
            except Exception:
                pass
        else:
            return _fail(
                "target_required",
                "ui_action requires a target: pass 'ref' (preferred) or 'text'",
                target={"actions": []},
            )

        handle = dict(el.backend_handle or {}) if isinstance(getattr(el, "backend_handle", None), dict) else {}
        handle_actions = [str(a) for a in (handle.get("actions") or []) if str(a)]
        target_info: dict[str, Any] = {
            "ref": el.ref or ref,
            "role": el.role,
            "name": el.name,
            "source": el.source,
            "bbox_screen": list(el.bbox_screen),
            "atspi_path": handle.get("atspi_path"),
            "actions": handle_actions,
            "resolution": resolution,
            **_target_search_meta,
        }
        if el.source and str(el.source) != ElementSource.ATSPI.value:
            _unsupported = _fail(
                "unsupported_source",
                f"ui_action is a native AT-SPI action; element source is {el.source!r}",
                target=target_info,
            )
            _unsupported.update(_target_search_meta)
            return _unsupported
        atspi_path = handle.get("atspi_path")
        if not atspi_path:
            _missing_path = _fail(
                "missing_atspi_path",
                "Element has no AT-SPI path (backend_handle.atspi_path missing); cannot perform native action",
                target=target_info,
            )
            _missing_path.update(_target_search_meta)
            return _missing_path

        # Pre-action state for light verify (only when a verify engine exists).
        verify_engine = getattr(self, "verify_engine", None)
        pre_state = None
        if verify_mode != "none" and verify_engine is not None:
            try:
                bstate_pre = await self.browser.get_browser_state()
            except Exception:
                bstate_pre = {}
            try:
                awin_pre = await self.sway.get_active_window()
            except Exception:
                awin_pre = None
            try:
                pre_state = await verify_engine.capture_pre_state(
                    browser_state=bstate_pre,
                    active_window=awin_pre,
                    elements=[el],
                )
                pre_state = self._annotate_pre_state_url(pre_state, bstate_pre)
            except Exception:
                pre_state = None

        atspi_obj = getattr(self, "atspi", None)
        perform_result: dict[str, Any] | None = None
        try:
            if atspi_obj is not None and hasattr(atspi_obj, "perform_action"):
                perform_result = await atspi_obj.perform_action(
                    atspi_path,
                    action=kind,
                    action_name=action_name,
                    value=value,
                )
            elif atspi_obj is not None and kind == "invoke" and hasattr(atspi_obj, "invoke_action"):
                perform_result = await atspi_obj.invoke_action(atspi_path, action_name=action_name)
            elif atspi_obj is not None and kind == "set_value" and hasattr(atspi_obj, "set_value_action"):
                perform_result = await atspi_obj.set_value_action(atspi_path, value=value)
            else:
                perform_result = {
                    "ok": False,
                    "error_code": "atspi_performer_unavailable",
                    "error": "AT-SPI collector does not expose perform_action/invoke_action/set_value_action",
                    "actions": handle_actions,
                }
        except Exception as exc:
            perform_result = {
                "ok": False,
                "error_code": "atspi_perform_failed",
                "error": f"AT-SPI perform failed: {exc}",
                "actions": handle_actions,
            }
        if not isinstance(perform_result, dict):
            perform_result = {"ok": False, "error_code": "atspi_perform_failed", "error": "AT-SPI perform returned a non-dict result", "actions": handle_actions}

        fresh_actions = [str(a) for a in (perform_result.get("actions") or []) if str(a)]
        if fresh_actions:
            target_info["actions"] = fresh_actions
        if perform_result.get("role"):
            target_info["role"] = str(perform_result["role"])

        # Synthetic-verify URL口径 (mirrors `execute_action`'s verify=none
        # synthesis): preserve a captured pre-state URL verbatim — including
        # the `None` unknown sentinel — and publish `None` when no capture
        # happened (verify=none / capture failed), never a fake observed `""`.
        _pre_url = getattr(pre_state, "url", None)

        if not perform_result.get("ok"):
            error_code = str(perform_result.get("error_code") or "ui_action_failed")
            error_text = str(perform_result.get("error") or "AT-SPI action failed")
            failed = _fail(error_code, error_text, target=target_info, result=perform_result)
            failed.update(_target_search_meta)
            failed["verify"] = VerifyResult(
                settled=True,
                changed=False,
                warnings=["verify skipped: ui_action did not succeed"],
                # The action failed, so the URL did not change: after = before.
                url_before=_pre_url,
                url_after=_pre_url,
            ).to_dict()
            return failed

        # Post-action verify: full/light via the shared engine when available,
        # synthetic (but explicit) otherwise — never a silent skip.
        after_png: bytes | None = None
        if verify_mode == "none":
            verify_dict = VerifyResult(
                settled=True,
                changed=False,
                warnings=["verify=none: post-action verification skipped"],
                # No capture happens for verify=none, so `_pre_url` is the
                # `None` unknown sentinel — exactly `execute_action`'s
                # `_none_url = getattr(pre_state, "url", None)`口径.
                url_before=_pre_url,
                url_after=_pre_url,
            ).to_dict()
        elif pre_state is not None and verify_engine is not None:
            try:
                verify_res, after_png = await verify_engine.verify_post_action(
                    pre_state,
                    post_context_fn=lambda vm=verify_mode: self._post_verify_context(pre_state, mode=vm),
                    expect_change=True,
                )
                if after_png:
                    self.last_screenshot_bytes = after_png
                verify_dict = verify_res.to_dict() if hasattr(verify_res, "to_dict") else dict(verify_res)  # type: ignore[arg-type]
            except Exception as exc:
                verify_dict = VerifyResult(
                    settled=True,
                    changed=True,
                    warnings=[f"{verify_mode} verify failed: {exc}"],
                    # A pre-state exists here (branch condition), so publish
                    # its URL verbatim; verification raised before any
                    # post-action observation, so the after-URL is unknown.
                    url_before=_pre_url,
                    url_after=None,
                ).to_dict()
        else:
            verify_dict = VerifyResult(
                settled=True,
                changed=True,
                warnings=["light verify: verify engine unavailable; trusting AT-SPI action result"],
                # This branch is reached only with no captured pre-state
                # (engine unavailable or capture failed), and no post-action
                # observation either: both URLs stay unknown (`None`).
                url_before=_pre_url,
                url_after=_pre_url,
            ).to_dict()

        # Consume the structured AT-SPI result like every other action:
        # success invalidates the snapshot, leaves a trace, broadcasts, and a
        # needs_human verdict pulls the desktop lock (unless already cleared).
        self._mark_snapshot_stale("ui_action")
        cleared_url = str(getattr(self, "_human_cleared_url", "") or "")
        if verify_dict.get("needs_human") and cleared_url and str(verify_dict.get("url_after") or "") == cleared_url:
            verify_dict = {**verify_dict, "needs_human": False, "needs_human_reason": ""}
        trace_entry: dict[str, Any] | None = None
        traces_obj = getattr(self, "traces", None)
        if traces_obj is not None and hasattr(traces_obj, "record_step"):
            try:
                trace_entry = await asyncio.to_thread(
                    traces_obj.record_step,
                    op="ui_action",
                    args={
                        "action": kind,
                        "ref": el.ref or ref,
                        "text": text,
                        "action_name": action_name,
                        "has_value": value is not None,
                    },
                    resolved_target=dict(target_info),
                    latency_ms=0.0,
                    verify_dict=dict(verify_dict),
                    before_png=pre_state.raw_png if pre_state is not None else None,
                    after_png=after_png,
                    status="needs_human" if verify_dict.get("needs_human") else "ok",
                    recording_name=None,
                )
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("ui_action trace record failed: %s", exc)
                trace_entry = None
        if hasattr(self, "_ws_subscribers"):
            try:
                await self.broadcast_event("action_verified", {"op": "ui_action", "verify": verify_dict})
                if isinstance(trace_entry, dict):
                    await self.broadcast_event(
                        "trace_added",
                        {k: v for k, v in trace_entry.items() if not k.startswith("thumb_")},
                    )
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("ui_action broadcast failed: %s", exc)
        lock_obj = getattr(self, "action_lock", None)
        if verify_dict.get("needs_human") and lock_obj is not None and getattr(lock_obj, "mode", None) == ControlMode.AI_AUTO.value:
            try:
                lock_obj.set_mode(
                    ControlMode.NEEDS_HUMAN.value,
                    reason=str(verify_dict.get("needs_human_reason") or "ui_action verify flagged needs_human"),
                    origin="daemon:ui_action_verify_hitl",
                )
                if hasattr(self, "_ws_subscribers"):
                    await self.broadcast_event(
                        "needs_human",
                        {
                            "control_mode": lock_obj.mode,
                            "reason": lock_obj.needs_human_reason,
                            **lock_obj.lock_diagnostics,
                        },
                    )
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("ui_action needs_human lock failed: %s", exc)

        out: dict[str, Any] = {
            "ok": True,
            "status": "needs_human" if verify_dict.get("needs_human") else "ok",
            "action": kind,
            "target": target_info,
            "ref": el.ref or ref,
            "role": target_info.get("role", el.role),
            "actions": list(target_info.get("actions") or []),
            "result": perform_result,
            "action_result": perform_result,
            "verify": verify_dict,
        }
        out.update(_target_search_meta)
        if perform_result.get("action_name"):
            out["action_name"] = perform_result["action_name"]
        if "via" in perform_result:
            out["via"] = perform_result["via"]
        if "value" in perform_result:
            out["value"] = perform_result["value"]
        out["snapshot_stale"] = True
        if isinstance(trace_entry, dict):
            out["trace"] = {k: v for k, v in trace_entry.items() if not k.startswith("thumb_")}
        return out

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
                raise HTTPException(status_code=409, detail=f"Unknown, expired or stale snapshot_id {snapshot_id!r}; call observe first.")
            epoch, snap = pair
            if epoch != self.action_lock.stale_snapshot_epoch:
                raise HTTPException(
                    status_code=409,
                    detail=f"Snapshot {snapshot_id!r} is stale after human takeover; call observe first.",
                )
            # R20 generation gate (explicit pinning only): a snapshot whose
            # mint-time stale generation no longer matches the daemon's
            # current generation was superseded by a flag-only action
            # (click/type/scroll/...) — the epoch gate above cannot see it,
            # so report stale instead of silently serving it as fresh.
            # The implicit latest lookup below keeps its epoch-only口径
            # (batch ref reuse). Snapshots without a recorded generation
            # (legacy bare records) skip this gate.
            _snap_meta = getattr(snap, "meta", None)
            if isinstance(_snap_meta, dict) and _snap_meta.get("snapshot_superseded"):
                raise HTTPException(
                    status_code=409,
                    detail=f"Snapshot {snapshot_id!r} is stale (superseded); call observe first.",
                )
            _snap_gen = _snap_meta.get("snapshot_stale_generation") if isinstance(_snap_meta, dict) else None
            if _snap_gen is not None:
                try:
                    _cur_gen = int(getattr(self, "_snapshot_stale_generation", 0) or 0)
                    _snap_gen_int = int(_snap_gen)
                except (TypeError, ValueError):
                    _snap_gen_int = None
                    _cur_gen = None
                if _snap_gen_int is not None and _cur_gen is not None and _snap_gen_int != _cur_gen:
                    raise HTTPException(
                        status_code=409,
                        detail=f"Snapshot {snapshot_id!r} is stale after a superseding action; call observe first.",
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
        # Display-capped snapshots (browser mode) may omit refs that the
        # adapter registry still holds verbatim: those refs must stay
        # lookup-able/clickable instead of 404ing.
        browser = getattr(self, "browser", None)
        is_latest_snap = snap is getattr(self, "latest_snapshot", None)
        if browser is not None and is_latest_snap:
            lookup_fn = getattr(browser, "lookup_ref", None)
            if callable(lookup_fn):
                try:
                    found = lookup_fn(norm_ref)
                except Exception:
                    found = None
                if found is not None:
                    return found  # type: ignore[return-value]
            registry_fn = getattr(browser, "current_ref_elements", None)
            if callable(registry_fn):
                try:
                    for el in registry_fn() or []:
                        if getattr(el, "ref", None) == norm_ref:
                            return el  # type: ignore[return-value]
                except Exception:
                    pass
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
        role: str | None = None,
        index: int = 0,
        near_text: str | None = None,
    ) -> tuple[list[int] | None, tuple[float, float] | None, UIElement | None]:
        """Resolve `ref` / `text` / `(x, y)` into `(bbox_screen, explicit_xy, matched_element)`.

        `coord_space` applies to raw `(x, y)` only:
          - `screen` (default): already physical screen px;
          - `norm1000`: 0-999 per-mille of the physical screen;
          - `auto` / `vlm` / `screenshot`: legacy opt-in, scaled from the last screenshot size.
        """
        matched: UIElement | None = None

        if ref:
            matched = self._lookup_ref(ref, snapshot_id=snapshot_id)
        elif text:
            search_snap = self.latest_snapshot
            if search_snap is None:
                fresh_snap = await self.observe(mode="auto")
                # A superseded observe is not installed as latest; fall
                # back to the returned observation for this resolution
                # instead of asserting/crashing (latest stays untouched).
                search_snap = self.latest_snapshot or fresh_snap
            needle = text.strip().lower()
            needle_nospace = re.sub(r"\s+", "", needle)
            # Exact name match first, then substring match, then whitespace-normalized OCR match
            exact_hits = [e for e in search_snap.elements if e.name.strip().lower() == needle]
            sub_hits = [
                e
                for e in search_snap.elements
                if needle in e.name.lower() or (e.value and needle in str(e.value).lower())
            ]
            nospace_hits = (
                [
                    e
                    for e in search_snap.elements
                    if needle_nospace in re.sub(r"\s+", "", e.name.lower())
                    or (e.value and needle_nospace in re.sub(r"\s+", "", str(e.value).lower()))
                ]
                if needle_nospace
                else []
            )
            pool = exact_hits or sub_hits or nospace_hits
            want_index = max(0, int(index or 0))
            role_filter = ""
            role_mismatch = False
            if role:
                role_filter = _NATIVE_ROLE_ALIASES.get(
                    str(role).strip().lower(), str(role).strip().lower()
                )
                role_pool = [e for e in pool if e.role == role_filter]
                if role_pool and len(role_pool) < len(pool):
                    pool = role_pool
                elif not role_pool and pool:
                    # Role asked for but no snapshot hit has it: never click a
                    # wrong-role element; resolve via one ui_find instead.
                    role_mismatch = True
            near_anchors_missing = False
            if near_text:
                near_low = str(near_text).strip().lower()
                anchors = [
                    (float(e.center[0]), float(e.center[1]))
                    for e in search_snap.elements
                    if near_low in str(e.name or "").lower()
                    or near_low in str((e.backend_handle or {}).get("group_name") or "").lower()
                    or near_low in str((e.backend_handle or {}).get("group_title") or "").lower()
                ]
                if anchors:
                    def _near_dist(el: UIElement) -> float:
                        cx, cy = float(el.center[0]), float(el.center[1])
                        return min(abs(cx - ax) + abs(cy - ay) for ax, ay in anchors)

                    in_group = [
                        e
                        for e in pool
                        if near_low in str((e.backend_handle or {}).get("group_name") or "").lower()
                        or near_low in str((e.backend_handle or {}).get("group_title") or "").lower()
                    ]
                    pool = in_group or sorted(pool, key=_near_dist)
                else:
                    # Anchor is offscreen/outside the snapshot: distance ranking
                    # is impossible, so picking the first hit would be a guess.
                    near_anchors_missing = True
            index_oob = bool(pool) and want_index >= len(pool)
            needs_ui_find_fallback = (not pool) or role_mismatch or near_anchors_missing or index_oob
            if needs_ui_find_fallback:
                # One whole-page/whole-window `ui_find` fallback registers fresh refs.
                found = await self.ui_find(
                    text=text,
                    role=role_filter or role,
                    near_text=near_text,
                    # Must reach want_index: a fixed 20 makes index>=20
                    # unreachable here even when the match exists. ui_find
                    # sorts (near_text included) before paging, so the
                    # want_index-th entry of this page is the same element
                    # the full ranked list would give.
                    limit=max(20, want_index + 1),
                )
                found_matches = found.get("matches") or []
                found_pool: list[UIElement] = []
                if found.get("ok") and len(found_matches) > want_index:
                    found_ref = str(found_matches[want_index].get("ref") or "")
                    if found_ref and self.latest_snapshot is not None:
                        found_pool = [e for e in self.latest_snapshot.elements if e.ref == found_ref]
                        if not found_pool:
                            try:
                                found_pool = [self._lookup_ref(found_ref)]
                            except Exception:
                                found_pool = []
                if not found_pool:
                    if role_mismatch:
                        detail = (
                            f"No UI element matching text {text!r} with role {role_filter!r} "
                            f"(near_text={near_text!r}); ui_find found none - refusing to click a wrong-role element"
                        )
                    elif near_anchors_missing:
                        detail = (
                            f"No UI element matching text {text!r} near {near_text!r} "
                            f"(anchor not in snapshot); ui_find found none - refusing to guess the first match"
                        )
                    elif index_oob:
                        detail = (
                            f"index {want_index} out of range for text {text!r} "
                            f"({len(pool)} snapshot matches); ui_find found none at that index"
                        )
                    else:
                        detail = f"No visible UI element matching text {text!r}"
                    raise HTTPException(status_code=404, detail=detail)
                matched = found_pool[0]
            else:
                pool.sort(key=lambda e: (0 if e.role in INTERACTIVE_BROWSER_ROLES or e.role in ATSPI_INTERACTIVE_ROLES else 1))
                matched = pool[want_index]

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
            space = str(coord_space or "screen").strip().lower()
            if space in ("norm1000", "norm", "normalized", "permille"):
                nx, ny = self.coords.norm1000_to_screen([float(x), float(y)])
                return (None, (float(nx), float(ny)), None)
            if space in ("auto", "vlm", "screenshot") and self.last_screenshot_scale_size:
                sx, sy = self.coords.vlm_to_screen([float(x), float(y)], self.last_screenshot_scale_size)
                return (None, (float(sx), float(sy)), None)
            # "screen" (default) & any unknown value: physical pixels, never rescaled.
            return (None, (float(x), float(y)), None)

        return (None, None, None)

    @staticmethod
    def _browser_state_url_known(bstate: Any) -> bool:
        """Whether a browser-state dict actually observed a URL (pure).

        `""` is ambiguous in the adapter contract: a running CDP browser
        reporting an explicit empty URL is a real (empty) page, while
        not-running / zero-CDP / missing-URL states never observed a URL.
        Only the latter is unknown (the `None` sentinel)."""
        if not isinstance(bstate, dict):
            return False
        url = bstate.get("url", None)
        if url is None:
            return False
        if str(url):
            return True
        if bstate.get("running") is False:
            return False
        if str(bstate.get("mode") or "") == "zero_cdp":
            return False
        return True

    def _annotate_pre_state_url(self, pre_state: Any, bstate: Any) -> Any:
        """Mark a captured pre-state's URL known/unknown in daemon口径.

        Unknown URL (never observed) is stored as the `None` sentinel
        (`url_known=False`) instead of masquerading as a real empty page;
        a known URL (including a real `""`) keeps its string value. The
        pre-state object itself (with the `None` sentinel) is handed
        directly to `VerifyEngine.verify_post_action`, which now treats
        `url=None` as "no URL signal" on either side.
        """
        if pre_state is None:
            return None
        known = self._browser_state_url_known(bstate)
        try:
            pre_state.url_known = known
        except Exception:  # pragma: no cover - defensive
            pass
        try:
            pre_state.url = str((bstate or {}).get("url") or "") if known else None
        except Exception:  # pragma: no cover - defensive
            pass
        try:
            # Title口径 mirrors URL: an unobserved (unknown-URL + empty)
            # title becomes the `None` sentinel instead of masquerading
            # as a real empty title; an observed title string is kept.
            if not known and not getattr(pre_state, "title", None):
                pre_state.title = None  # type: ignore[attr-defined]
        except Exception:  # pragma: no cover - defensive
            pass
        return pre_state

    async def _post_verify_context(
        self,
        pre_state: Any = None,
        mode: str = "light",
    ) -> tuple[dict[str, Any], list[UIElement] | None, bool, str]:
        """Lightweight post-action structural probe for `VerifyEngine`.

        Default (`light`) never runs a full browser observe or full AT-SPI scan:
        it reads browser state + the Sway active window only, and HITL-scans the
        URL/title. It returns `elements=None` (explicit unknown) instead of an
        empty list so `VerifyEngine` skips the signature diff rather than
        reporting every pre-action element as removed. `full` supplements an
        incremental structural probe (a real, possibly-empty list) only when
        URL/title/active-window changed versus the pre-action state.
        """
        bstate = await self.browser.get_browser_state()
        wins = await self.sway.list_windows()
        active_after = next((w for w in wins if w.get("focused")), None)
        # Post URL knownness goes through the shared daemon predicate: a
        # stopped / zero-CDP / URL-less state never observed a URL, so its
        # `""` is unknown (the `None` sentinel), not a real empty page. The
        # returned state carries the same sentinel so `VerifyEngine` (which
        # treats `url=None` as no signal) sees the identical口径 instead of
        # comparing against a masquerading `""`.
        _post_url_known = self._browser_state_url_known(bstate)
        if not _post_url_known and isinstance(bstate, dict):
            bstate = {**bstate, "url": None}
            # Title sentinel mirrors URL: an unobserved empty title in an
            # unknown state is `None` (no VerifyEngine title signal), while
            # a genuinely observed title string is preserved as-is.
            if not bstate.get("title"):
                bstate = {**bstate, "title": None}
        changed = False
        if pre_state is not None:
            # Unknown URL is the `None` sentinel (or `url_known=False` on a
            # daemon-annotated pre-state): it contributes no URL-change
            # signal at all — neither "unchanged" nor "changed". A known URL
            # compares by value, including a real empty `""` page.
            _pre_url_raw = getattr(pre_state, "url", None)
            _url_known_attr = getattr(pre_state, "url_known", None)
            _url_known = bool(_url_known_attr) if _url_known_attr is not None else _pre_url_raw is not None
            pre_url = str(_pre_url_raw or "") if _url_known else None
            pre_title = str(getattr(pre_state, "title", "") or "")
            pre_wid = getattr(pre_state, "active_window_id", None)
            if _url_known and _post_url_known and str(bstate.get("url") or "") != pre_url:
                changed = True
            # Title comes from the same browser-state observation: when the
            # post state is unknown (stopped/zero-CDP), its `""` title is no
            # more observed than its URL, so it must not force `changed`.
            if _post_url_known and pre_title and str(bstate.get("title") or "") != pre_title:
                changed = True
            if pre_wid is not None and active_after is not None and active_after.get("id") != pre_wid:
                changed = True
        if str(mode or "light").strip().lower() != "full" or not changed:
            nh, nh_reason = detect_hitl_challenge(
                str(bstate.get("url") or ""), str(bstate.get("title") or ""), []
            )
            return (bstate, None, nh, nh_reason)
        # Full supplement, only on a real identity change, on the channel
        # of the *currently focused* window: Chrome focused probes the
        # browser; a focused native window probes native structure even
        # while Chrome keeps running in the background.
        _chrome_focused = active_after is not None and self._is_chrome_window(active_after)
        if _chrome_focused and self.browser.is_running and self.browser.mode == "stealth_cdp":
            els, bstate2, nh, nh_reason = await self.browser.observe(max_elements=80)
            if isinstance(bstate2, dict) and not self._browser_state_url_known(bstate2):
                bstate2 = {**bstate2, "url": None}
                if not bstate2.get("title"):
                    bstate2 = {**bstate2, "title": None}
            return (bstate2, els, nh, nh_reason)
        target_pid = int(active_after.get("pid")) if active_after and active_after.get("pid") is not None else None
        els, _ = await self.atspi.collect(
            sway_windows=wins,
            target_pid=target_pid,
            window_id=active_after.get("id") if active_after else None,
            screen_size=(self.coords.screen_w, self.coords.screen_h),
        )
        nh, nh_reason = detect_hitl_challenge(str(bstate.get("url") or ""), str(bstate.get("title") or ""), els)
        return (bstate, els, nh, nh_reason)

    async def _viewport_center_xy(self) -> tuple[float, float]:
        """Wheel position fallback: centre of the *focused* window, else screen centre.

        Focus decides: a focused native window yields its own centre (never the
        Chrome window behind it); Chrome focused yields the Chrome centre.
        """
        awin: dict[str, Any] | None = None
        try:
            awin = await self.sway.get_active_window()
        except Exception:
            awin = None
        if awin:
            rect = self._window_rect(awin)
            rw, rh = float(rect.get("width", 0) or 0), float(rect.get("height", 0) or 0)
            if rw > 0 and rh > 0:
                return (float(rect.get("x", 0)) + rw * 0.5, float(rect.get("y", 0)) + rh * 0.5)
        try:
            win = await self.sway.find_chrome_window(self.browser.launcher.pid)
        except Exception:
            win = None
        if win:
            rect = self._window_rect(win)
            rw, rh = int(rect.get("width", 0) or 0), int(rect.get("height", 0) or 0)
            if rw > 0 and rh > 0:
                return (float(rect.get("x", 0)) + rw * 0.5, float(rect.get("y", 0)) + rh * 0.5)
        return (float(self.coords.screen_w) * 0.5, float(self.coords.screen_h) * 0.5)

    async def _scroll_selector_channel_is_native(self, window_id: Any) -> bool | None:
        """Whether `scroll_to(selector=...)` would resolve on the native channel (pure-ish).

        Mirrors `ui_find` routing: CSS selectors are only honoured by the
        browser adapter, while the native route ignores `selector` (with a
        warning) and searches the whole window — taking its first hit would
        scroll to an arbitrary element. Channel choice reuses
        `resolve_observe_channel` (markdown focus routing: an explicit
        native `window_id` or a focused non-Chrome window is native; an
        explicit Chrome `window_id` wins the browser channel) and falls
        back to `ui_find`'s own `use_browser` predicate for the `"other"`
        case (browser not usable). Returns `None` when the channel cannot
        be determined (no window list, unparseable/unknown `window_id`):
        the caller then lets `ui_find` decide and surfaces its structured
        `ok=False` error instead of guessing here.
        """
        sway = getattr(self, "sway", None)
        list_windows = getattr(sway, "list_windows", None)
        if not callable(list_windows):
            return None
        try:
            windows = await list_windows()
        except Exception:  # pragma: no cover - defensive
            return None
        if not isinstance(windows, (list, tuple)):
            return None
        wid: int | None = None
        if window_id is not None:
            try:
                wid = int(window_id)  # type: ignore[arg-type]
            except (TypeError, ValueError):
                return None
        target_win = self._resolve_target_window(list(windows), wid)
        if wid is not None and target_win is None:
            # Unknown window: ui_find reports window_not_found itself.
            return None
        active_win = next(
            (w for w in windows if isinstance(w, dict) and w.get("focused")),
            next((w for w in windows if isinstance(w, dict)), None),
        )
        browser = getattr(self, "browser", None)
        browser_ok = bool(getattr(browser, "is_running", False)) and getattr(browser, "mode", "") != "zero_cdp"
        chrome_pid = getattr(getattr(browser, "launcher", None), "pid", None) if browser is not None else None
        chrome_focused = bool(active_win is not None and self._is_chrome_window(active_win))
        has_native_dialog = bool(
            active_win is not None
            and not chrome_focused
            and active_win.get("floating")
            and any(isinstance(w, dict) and self._is_chrome_window(w) for w in windows)
        )
        channel = resolve_observe_channel(
            req_mode="markdown",
            browser_running=browser_ok,
            active_win=active_win,
            target_win=target_win,
            window_id=wid,
            chrome_pid=chrome_pid,
            chrome_focused=chrome_focused,
            has_native_dialog_over_chrome=has_native_dialog,
        )
        if channel == "native_text":
            return True
        if wid is not None and target_win is not None:
            # Explicit target wins over focus. A Chrome target still needs a
            # usable browser channel — otherwise ui_find native-fallbacks
            # and ignores the selector, so guard it as native too.
            return not self._is_chrome_window(target_win) or not browser_ok
        if channel == "browser":
            return False
        # "other" (browser not usable): mirror ui_find's use_browser routing.
        use_browser = bool(
            browser_ok
            and (
                self._is_chrome_window(target_win)
                or (wid is None and (active_win is None or self._is_chrome_window(active_win)))
            )
        )
        return not use_browser

    async def _execute_scroll_to(self, args: dict[str, Any], cadence: str) -> dict[str, Any]:
        """`scroll_to(ref|selector|text|percent)`: browser via prepare/scroll-into-view, native via wheel."""
        before = await self._capture_scroll_state(
            window_id=args.get("window_id"), fresh=args.get("percent") is not None
        )
        detail: dict[str, Any] = {
            "scroll_y_before": before.get("scroll_y"),
            "doc_height": before.get("doc_height"),
        }
        percent = args.get("percent")
        el: UIElement | None = None
        bbox: list[int] | None = None
        # Container whose口径 the trailing after-state must use (percent path
        # only); `None` keeps the main-document口径.
        state_container: dict[str, Any] | None = None
        if percent is not None:
            try:
                pct = max(0.0, min(1.0, float(percent)))
            except (TypeError, ValueError) as exc:
                raise HTTPException(status_code=400, detail=f"scroll_to percent must be 0.0-1.0: {exc}") from exc
            detail["percent"] = pct
            doc_h = before.get("doc_height")
            vp_px = await self._resolve_scroll_viewport_px(unit="viewport", explicit=args.get("viewport_px"))
            if vp_px is None and before.get("viewport_h"):
                vp_px = float(before.get("viewport_h"))
            container = await self._detect_scroll_container_live(args.get("window_id"))
            wheel_pt = await self._scroll_point_for_container(container, scroll_state=before)
            if wheel_pt is None:
                wheel_pt = await self._viewport_center_xy()
            detail["scroll_container"] = container
            # Centre-hit embedded container: percent targets the *container's*
            # reachable range, and before/after offsets are container口径.
            # The wheel geometry above still converts with the main-document
            # state (`before`), unchanged.
            if isinstance(container, dict):
                c_before = await self._capture_scroll_state(container, window_id=args.get("window_id"))
                if c_before.get("scroll_mode") == "container" and c_before.get("doc_height"):
                    state_container = container
                    doc_h = c_before.get("doc_height")
                    if c_before.get("viewport_h"):
                        vp_px = float(c_before.get("viewport_h"))
                    detail["scroll_mode"] = "container"
                    detail["scroll_y_before"] = c_before.get("scroll_y")
                    detail["doc_height"] = c_before.get("doc_height")
                    detail["container_id"] = c_before.get("container_id", c_before.get("scroll_container_id"))
                    detail["scroll_container_id"] = detail["container_id"]
                    detail["main_scroll_y"] = c_before.get("main_scroll_y", before.get("scroll_y"))
                elif c_before.get("scroll_mode") == "container_no_metrics":
                    # Wheel targets the container but its metrics are
                    # unknown: percent below uses the main-document range,
                    # so say so instead of posing as container口径.
                    detail["scroll_mode"] = "container_no_metrics"
                    detail["container_id"] = c_before.get("container_id", c_before.get("scroll_container_id"))
                    detail["scroll_container_id"] = detail["container_id"]
                    detail["main_scroll_y"] = c_before.get("main_scroll_y", before.get("scroll_y"))
            if doc_h:
                # Target is a fraction of the *reachable* range, not of the
                # whole document: percent=1.0 lands exactly at_bottom.
                target_y = scroll_target_y(pct, float(doc_h), float(vp_px or before.get("viewport_h") or 0))
                detail["target_y"] = round(float(target_y), 2)
                tolerance = max(40.0, float(vp_px or 0) * 0.05)
                # Re-read the real scroll offset every round and scroll only
                # the remaining delta; stop as soon as we converge (a single
                # exact wheel lands percent=1.0 in one round).
                for _attempt in range(8):
                    cur = await self._capture_scroll_state(
                        state_container, window_id=args.get("window_id"), fresh=True
                    )
                    cur_doc_h = cur.get("doc_height") or doc_h
                    cur_vp = float(cur.get("viewport_h") or vp_px or 0)
                    target_y = scroll_target_y(pct, float(cur_doc_h), cur_vp)
                    detail["target_y"] = round(float(target_y), 2)
                    cur_y = float(cur.get("scroll_y") or 0.0)
                    delta = float(target_y) - cur_y
                    if abs(delta) <= tolerance:
                        break
                    cx, cy = wheel_pt
                    await self.input_client.scroll(
                        dx=0.0, dy=float(delta), x=cx, y=cy, cadence=cadence, unit="px", viewport_px=vp_px
                    )
            else:
                # Native window (no document metric anywhere): a percent
                # target cannot be located — percent=0.0 must not silently
                # pass as "already at top", and a relative half-viewport
                # wheel is not a percent position. Refuse honestly, scroll
                # nothing, and point at the locatable alternatives.
                raise HTTPException(
                    status_code=400,
                    detail={
                        "error_code": "native_scroll_percent_unsupported",
                        "error": (
                            f"scroll_to(percent={pct}) requires document metrics (doc_height) to locate an "
                            "absolute scroll position; this window exposes none, so percent cannot be mapped "
                            "(percent=0.0 cannot locate the top either). Nothing was scrolled."
                        ),
                        "percent": pct,
                        "hint": "无文档指标时 percent 不可定位；请用 px/notch 滚动，或用 ref/text 定位目标元素",
                    },
                )
            detail["mode"] = "percent"
        elif args.get("ref") or args.get("selector") or args.get("text"):
            ref = args.get("ref")
            if not ref and args.get("selector"):
                # Same index rule as the click fallback: the page must reach
                # `index` (ui_find sorts before paging), otherwise index>0
                # silently scrolls to the first selector match.
                want_index = max(0, int(args.get("index") or 0))
                selector_str = str(args.get("selector"))
                # Native guard (before any ui_find call): on the native
                # channel ui_find ignores CSS selectors and returns the
                # whole window, so taking matches[index] would wheel to an
                # arbitrary first element. Refuse instead of guessing.
                if await self._scroll_selector_channel_is_native(args.get("window_id")):
                    raise HTTPException(
                        status_code=400,
                        detail={
                            "error_code": "selector_requires_browser",
                            "error": (
                                f"scroll_to selector {selector_str!r} requires the browser channel: "
                                "CSS selectors are browser-only and ignored on the native route. "
                                "On a native window use text/ref/percent to locate the target instead."
                            ),
                            "selector": selector_str,
                            "index": want_index,
                            "channel": "native",
                            "window_id": args.get("window_id"),
                            "hint": "原生窗口请用 text/ref/percent 定位（selector 仅浏览器通道）",
                        },
                    )
                find_kwargs: dict[str, Any] = {
                    "selector": selector_str,
                    "text": args.get("text"),
                    "role": args.get("role"),
                    "near_text": args.get("near_text"),
                    "limit": max(1, want_index + 1),
                }
                if args.get("window_id") is not None:
                    find_kwargs["window_id"] = args.get("window_id")
                found = await self.ui_find(**find_kwargs)
                if not isinstance(found, dict) or found.get("ok") is False:
                    # Upstream ui_find failure (invalid pattern, CDP down,
                    # session/DOMSnapshot errors, unknown window, ...):
                    # pass its semantics through instead of masking it as a
                    # no-match scroll_target_not_found. Status mapping
                    # (repo 400/404 convention): invalid_* -> 400 (bad
                    # caller input), *_not_found -> 404 (named resource
                    # absent, e.g. window_not_found), everything else -> 400
                    # (upstream failure; never 404, which is reserved for the
                    # genuine no-match/index-out-of-range case below).
                    upstream = found if isinstance(found, dict) else {}
                    upstream_code = str(upstream.get("error_code") or "").strip() or "ui_find_failed"
                    upstream_msg = str(upstream.get("error") or upstream.get("message") or "").strip() or "ui_find failed"
                    if upstream_code.startswith("invalid_"):
                        upstream_status = 400
                    elif upstream_code.endswith("_not_found"):
                        upstream_status = 404
                    else:
                        upstream_status = 400
                    upstream_detail: dict[str, Any] = {
                        "error_code": upstream_code,
                        "error": f"ui_find failed for selector {selector_str!r} (index {want_index}): {upstream_msg}",
                        "selector": selector_str,
                        "index": want_index,
                        "upstream_error": upstream_msg,
                        "warnings": upstream.get("warnings") or [],
                        "hint": "先 observe/ui_find 确认 selector 与可用 index 后重试",
                    }
                    if upstream.get("source") is not None:
                        upstream_detail["source"] = upstream.get("source")
                    if upstream.get("total") is not None:
                        try:
                            upstream_detail["total"] = int(upstream.get("total"))  # type: ignore[arg-type]
                        except (TypeError, ValueError):
                            pass
                    raise HTTPException(status_code=upstream_status, detail=upstream_detail)
                found_matches = found.get("matches") or []
                if len(found_matches) > want_index:
                    ref = str(found_matches[want_index].get("ref") or "")
                if not ref:
                    # Selector gave no usable match at `index`: never fall
                    # through to a silent no-op "success" (or a text-only
                    # guess). Mirror the click text-path out-of-range 404.
                    raw_total = found.get("total")
                    try:
                        total = int(raw_total) if raw_total is not None else len(found_matches)
                    except (TypeError, ValueError):
                        total = len(found_matches)
                    selector_str = str(args.get("selector"))
                    if total == 0:
                        error_msg = f"No element matching selector {selector_str!r}"
                    else:
                        error_msg = (
                            f"index {want_index} out of range for selector {selector_str!r} "
                            f"(total {total})"
                        )
                    raise HTTPException(
                        status_code=404,
                        detail={
                            "error_code": "scroll_target_not_found",
                            "error": f"{error_msg}; 先 observe/ui_find 确认 selector 与可用 index 后重试",
                            "selector": selector_str,
                            "index": want_index,
                            "total": total,
                            "hint": "先 observe/ui_find 确认 selector 与可用 index 后重试",
                        },
                    )
            bbox, _xy, el = await self._resolve_target(
                ref=str(ref) if ref else None,
                text=None if ref else args.get("text"),
                coord_space=str(args.get("coord_space") or "screen"),
                snapshot_id=args.get("snapshot_id"),
                cadence=cadence,
                role=args.get("role"),
                index=int(args.get("index") or 0),
                near_text=args.get("near_text"),
            )
            detail["mode"] = "element"
            detail["ref"] = el.ref if el else ref
            detail["name"] = el.name if el else args.get("text")
            detail["bbox_screen"] = bbox
            if el is not None and el.source != ElementSource.CDP_AX.value:
                # Native: wheel over the *target window* centre (never the
                # possibly off-screen element centre) by the element's pixel
                # offset from that same window centre. When the snapshot
                # element recorded its window (`backend_handle.window_id`, or
                # `app_pid`/`pid`), that window is the axis — the element may
                # live in a non-foreground window, where the foreground centre
                # would give a wrong delta base. Without that information (or
                # when the recorded window is gone) fall back to the focused
                # window centre and say so in `detail`.
                handle = el.backend_handle or {}
                target_window_id = handle.get("window_id")
                target_pid = handle.get("app_pid") or handle.get("pid") or handle.get("window_pid")
                win_cx: float | None = None
                win_cy: float | None = None
                center_source = "foreground_window_fallback"
                if target_window_id is not None or target_pid is not None:
                    target_win: dict[str, Any] | None = None
                    try:
                        windows = await self.sway.list_windows()
                    except Exception:
                        windows = []
                    for win in windows or []:
                        if not isinstance(win, dict):
                            continue
                        if target_window_id is not None:
                            if win.get("id") == target_window_id or str(win.get("id")) == str(target_window_id):
                                target_win = win
                                break
                        elif target_pid is not None and win.get("pid") is not None and str(win.get("pid")) == str(target_pid):
                            target_win = win
                            break
                    if target_win is not None:
                        wrect = self._window_rect(target_win)
                        rw = float(wrect.get("width", 0) or 0)
                        rh = float(wrect.get("height", 0) or 0)
                        if rw > 0 and rh > 0:
                            win_cx = float(wrect.get("x", 0) or 0) + rw * 0.5
                            win_cy = float(wrect.get("y", 0) or 0) + rh * 0.5
                            center_source = "target_window"
                            detail["scroll_target_window_id"] = target_win.get("id")
                if win_cx is None or win_cy is None:
                    win_cx, win_cy = await self._viewport_center_xy()
                    if target_window_id is not None:
                        detail["scroll_target_window_id"] = target_window_id
                detail["window_center_source"] = center_source
                delta_y = float(el.center[1]) - float(win_cy)
                if abs(delta_y) > 12.0:
                    await self.input_client.scroll(
                        dx=0.0,
                        dy=float(delta_y),
                        x=float(win_cx),
                        y=float(win_cy),
                        cadence=cadence,
                        unit="px",
                    )
                    detail["scrolled_px"] = round(delta_y, 2)
                    detail["wheel_xy"] = [float(win_cx), float(win_cy)]
        else:
            raise HTTPException(
                status_code=400,
                detail="scroll_to requires one of 'ref', 'selector', 'text', or 'percent' (0.0-1.0)",
            )
        after = await self._capture_scroll_state(
            state_container, window_id=args.get("window_id"), fresh=percent is not None
        )
        detail["scroll_y_after"] = after.get("scroll_y")
        if after.get("doc_height") is not None:
            detail["doc_height"] = after.get("doc_height")
        detail["at_top"] = after.get("at_top")
        detail["at_bottom"] = after.get("at_bottom")
        self._mark_snapshot_stale("scroll_to")
        return detail

    async def execute_action(
        self,
        op_name: str,
        args: dict[str, Any],
        allow_during_human_takeover: bool = False,
        verify_override: str | None = None,
        *,
        _serial_held: bool = False,
    ) -> dict[str, Any]:
        """Execute an action inside `ActionLock` with pre-capture, humanized input, Verify, & Trace.

        `_serial_held=True` is the internal batch path: `execute_batch`
        already owns `serial_lock` for the whole batch, so steps must not
        re-acquire the non-reentrant lock (and must not open a gap other
        actions could slip through).
        """
        if self.action_lock.blocks_ai_actions and not allow_during_human_takeover:
            return self._desktop_locked_result()

        _held_by_batch = _serial_held or _SERIAL_HELD_BY_BATCH.get()
        async with contextlib.nullcontext() if _held_by_batch else self.action_lock.serial_lock:
            if self.action_lock.blocks_ai_actions and not allow_during_human_takeover:
                return self._desktop_locked_result()

            t0 = time.perf_counter()
            cadence = str(args.get("cadence") or "normal")
            # Resolve verify first: verify=none (incl. every non-final step of
            # a batch with verify="end") must not pay a grim screenshot +
            # browser/window re-probe per step.
            verify_mode = normalize_verify_mode(
                op_name, verify_override if verify_override is not None else args.get("verify")
            )
            pre_state = None
            if verify_mode != "none":
                bstate_pre = await self.browser.get_browser_state()
                awin_pre = await self.sway.get_active_window()
                # No historical snapshot -> `elements=None` (structure unknown),
                # never `[]`: an observed-empty list would flip
                # `structure_known=True` and report every post element as removed.
                pre_els = self.latest_snapshot.elements if self.latest_snapshot else None
                pre_state = await self.verify_engine.capture_pre_state(
                    browser_state=bstate_pre,
                    active_window=awin_pre,
                    elements=pre_els,
                )
                pre_state = self._annotate_pre_state_url(pre_state, bstate_pre)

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
                        coord_space=str(args.get("coord_space") or "screen"),
                        snapshot_id=args.get("snapshot_id"),
                        cadence=cadence,
                        role=args.get("role"),
                        index=int(args.get("index") or 0),
                        near_text=args.get("near_text"),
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
                        coord_space=str(args.get("coord_space") or "screen"),
                        snapshot_id=args.get("snapshot_id"),
                        cadence=cadence,
                        role=args.get("role"),
                        index=int(args.get("index") or 0),
                        near_text=args.get("near_text"),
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
                            coord_space=str(args.get("coord_space") or "screen"),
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
                        preserve_clipboard=bool(args.get("preserve_clipboard", True)),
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
                        coord_space=str(args.get("coord_space") or "screen"),
                        snapshot_id=args.get("snapshot_id"),
                        cadence=cadence,
                    )
                    resolved_meta = {"ref": el.ref if el else args.get("ref"), "bbox_screen": bbox}
                    scroll_req = resolve_scroll_args(args)
                    scroll_unit = str(scroll_req["unit"])
                    scroll_vp_px = await self._resolve_scroll_viewport_px(
                        unit=scroll_unit,
                        explicit=args.get("viewport_px"),
                    )
                    # R20: horizontal viewport amounts scale by the viewport
                    # *width* (CSS口径), never by height/screen width.
                    scroll_vp_w_px = await self._resolve_scroll_viewport_width_px(
                        unit=scroll_unit,
                        explicit=args.get("viewport_width_px"),
                    )
                    # Main-document state first: the container-centre geometry
                    # converts document coords with the *main* scroll offset.
                    main_before = await self._capture_scroll_state(window_id=args.get("window_id"))
                    container = await self._detect_scroll_container_live(args.get("window_id"))
                    scroll_x = xy[0] if xy else None
                    scroll_y_pt = xy[1] if xy else None
                    container_mode = False
                    if bbox is None and scroll_x is None:
                        # Centre-hit scroll container wins: wheel over its
                        # centre so nested scrollers actually receive the
                        # event; a centre miss (`container is None`) falls
                        # back to the main-document centre instead of
                        # hijacking the first container in the snapshot.
                        container_pt = await self._scroll_point_for_container(
                            container, scroll_state=main_before
                        )
                        if container_pt is not None:
                            scroll_x, scroll_y_pt = container_pt
                            container_mode = isinstance(container, dict)
                        else:
                            scroll_x, scroll_y_pt = await self._viewport_center_xy()
                    # Before/after offsets share one口径: the container's own
                    # when the wheel targeted it, else the main document's.
                    state_before = (
                        await self._capture_scroll_state(container, window_id=args.get("window_id"))
                        if container_mode
                        else main_before
                    )
                    container_no_metrics = False
                    if container_mode and state_before.get("scroll_mode") == "container_no_metrics":
                        # Wheel already targets the container; its metrics
                        # are unknown, so keep the container targeting but
                        # label the main-document fallback honestly (R15)
                        # instead of silently downgrading to main口径.
                        container_no_metrics = True
                    elif container_mode and state_before.get("scroll_mode") != "container":
                        container_mode = False
                        state_before = main_before
                    # Pass `viewport_width_px` only when the client accepts
                    # it (real client does; legacy fakes without the
                    # parameter keep the old call shape instead of TypeError).
                    _scroll_extra: dict[str, Any] = {}
                    _scroll_fn = getattr(self.input_client, "scroll", None)
                    try:
                        _scroll_params = inspect.signature(_scroll_fn).parameters  # type: ignore[arg-type]
                    except (TypeError, ValueError):
                        _scroll_params = {}
                    if "viewport_width_px" in _scroll_params or any(
                        p.kind == inspect.Parameter.VAR_KEYWORD for p in _scroll_params.values()
                    ):
                        _scroll_extra["viewport_width_px"] = scroll_vp_w_px
                    act_detail = await self.input_client.scroll(
                        dx=float(scroll_req["dx"]),
                        dy=float(scroll_req["dy"]),
                        bbox_screen=bbox,
                        x=scroll_x,
                        y=scroll_y_pt,
                        cadence=cadence,
                        unit=scroll_unit,
                        viewport_px=scroll_vp_px,
                        **_scroll_extra,
                    )
                    state_after = await self._capture_scroll_state(
                        container if container_mode else None, window_id=args.get("window_id")
                    )
                    if isinstance(act_detail, dict):
                        act_detail = {
                            **act_detail,
                            "unit": scroll_unit,
                            "scroll_y_before": state_before.get("scroll_y"),
                            "scroll_y_after": state_after.get("scroll_y"),
                            "doc_height": state_after.get("doc_height") or state_before.get("doc_height"),
                            "at_top": state_after.get("at_top"),
                            "at_bottom": state_after.get("at_bottom"),
                            "scroll_container": container,
                        }
                        if container_mode:
                            _cid = state_before.get(
                                "container_id", state_before.get("scroll_container_id")
                            )
                            if _cid is None and isinstance(container, dict):
                                _cid = self._container_backend_id(container)
                            act_detail["scroll_mode"] = (
                                "container_no_metrics"
                                if container_no_metrics
                                or state_after.get("scroll_mode") == "container_no_metrics"
                                else "container"
                            )
                            act_detail["container_id"] = _cid
                            act_detail["scroll_container_id"] = _cid
                            act_detail["main_scroll_y"] = state_before.get(
                                "main_scroll_y", main_before.get("scroll_y")
                            )
                    self._mark_snapshot_stale("scroll")

                elif op_name == "scroll_to":
                    act_detail = await self._execute_scroll_to(args, cadence)
                    resolved_meta = {
                        "ref": act_detail.get("ref"),
                        "name": act_detail.get("name"),
                        "percent": act_detail.get("percent"),
                        "bbox_screen": act_detail.get("bbox_screen"),
                    }

                elif op_name == "drag":
                    drag_space = str(args.get("coord_space") or "screen")
                    fbbox, fxy, fel = await self._resolve_target(
                        ref=args.get("from_ref"),
                        x=args.get("from_x"),
                        y=args.get("from_y"),
                        coord_space=drag_space,
                        snapshot_id=args.get("snapshot_id"),
                        cadence=cadence,
                    )
                    tbbox, txy, tel = await self._resolve_target(
                        ref=args.get("to_ref"),
                        x=args.get("to_x"),
                        y=args.get("to_y"),
                        coord_space=drag_space,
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
                trace_entry = await asyncio.to_thread(
                    self.traces.record_step,
                    op=op_name,
                    args=args,
                    resolved_target=resolved_meta,
                    latency_ms=latency_ms,
                    before_png=pre_state.raw_png if pre_state is not None else None,
                    status="error",
                    error=str(err_msg),
                    recording_name=rec_name,
                )
                await self.broadcast_event(
                    "trace_added",
                    {k: v for k, v in trace_entry.items() if not k.startswith("thumb_")},
                )
                raise

            # Interaction-success stale marking (R12 nav口径: only after the
            # action itself succeeded; the `except` path above never reaches
            # here). click/type/press/drag/scroll/scroll_to can change page
            # state outright (SPA dialogs, navigation-by-click, form
            # submits, viewport movement), so a later screenshot must not
            # claim the pre-action snapshot is fresh. `hover` is excluded
            # (no state change by design). `scroll`/`scroll_to` also mark
            # inside their own branches; repeating the flag here is
            # idempotent. Flag-only like scroll/ui_action — the epoch bump
            # stays reserved for nav/tab-switch/takeover, whose hard
            # ref-voiding would break same-snapshot ref reuse in batches
            # and `ui_find` registration. Batch steps reach this same block
            # through `execute_action`, and `ui_action` steps mark in
            # `_ui_action_locked`, so single and batch paths share one
            # stale口径.
            _marked_stale = op_name in ("click", "type", "press", "drag", "scroll", "scroll_to")
            if _marked_stale:
                self._mark_snapshot_stale(op_name)

            if verify_mode == "none":
                # No pre-capture happened here, so the URL is unknown unless
                # a pre-state exists: preserve the `None` sentinel instead
                # of collapsing unknown into a real empty `""`.
                _none_url = getattr(pre_state, "url", None)
                _none_title_raw = getattr(pre_state, "title", None)
                _none_title = None if _none_title_raw is None else str(_none_title_raw)
                verify_res = VerifyResult(
                    settled=True,
                    changed=False,
                    warnings=["verify=none: post-action verification skipped"],
                    url_before=_none_url,
                    url_after=_none_url,
                    # Same None-unknown口径 as the engine for titles: a
                    # missing title stays `None`, never a fake empty `""`.
                    title_before=_none_title,
                    title_after=_none_title,
                    active_window_before=str(getattr(pre_state, "active_window", "") or ""),
                    active_window_after=str(getattr(pre_state, "active_window", "") or ""),
                    focused_before=str(getattr(pre_state, "focused", "") or ""),
                    focused_after=str(getattr(pre_state, "focused", "") or ""),
                )
                after_png = pre_state.raw_png if pre_state is not None else None
            else:
                verify_res, after_png = await self.verify_engine.verify_post_action(
                    pre_state,
                    post_context_fn=lambda vm=verify_mode: self._post_verify_context(pre_state, mode=vm),
                    expect_change=(op_name != "hover"),
                )
            if after_png:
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
                    origin="daemon:verify_hitl",
                )
                await self.broadcast_event(
                    "needs_human",
                    {
                        "control_mode": self.action_lock.mode,
                        "reason": verify_res.needs_human_reason,
                        **self.action_lock.lock_diagnostics,
                    },
                )

            rec_name: str | None = None
            if (
                verify_mode != "none"
                and not verify_res.changed
                and op_name == "click"
                and bool(args.get("seal_on_unchanged", False))
            ):
                rec_name = await self.traces.seal_failure_recording(prefix="unchanged_click")

            latency_ms = (time.perf_counter() - t0) * 1000.0
            verify_dict = verify_res.to_dict()
            trace_entry = await asyncio.to_thread(
                self.traces.record_step,
                op=op_name,
                args=args,
                resolved_target=resolved_meta,
                latency_ms=latency_ms,
                verify_dict=verify_dict,
                before_png=pre_state.raw_png if pre_state is not None else None,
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
                "snapshot_stale": bool(_marked_stale),
            }

    async def execute_batch(
        self,
        steps: list[Any],
        *,
        verify: str = "end",
        cadence_default: str = "fast",
        stop_on_error: bool = True,
        include_screenshot: bool = False,
        max_width: int = 1280,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        """Run a batch of steps (<=80) with a single end-of-batch Verify by default.

        `verify="end"`: steps run unverified, then exactly one `VerifyEngine`
        pass runs for the whole batch. `verify="each"` verifies per step,
        `verify="none"` skips verification entirely.
        """
        if not isinstance(steps, list) or not steps:
            raise HTTPException(status_code=400, detail="'steps' must be a non-empty list of actions")
        if len(steps) > 80:
            raise HTTPException(status_code=400, detail="'steps' exceeds max batch size (80)")
        # The whole batch runs under one `serial_lock` hold: inner steps see
        # `_SERIAL_HELD_BY_BATCH` and skip re-acquiring, so no other action
        # can interleave between steps (other tasks queue behind the batch).
        async with self.action_lock.serial_lock:
            _token = _SERIAL_HELD_BY_BATCH.set(True)
            try:
                return await self._execute_batch_locked(
                    steps,
                    verify=verify,
                    cadence_default=cadence_default,
                    stop_on_error=stop_on_error,
                    include_screenshot=include_screenshot,
                    max_width=max_width,
                    timeout_s=timeout_s,
                )
            finally:
                _SERIAL_HELD_BY_BATCH.reset(_token)

    async def _execute_batch_locked(
        self,
        steps: list[Any],
        *,
        verify: str = "end",
        cadence_default: str = "fast",
        stop_on_error: bool = True,
        include_screenshot: bool = False,
        max_width: int = 1280,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        """Batch body; the caller (`execute_batch`) already holds `serial_lock`.

        Total deadline: `timeout_s` when explicitly given, else a bounded
        default derived from the host's dynamic batch HTTP timeout (see
        `resolve_batch_timeout_s`). Checked between steps and inside the
        segmented `wait` loop; on expiry the remaining steps are aborted
        with a structured `batch_timeout` carrying the completed results,
        so the daemon never holds `serial_lock` past the host's 504.
        """
        batch_verify = str(verify or "end").strip().lower()
        if batch_verify not in ("end", "each", "none"):
            batch_verify = "end"
        batch_timeout_budget_s = resolve_batch_timeout_s(timeout_s, len(steps))
        batch_deadline = time.monotonic() + batch_timeout_budget_s
        batch_timed_out = False
        # Hold-lock re-check at entry: a lock triggered while this batch was
        # queued on `serial_lock` must reject before any pre-capture
        # screenshot or step (incl. a leading `wait` of up to 15s) executes.
        if self.action_lock.blocks_ai_actions:
            locked_out = self._desktop_locked_result()
            locked_out.update({"executed": 0, "verify_mode": batch_verify, "results": []})
            return locked_out
        supported = ("click", "type", "press", "scroll", "scroll_to", "drag", "hover")
        pre_batch_state = None
        batch_verify_capture_failed = False
        batch_verify_capture_error = ""
        if batch_verify == "end":
            try:
                batch_bstate = await self.browser.get_browser_state()
                batch_awin = await self.sway.get_active_window()
                # No historical snapshot -> `elements=None` (structure unknown).
                pre_batch_state = await self.verify_engine.capture_pre_state(
                    browser_state=batch_bstate,
                    active_window=batch_awin,
                    elements=list(self.latest_snapshot.elements) if self.latest_snapshot else None,
                )
                pre_batch_state = self._annotate_pre_state_url(pre_batch_state, batch_bstate)
            except Exception as exc:
                # A failed pre-capture must be explicit in the response:
                # silently dropping it used to look like a verified batch
                # while both the end Verify and its HITL scan never ran.
                pre_batch_state = None
                batch_verify_capture_failed = True
                batch_verify_capture_error = str(exc) or exc.__class__.__name__
        results: list[dict[str, Any]] = []
        batch_lock_aborted = False
        # A step that itself came back `needs_human` (HITL/lock engaged
        # mid-batch): unlike an ordinary step error this aborts the
        # remaining steps whatever `stop_on_error` says, and the top-level
        # response must honestly report `needs_human` (assembled below).
        batch_step_needs_human = False
        for idx, raw_step in enumerate(steps):
            # Between-step deadline check: a slow step (or the end-verify
            # capture above) may have consumed the whole budget; remaining
            # steps must not start, whatever `stop_on_error` says.
            if time.monotonic() >= batch_deadline:
                batch_timed_out = True
                break
            if not isinstance(raw_step, dict):
                results.append({"step": idx, "action": "", "ok": False, "error": "step must be an object"})
                if stop_on_error:
                    break
                continue
            op = str(raw_step.get("action") or raw_step.get("op") or "").strip().lower()
            if op == "wait":
                try:
                    wait_ms = max(0, min(15000, int(raw_step.get("ms") or raw_step.get("wait_ms") or 200)))
                except (TypeError, ValueError) as exc:
                    results.append(
                        {"step": idx, "action": "wait", "ok": False, "error_code": "invalid_wait_ms", "error": f"wait ms must be a number: {exc}"}
                    )
                    if stop_on_error:
                        break
                    continue

                # Re-check the lock before waiting and between chunks of a
                # long wait: a human takeover engaged mid-wait must abort
                # the remaining steps instead of sleeping through it and
                # then executing the next AI action.
                _locked_now = bool(getattr(self.action_lock, "blocks_ai_actions", False))
                if _locked_now:
                    batch_lock_aborted = True
                    results.append(
                        {
                            "step": idx,
                            "action": "wait",
                            "wait_ms": wait_ms,
                            "waited_ms": 0,
                            **self._desktop_locked_result(),
                        }
                    )
                    break
                _waited_s = 0.0
                _remaining_s = wait_ms / 1000.0
                _locked_now = False
                _wait_timed_out = False
                while _remaining_s > 1e-9:
                    _chunk_s = min(0.2, _remaining_s)
                    await asyncio.sleep(_chunk_s)
                    _waited_s += _chunk_s
                    _remaining_s -= _chunk_s
                    _locked_now = bool(getattr(self.action_lock, "blocks_ai_actions", False))
                    if _locked_now:
                        break
                    # Segment-level deadline check (same 200ms cadence as
                    # the lock re-check): a 15s wait must not sleep through
                    # the batch budget and then fire the next step.
                    if _remaining_s > 1e-9 and time.monotonic() >= batch_deadline:
                        _wait_timed_out = True
                        break
                if _wait_timed_out:
                    batch_timed_out = True
                    results.append(
                        {
                            "step": idx,
                            "action": "wait",
                            "ok": False,
                            "error_code": "batch_timeout",
                            "error": (
                                f"batch timeout {batch_timeout_budget_s:.3g}s exceeded during wait; "
                                "remaining steps aborted"
                            ),
                            "wait_ms": wait_ms,
                            "waited_ms": int(round(_waited_s * 1000)),
                        }
                    )
                    break
                if _locked_now:
                    batch_lock_aborted = True
                    results.append(
                        {
                            "step": idx,
                            "action": "wait",
                            "wait_ms": wait_ms,
                            "waited_ms": int(round(_waited_s * 1000)),
                            **self._desktop_locked_result(),
                        }
                    )
                    break
                results.append({"step": idx, "action": "wait", "ok": True, "wait_ms": wait_ms})
                continue
            # Embedded semantic steps, aligned with the host batch review口径
            # (mcp_tools `batch_actions`): a `ui_action` hint in
            # action/op/tool/name, or the step's own action/op already naming
            # ui_action's invoke/set_value kind. The host reviews these steps
            # as ui_action before daemon traffic, so the daemon must execute
            # them on the ui_action path instead of rejecting the step type.
            _step_hints = {str(raw_step.get(k) or "").strip().lower() for k in ("action", "op", "tool", "name")}
            _sub_op = str(raw_step.get("action") or raw_step.get("op") or "").strip().lower()
            if "ui_action" in _step_hints or _sub_op in ("invoke", "set_value"):
                _nested = raw_step.get("ui_action") if isinstance(raw_step.get("ui_action"), dict) else {}
                _params: dict[str, Any] = {**raw_step, **_nested}
                if _sub_op in ("invoke", "set_value"):
                    _semantic = _sub_op
                elif str(_nested.get("action") or "").strip().lower() in ("invoke", "set_value"):
                    _semantic = str(_nested.get("action")).strip().lower()
                elif str(_params.get("kind") or "").strip().lower() in ("invoke", "set_value"):
                    _semantic = str(_params.get("kind")).strip().lower()
                else:
                    _semantic = "invoke"
                _step_verify = (
                    "none"
                    if batch_verify in ("end", "none")
                    else (str(_params.get("verify") or "light").strip().lower() or "light")
                )
                _raw_wid = _params.get("window_id")
                try:
                    _wid = int(_raw_wid) if _raw_wid is not None else None  # type: ignore[arg-type]
                except (TypeError, ValueError):
                    _wid = _raw_wid  # type: ignore[assignment]
                try:
                    # The batch already holds `serial_lock`: go straight to the
                    # locked body (which re-checks `blocks_ai_actions` at entry,
                    # resolves by snapshot ref/text and verifies per `verify`)
                    # instead of `ui_action()`, which would deadlock trying to
                    # re-acquire the non-reentrant lock.
                    _ui_res = await self._ui_action_locked(
                        action=_semantic,
                        ref=str(_params["ref"]) if _params.get("ref") else None,
                        text=str(_params["text"]) if _params.get("text") else None,
                        index=int(_params.get("index") or 0),
                        role=str(_params["role"]) if _params.get("role") else None,
                        near_text=str(_params["near_text"]) if _params.get("near_text") else None,
                        window_id=_wid,
                        snapshot_id=str(_params["snapshot_id"]) if _params.get("snapshot_id") else None,
                        action_name=str(_params["action_name"]) if _params.get("action_name") else None,
                        value=_params.get("value"),
                        verify=_step_verify,
                    )
                except HTTPException as exc:
                    results.append({"step": idx, "action": "ui_action", "ok": False, "error": str(exc.detail)})
                    if stop_on_error:
                        break
                    continue
                except Exception as exc:  # structured step error; the batch loop decides via stop_on_error
                    results.append(
                        {
                            "step": idx,
                            "action": "ui_action",
                            "ok": False,
                            "error_code": "ui_action_step_failed",
                            "error": f"ui_action step failed: {exc}",
                        }
                    )
                    if stop_on_error:
                        break
                    continue
                results.append({"step": idx, **_ui_res, "action": "ui_action", "kind": _semantic, "ui_action": _ui_res})
                # Unified stale口径 for embedded steps: a successful
                # ui_action step marks the snapshot stale (idempotent
                # with the mark inside `_ui_action_locked`).
                if _ui_res.get("ok"):
                    self._mark_snapshot_stale("ui_action")
                # HITL is not an ordinary step error: abort remaining steps
                # regardless of `stop_on_error` (see `batch_step_needs_human`).
                if _ui_res.get("status") == "needs_human" or _ui_res.get("needs_human"):
                    batch_step_needs_human = True
                    break
                if _ui_res.get("ok") is False and stop_on_error:
                    break
                continue
            if op not in supported:
                results.append({"step": idx, "action": op, "ok": False, "error": f"Unsupported batch action: {op!r}"})
                if stop_on_error:
                    break
                continue
            step_payload = dict(raw_step)
            step_payload.setdefault("cadence", cadence_default)
            try:
                if batch_verify in ("end", "none"):
                    res = await self.execute_action(op, step_payload, verify_override="none")
                else:
                    res = await self.execute_action(op, step_payload)
                results.append({"step": idx, "action": op, **res})
                # Unified stale口径 for batch steps: every successful
                # state-changing step marks stale (idempotent with the
                # mark inside `execute_action`); hover never does.
                if res.get("ok") and op in ("click", "type", "press", "drag", "scroll", "scroll_to"):
                    self._mark_snapshot_stale(op)
                # HITL is not an ordinary step error: abort remaining steps
                # regardless of `stop_on_error` (see `batch_step_needs_human`).
                if res.get("status") == "needs_human" or res.get("needs_human"):
                    batch_step_needs_human = True
                    break
                if res.get("ok") is False and stop_on_error:
                    break
            except HTTPException as exc:
                results.append({"step": idx, "action": op, "ok": False, "error": str(exc.detail)})
                if stop_on_error:
                    break
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                # Structured step error, same口径 as the HTTPException and
                # ui_action branches: record `{step, action, ok, error}`
                # and let `stop_on_error` decide. Previously a plain
                # exception escaped the loop, discarding every completed
                # step and the end-of-batch verify.
                results.append(
                    {
                        "step": idx,
                        "action": op,
                        "ok": False,
                        "error_code": "batch_step_failed",
                        "error": str(exc) or exc.__class__.__name__,
                    }
                )
                if stop_on_error:
                    break
        out: dict[str, Any] = {
            "ok": all(r.get("ok", True) and r.get("status") != "needs_human" for r in results),
            "executed": len(results),
            "verify_mode": batch_verify,
            "results": results,
            "snapshot_stale": bool(getattr(self, "_snapshot_invalidated", False)),
        }
        if batch_verify_capture_failed:
            # Explicitly unverified: no `verify` key is published (never
            # pretend the end Verify / HITL scan ran), and the reason is
            # carried both top-level and under `meta`.
            _capture_meta = {
                "verify_skipped_capture_failed": True,
                "verify_skipped_capture_error": batch_verify_capture_error,
                "verify_skipped": True,
                "reason": batch_verify_capture_error,
            }
            out["verify_skipped_capture_failed"] = True
            out["verify_skipped_capture_error"] = batch_verify_capture_error
            out["meta"] = _capture_meta
        if batch_lock_aborted:
            out["ok"] = False
            out["status"] = "needs_human"
            out["needs_human"] = True
            _abort_diag = getattr(self.action_lock, "lock_diagnostics", None)
            if isinstance(_abort_diag, dict):
                for _dk, _dv in _abort_diag.items():
                    out.setdefault(_dk, _dv)
        if batch_step_needs_human and not batch_lock_aborted:
            # Top-level HITL口径 mirrors `_desktop_locked_result` (same
            # lock diagnostics incl. `lock_origin`): completed step results
            # above are preserved verbatim, remaining steps never ran.
            _locked_out = self._desktop_locked_result()
            out["ok"] = False
            out["status"] = "needs_human"
            out["needs_human"] = True
            for _dk in ("error_code", "error", "reason", "control_mode"):
                if _locked_out.get(_dk) is not None:
                    out.setdefault(_dk, _locked_out.get(_dk))
            for _dk, _dv in _locked_out.items():
                if _dk in (
                    "desktop_locked_by_previous_event",
                    "lock_origin",
                    "locked_since",
                    "unlock_hint",
                ):
                    out.setdefault(_dk, _dv)
        if batch_timed_out:
            # Structured deadline abort: completed step results above are
            # preserved verbatim; no end-verify/screenshot tail runs past
            # the deadline (`serial_lock` releases immediately on return).
            out["ok"] = False
            out["status"] = "timeout"
            out["error_code"] = "batch_timeout"
            out["batch_timeout"] = True
            out["timeout_s"] = round(float(batch_timeout_budget_s), 3)
            out["error"] = (
                f"batch timeout {batch_timeout_budget_s:.3g}s exceeded; "
                f"{len(results)} step(s) completed, remaining steps aborted"
            )
        if batch_verify == "end" and not batch_timed_out and (batch_lock_aborted or batch_step_needs_human):
            # Lock-aborted / needs-human batches skip the tail verify
            # entirely (same honest-unverified口径 as the capture-failed
            # annotation above): no `verify` key is published, and the
            # skip is carried top-level and under `meta`.
            _skip_reason = "batch_lock_aborted" if batch_lock_aborted else "batch_step_needs_human"
            out["verify_skipped_lock_aborted"] = True
            _existing_meta = out.get("meta") if isinstance(out.get("meta"), dict) else {}
            out["meta"] = {
                **_existing_meta,
                "verify_skipped_lock_aborted": True,
                "verify_skipped": True,
                "verify_skip_reason": _skip_reason,
                "reason": _existing_meta.get("reason") or _skip_reason,
            }
        batch_after_png: bytes | None = None
        if (
            batch_verify == "end"
            and pre_batch_state is not None
            and results
            and not batch_timed_out
            and not batch_lock_aborted
            and not batch_step_needs_human
        ):
            verify_res, after_png = await self.verify_engine.verify_post_action(
                pre_batch_state,
                post_context_fn=lambda: self._post_verify_context(pre_batch_state, mode="full"),
                expect_change=True,
            )
            if after_png:
                batch_after_png = after_png
                self.last_screenshot_bytes = after_png
            # Same human-cleared guard as the single-step path: a URL the
            # human just handed back must not immediately re-pull the lock.
            if (
                verify_res.needs_human
                and self._human_cleared_url
                and verify_res.url_after == self._human_cleared_url
            ):
                verify_res.needs_human = False
                verify_res.needs_human_reason = ""
            out["verify"] = verify_res.to_dict()
            if verify_res.needs_human:
                # R20: batch-level HITL must surface top-level
                # `needs_human=True` in sync with `status` (mirroring the
                # `_desktop_locked_result`口径), plus lock diagnostics —
                # without overwriting the completed step results above.
                out["ok"] = False
                out["status"] = "needs_human"
                out["needs_human"] = True
                out.setdefault("reason", verify_res.needs_human_reason)
                out.setdefault("needs_human_reason", verify_res.needs_human_reason)
                if self.action_lock.mode == ControlMode.AI_AUTO.value:
                    self.action_lock.set_mode(
                        ControlMode.NEEDS_HUMAN.value,
                        reason=verify_res.needs_human_reason,
                        origin="daemon:batch_verify_hitl",
                    )
                    await self.broadcast_event(
                        "needs_human",
                        {
                            "control_mode": self.action_lock.mode,
                            "reason": verify_res.needs_human_reason,
                            **self.action_lock.lock_diagnostics,
                        },
                    )
                _batch_diag = getattr(self.action_lock, "lock_diagnostics", None)
                if isinstance(_batch_diag, dict):
                    for _dk, _dv in _batch_diag.items():
                        out.setdefault(_dk, _dv)
                out.setdefault("control_mode", getattr(self.action_lock, "mode", None))
        if include_screenshot and not batch_timed_out:
            max_w = int(max_width or 1280)
            # R20: reuse the tail-verify screenshot when it already
            # captured one instead of shooting the screen a second time.
            if batch_after_png:
                png_bytes = batch_after_png
            else:
                png_bytes, _ = await self.sway.capture_screenshot(allow_placeholder=True)
            self.last_screenshot_bytes = png_bytes
            resized_png, out_w, out_h = await asyncio.to_thread(
                self.som.resize_image, png_bytes, max_width=max_w
            )
            self.last_screenshot_scale_size = (out_w, out_h)
            out["image_b64"] = base64.b64encode(resized_png).decode("ascii")
            out["mime"] = "image/png"
            out["width"] = out_w
            out["height"] = out_h
        return out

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
                            "inode/directory" if resolved.is_dir() else sniff_file_mime(str(resolved))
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

    def _complete_bg_job(self, job_id: str, proc: Any = None) -> None:
        """Move a finished background job out of the in-flight registry.

        Completed records stay pollable in `_bg_jobs_done`, capped at
        `_BG_JOBS_DONE_MAX` with oldest-completed evicted first; in-flight
        entries in `_bg_jobs` are never touched by the cap. A `proc`
        mismatch means the id was reused by a newer job — that newer
        in-flight entry must not be moved by the old job's watcher.
        """
        running = getattr(self, "_bg_jobs", None)
        if not isinstance(running, dict):
            return
        job = running.get(job_id)
        if job is None:
            return
        if proc is not None and isinstance(job, dict) and job.get("proc") is not proc:
            return
        running.pop(job_id, None)
        # The proc is reaped by now (watcher/shutdown awaited it): its pid
        # leaves the external tracker so the subreaper may collect any
        # true orphan zombie reusing the slot later.
        self._untrack_external_proc(proc if proc is not None else (job.get("proc") if isinstance(job, dict) else None))
        done = getattr(self, "_bg_jobs_done", None)
        if not isinstance(done, collections.OrderedDict):
            done = collections.OrderedDict()
            self._bg_jobs_done = done  # type: ignore[attr-defined]
        done[job_id] = job
        done.move_to_end(job_id)
        while len(done) > int(getattr(self, "_BG_JOBS_DONE_MAX", 50)):
            done.popitem(last=False)

    async def _watch_bg_job(self, job_id: str, proc: Any) -> None:
        """Await a background proc's exit, then retire it to the bounded done store."""
        try:
            await proc.wait()
        except Exception:  # pragma: no cover - defensive (cancelled watcher)
            pass
        self._complete_bg_job(job_id, proc)

    def _terminal_kill_grace_seconds(self, body: dict[str, Any] | None = None) -> float:
        """Bounded reap grace for killed terminal children (parameterisable, clamped).

        Priority: explicit `kill_grace_s` in the request body, then a
        per-instance `_terminal_kill_grace_s` override (tests), then the
        class default `TERMINAL_KILL_GRACE_S`. Clamped to [0.01, 5.0]s so a
        caller can never reintroduce an unbounded `serial_lock` hold.
        """
        raw: Any = None
        if isinstance(body, dict):
            raw = body.get("kill_grace_s", body.get("terminal_kill_grace_s"))
        if raw is None:
            raw = getattr(self, "_terminal_kill_grace_s", None)
        if raw is None:
            raw = getattr(self, "_TERMINAL_KILL_GRACE_S", TERMINAL_KILL_GRACE_S)
        try:
            value = float(raw)
        except (TypeError, ValueError):
            value = float(TERMINAL_KILL_GRACE_S)
        return max(0.01, min(5.0, value))

    @staticmethod
    def _signal_process_group(proc: Any, sig: int) -> None:
        """SIGKILL/SIGTERM a terminal child's whole process group (best-effort)."""
        pid = getattr(proc, "pid", None)
        if pid is not None:
            try:
                os.killpg(int(pid), sig)
                return
            except (OSError, TypeError, ValueError):
                pass
            try:
                os.kill(int(pid), sig)
            except (OSError, TypeError, ValueError):
                pass
        if sig == signal.SIGKILL:
            try:
                res = proc.kill()
            except Exception:
                res = None
            # Some test doubles expose an async kill(); fire-and-forget is
            # enough here — the bounded wait below drives reaping.
            if asyncio.iscoroutine(res):
                res.close()
        elif sig == signal.SIGTERM:
            # killpg/os.kill both failed (e.g. fake proc): TERM via the
            # proc handle itself as the last fall-back.
            terminate = getattr(proc, "terminate", None)
            if callable(terminate):
                try:
                    res = terminate()
                except Exception:
                    res = None
                if asyncio.iscoroutine(res):
                    res.close()

    @staticmethod
    async def _await_proc_bounded(awaitable_or_none: Any, timeout: float) -> bool:
        """Await a proc wait/communicate result boundedly; True iff it finished."""
        if awaitable_or_none is None:
            return True
        if not asyncio.iscoroutine(awaitable_or_none) and not hasattr(awaitable_or_none, "__await__"):
            return True
        try:
            await asyncio.wait_for(awaitable_or_none, timeout=timeout)
            return True
        except Exception:
            return False

    async def _reap_killed_terminal_proc(
        self, proc: Any, grace_s: float | None = None
    ) -> tuple[bytes, bytes]:
        """SIGKILL the process group and collect pipes within a bounded grace.

        Stage 1: killpg(SIGKILL) + `communicate()` under `wait_for(grace)`.
        Stage 2 (pipe still held, e.g. by a detached grandchild): killpg
        again as a fallback, one more bounded `communicate()`, then a
        bounded `wait()` — never an unbounded await, so a foreground
        timeout/cancel always releases `serial_lock`.
        """
        grace = self._terminal_kill_grace_seconds() if grace_s is None else max(0.01, min(5.0, float(grace_s)))
        self._signal_process_group(proc, signal.SIGKILL)
        for _stage in range(2):
            try:
                res = proc.communicate()
                if asyncio.iscoroutine(res) or hasattr(res, "__await__"):
                    out_b, err_b = await asyncio.wait_for(res, timeout=grace)
                else:
                    out_b, err_b = res
                return (bytes(out_b or b""), bytes(err_b or b""))
            except Exception:
                # Timeout (detached grandchild holding the pipe) or a
                # cancelled first communicate: second killpg fall-back.
                self._signal_process_group(proc, signal.SIGKILL)
                continue
        try:
            await self._await_proc_bounded(proc.wait(), grace)
        except Exception:
            pass
        return (b"", b"")

    async def _wait_bg_proc_bounded(self, proc: Any, timeout: float) -> bool:
        if proc is None or getattr(proc, "returncode", None) is not None:
            return True
        try:
            res = proc.wait()
        except Exception:
            return getattr(proc, "returncode", None) is not None
        finished = await self._await_proc_bounded(res, timeout)
        if not finished and asyncio.iscoroutine(res):
            # `_await_proc_bounded` already timed the coroutine out; a
            # second wait() call is the clean re-await for real procs.
            try:
                await self._await_proc_bounded(proc.wait(), timeout)
            except Exception:
                pass
        return getattr(proc, "returncode", None) is not None

    async def _terminate_bg_jobs(self) -> None:
        """Terminate every in-flight background job and retire it to the done store.

        SIGTERM to the group first, a short bounded wait, then SIGKILL +
        bounded wait as fall-back. Completed records stay pollable via
        `_bg_jobs_done` (retired through `_complete_bg_job`, which also
        unregisters the pid from the external tracker).
        """
        running = getattr(self, "_bg_jobs", None)
        if not isinstance(running, dict) or not running:
            return
        grace = self._terminal_kill_grace_seconds()
        for job_id, job in list(running.items()):
            proc = job.get("proc") if isinstance(job, dict) else None
            if proc is not None and getattr(proc, "returncode", None) is None:
                self._signal_process_group(proc, signal.SIGTERM)
                await self._wait_bg_proc_bounded(proc, grace)
                if getattr(proc, "returncode", None) is None:
                    self._signal_process_group(proc, signal.SIGKILL)
                    await self._wait_bg_proc_bounded(proc, grace)
            # Watcher may have retired it concurrently while we waited.
            if isinstance(running, dict) and job_id in running:
                self._complete_bg_job(job_id, proc)
            else:
                self._untrack_external_proc(proc)

    async def terminal_exec(self, body: dict[str, Any]) -> dict[str, Any]:
        """Run a sync or background shell/argv command confined within `self.workspace_dir`."""
        job_id = str(body.get("job_id") or "").strip()
        if job_id and not body.get("command") and not body.get("argv"):
            _running_jobs = getattr(self, "_bg_jobs", None)
            job = _running_jobs.get(job_id) if isinstance(_running_jobs, dict) else None
            if not job:
                # Bounded completed-record store: an evicted/unknown id
                # keeps the existing 404口径 below.
                _done_jobs = getattr(self, "_bg_jobs_done", None)
                job = _done_jobs.get(job_id) if isinstance(_done_jobs, dict) else None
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

        if not background and timeout_ms > MAX_FOREGROUND_TERMINAL_TIMEOUT_MS:
            raise HTTPException(
                status_code=400,
                detail={
                    "error_code": "foreground_terminal_timeout_too_long",
                    "error": (
                        f"Foreground terminal_exec holds serial_lock for the whole command; "
                        f"timeout_ms={timeout_ms} exceeds the {MAX_FOREGROUND_TERMINAL_TIMEOUT_MS}ms "
                        f"foreground limit and would starve other serialised actions. "
                        f"Retry with background=true for long-running commands and poll job_id."
                    ),
                    "timeout_ms": timeout_ms,
                    "max_foreground_timeout_ms": MAX_FOREGROUND_TERMINAL_TIMEOUT_MS,
                    "hint": "set background=true and poll with job_id",
                },
            )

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
        # In-flight asyncio child: register so the subreaper never steals
        # its exit code. Foreground unregisters in the finally below;
        # background unregisters via `_complete_bg_job` on retirement.
        self._track_external_proc(proc)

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
            # Retire on exit into the bounded done store (`_bg_jobs` holds
            # only in-flight jobs, so it can no longer grow without bound).
            asyncio.create_task(self._watch_bg_job(jid, proc))
            return {"ok": True, "background": True, "job_id": jid, "pid": proc.pid}

        t0 = time.perf_counter()
        timed_out = False
        _kill_grace_s = self._terminal_kill_grace_seconds(body)
        try:
            try:
                out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_ms / 1000.0)
            except asyncio.TimeoutError:
                timed_out = True
                # Bounded reap only: a grandchild that escaped the process
                # group may hold the pipes open after SIGKILL, and an
                # unbounded second `communicate()` here wedged
                # `serial_lock` forever. `_reap_killed_terminal_proc`
                # re-kills the group as fall-back and gives up after the
                # grace window instead of hanging.
                out_b, err_b = await self._reap_killed_terminal_proc(proc, _kill_grace_s)
            except asyncio.CancelledError:
                # Same口径 as sway/atspi `_reap_after_cancel`: kill the
                # process group, reap boundedly (shielded so the reap
                # finishes), then re-raise the cancellation unchanged.
                await asyncio.shield(self._reap_killed_terminal_proc(proc, _kill_grace_s))
                raise
        finally:
            self._untrack_external_proc(proc)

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
    """Thin wrapper delegating to `daemon_routes.create_app` (see there)."""
    return _routes_create_app(daemon=daemon, daemon_token=daemon_token, daemon_factory=GhostDeskDaemon)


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
    # Fail closed before building any runtime state: an empty token
    # would disable all HTTP/WebSocket authentication (see
    # `validate_daemon_token` for the explicit local-dev override).
    validate_daemon_token(os.environ.get("GHOSTDESK_DAEMON_TOKEN", ""))
    app = create_app()
    uvicorn.run(app, host=args.host, port=args.port, log_level=args.log_level.lower())


if __name__ == "__main__":
    main()
