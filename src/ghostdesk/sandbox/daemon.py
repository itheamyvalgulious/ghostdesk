"""GhostDesk Container Sandbox Runtime Daemon (`ghostdesk-daemon`).

Exposes the authenticated loopback HTTP & WebSocket control plane (`127.0.0.1:44780`, header
`X-GhostDesk-Token`), delegating subsystem execution to focused modules under
`ghostdesk.sandbox.*`:
- `ActionLock` (`action_lock.py`) 3-state AI/human arbitration
- `WayvncManager` (`wayvnc.py`) on-demand VNC lifecycle
- `ObserveEngine` (`observe_engine.py`) unified multi-tier Perception & `ui_find`
- `ScrollEngine` (`scroll_engine.py`) scroll state capture, container hit-testing & `scroll_to`
- `ActionExecutor` (`action_executor.py`) grounding, `ui_action`, single & batch execution
- `TerminalManager` (`terminal_manager.py`) confined `terminal_exec` & background jobs
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import collections
import contextlib
import ctypes
import logging
import os
import time
import uuid
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, HTTPException, WebSocket

from ghostdesk.models import ControlMode, ObservationSnapshot, UIElement, VerifyResult, sniff_file_mime
from ghostdesk.proc_utils import ExternalChildTracker
from ghostdesk.sandbox.action_executor import ActionExecutor
from ghostdesk.sandbox.action_lock import _SERIAL_HELD_BY_BATCH, ActionLock
from ghostdesk.sandbox.browser.adapter import BrowserAdapter
from ghostdesk.sandbox.browser.launcher import ChromeLauncher
from ghostdesk.sandbox.coords import CoordinateMapper
from ghostdesk.sandbox.daemon_helpers import (
    MAX_FOREGROUND_TERMINAL_TIMEOUT_MS,
    TERMINAL_KILL_GRACE_S,
    cluster_ocr_paragraphs,
    compute_snapshot_freshness,
    css_viewport_point_to_physical,
    daemon_compact_line,
    diff_native_elements,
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
from ghostdesk.sandbox.desktop.atspi import AtspiCollector, DesktopAppLauncher
from ghostdesk.sandbox.desktop.ocr import RapidOcrEngine
from ghostdesk.sandbox.desktop.sway import SwayController
from ghostdesk.sandbox.desktop.x11 import X11Controller
from ghostdesk.sandbox.gpu_probe import inspect_process_dri_fds, read_gpu_status
from ghostdesk.sandbox.input_client import HumanizedInputClient
from ghostdesk.sandbox.observe_engine import ObserveEngine
from ghostdesk.sandbox.scroll_engine import ScrollEngine
from ghostdesk.sandbox.subproc_log import get_subprocess_log_dir
from ghostdesk.sandbox.terminal_manager import TerminalManager
from ghostdesk.sandbox.trace import TraceManager
from ghostdesk.sandbox.verify import VerifyEngine
from ghostdesk.sandbox.vision.som import SomAnnotator
from ghostdesk.sandbox.wayvnc import WayvncManager
from ghostdesk.text_sanitize import (
    MAX_STAGE_BYTES,
    resolve_confined_workspace_path,
    resolved_within,
    sanitize_untrusted_text,
    wrap_untrusted_page_block,
)

logger = logging.getLogger(__name__)


class GhostDeskDaemon:
    """Core Sandbox Runtime Coordinator uniting Perception, Grounding, Humanized Input, and Verify."""

    _BG_JOBS_DONE_MAX = 50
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
        self.allow_no_auth = not str(self.daemon_token or "").strip()

        initial_mode = os.environ.get("GHOSTDESK_INITIAL_CONTROL_MODE", ControlMode.AI_AUTO.value)
        self.action_lock = ActionLock(initial_mode=initial_mode)

        self._external_children = ExternalChildTracker()
        # Backend selection: `GHOSTDESK_BACKEND=x11` drives a real host X11
        # desktop (Xfce/GNOME/KDE under `DISPLAY`), anything else keeps the
        # original Sway/Wayland sandbox behaviour byte-for-byte. `self.sway`
        # stays the single window/screenshot handle every engine consumes, so
        # 25+ call sites keep working untouched.
        self.backend = os.environ.get("GHOSTDESK_BACKEND", "").strip().lower() or "wayland"
        if self.backend == "x11":
            self.sway: Any = X11Controller(
                display=os.environ.get("DISPLAY", ":10"),
                child_tracker=self._external_children,
            )
        else:
            self.sway = SwayController(child_tracker=self._external_children)
        self.coords = CoordinateMapper()
        self.input_client = HumanizedInputClient(
            trajectory_callback=self._on_mouse_trajectory,
            child_tracker=self._external_children,
            backend="x11" if self.backend == "x11" else None,
            display=os.environ.get("DISPLAY", ":10"),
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

        self._snapshots: collections.OrderedDict[str, tuple[int, ObservationSnapshot]] = (
            collections.OrderedDict()
        )
        self.latest_snapshot: ObservationSnapshot | None = None
        self._snapshot_invalidated: bool = False
        self._snapshot_stale_generation: int = 0
        self.last_screenshot_bytes: bytes | None = None
        self.last_screenshot_scale_size: tuple[int, int] | None = None

        self._ws_subscribers: set[WebSocket] = set()
        self._bg_jobs: dict[str, dict[str, Any]] = {}
        self._bg_jobs_done: collections.OrderedDict[str, dict[str, Any]] = collections.OrderedDict()
        self._reaper_task: asyncio.Task[None] | None = None

        self._terminal_manager = TerminalManager(self)
        self._scroll_engine = ScrollEngine(self)
        self._observe_engine = ObserveEngine(self)
        self._action_executor = ActionExecutor(self)

    # ------------------------------------------------------------------
    # Lazy Subsystem Accessors (safe for `__new__` test doubles)
    # ------------------------------------------------------------------

    @staticmethod
    def _daemon_engine(obj: Any, attr: str, cls: type[Any]) -> Any:
        eng = getattr(obj, attr, None)
        if eng is None:
            eng = cls(obj)
            try:
                setattr(obj, attr, eng)
            except Exception:
                pass
        return eng

    def _get_terminal_manager(self) -> TerminalManager:
        return GhostDeskDaemon._daemon_engine(self, "_terminal_manager", TerminalManager)

    def _get_scroll_engine(self) -> ScrollEngine:
        return GhostDeskDaemon._daemon_engine(self, "_scroll_engine", ScrollEngine)

    def _get_observe_engine(self) -> ObserveEngine:
        return GhostDeskDaemon._daemon_engine(self, "_observe_engine", ObserveEngine)

    def _get_action_executor(self) -> ActionExecutor:
        return GhostDeskDaemon._daemon_engine(self, "_action_executor", ActionExecutor)

    # ------------------------------------------------------------------
    # Real-Time WebSocket Event Bus & Subprocess Reaping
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

    def get_gpu_status(self) -> dict[str, Any]:
        """Return runtime-verified GPU rendering status plus live Chrome GPU DRI fd count."""
        cached = read_gpu_status()
        if isinstance(cached, dict):
            status = dict(cached)
        else:
            mode = os.environ.get("GPU_MODE", "intel").strip().lower()
            renderer = os.environ.get("WLR_RENDERER", "pixman" if mode == "cpu" else "gles2")
            status = {
                "gpu_mode": mode,
                "drm_device": os.environ.get("WLR_RENDER_DRM_DEVICE", ""),
                "gl_renderer": "pixman" if mode == "cpu" else "",
                "hardware_gpu": mode != "cpu",
                "verified": False,
                "wlr_renderer": renderer,
            }
        try:
            log_dir = str(get_subprocess_log_dir())
        except OSError:
            log_dir = ""
        status["log_dir"] = log_dir
        if self.chrome_launcher.is_running:
            chrome_pid = self.chrome_launcher.pid
            if chrome_pid:
                # Inspect Chrome GPU child processes if present
                gpu_dri_fds = 0
                try:
                    for entry in os.listdir("/proc"):
                        if not entry.isdigit():
                            continue
                        p = int(entry)
                        try:
                            stat_raw = Path(f"/proc/{p}/stat").read_text(encoding="utf-8", errors="ignore")
                            rp = stat_raw.rfind(")")
                            ppid = int(stat_raw[rp + 2 :].split()[1]) if rp != -1 else 0
                            if ppid != chrome_pid and p != chrome_pid:
                                continue
                            cmd = Path(f"/proc/{p}/cmdline").read_bytes()
                            if b"--type=gpu-process" in cmd:
                                info = inspect_process_dri_fds(p, expected_device=str(status.get("drm_device") or ""))
                                gpu_dri_fds += int(info.get("dri_fd_count") or 0)
                        except (OSError, ValueError, IndexError):
                            continue
                except OSError:
                    pass
                status["chrome_gpu_dri_fds"] = gpu_dri_fds
        return status

    def _enable_subreaper(self) -> None:
        try:
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            libc.prctl(36, 1, 0, 0, 0)
        except Exception:
            pass

    def _ensure_external_tracker(self) -> ExternalChildTracker:
        tracker = getattr(self, "_external_children", None)
        if not isinstance(tracker, ExternalChildTracker):
            tracker = ExternalChildTracker()
            self._external_children = tracker  # type: ignore[attr-defined]
        return tracker

    def _track_external_proc(self, proc: Any) -> None:
        try:
            self._ensure_external_tracker().register_proc(proc)
        except Exception:  # pragma: no cover - defensive
            pass

    def _untrack_external_proc(self, proc: Any) -> None:
        tracker = getattr(self, "_external_children", None)
        if tracker is None:
            return
        try:
            tracker.unregister_proc(proc)
        except Exception:  # pragma: no cover - defensive
            pass

    def _external_child_pids(self) -> set[int]:
        collected: set[int] = set()

        def _harvest(src: Any) -> None:
            if src is None:
                return
            pids_fn = getattr(src, "pids", None)
            values: Any = None
            if callable(pids_fn):
                try:
                    values = pids_fn()
                except Exception:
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
            except TypeError:
                return

        _harvest(getattr(self, "_external_children", None))
        for ctrl_name in ("sway", "input_client", "atspi"):
            ctrl = getattr(self, ctrl_name, None)
            _harvest(getattr(ctrl, "child_tracker", None))
            _harvest(getattr(ctrl, "_inflight_child_pids", None))
            _harvest(getattr(ctrl, "_inflight_one_shot_pids", None))
            _harvest(getattr(ctrl, "_inflight_one_shot_child_pids", None))
            tracked_fn = getattr(ctrl, "tracked_child_pids", None)
            if callable(tracked_fn):
                try:
                    _harvest(tracked_fn())
                except Exception:
                    pass
        return collected

    def _tracked_child_pids(self) -> set[int]:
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

    async def shutdown(self) -> None:
        if getattr(self, "_reaper_task", None) is not None:
            self._reaper_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._reaper_task
            self._reaper_task = None
        await asyncio.gather(
            self._terminate_bg_jobs(),
            self.traces.stop_ring_recorder(),
            self.atspi.close(),
            self.wayvnc.stop_now(),
            self.app_launcher.cleanup_all(),
            return_exceptions=True,
        )
        if self.browser.is_running:
            await self.browser.stop()
        with contextlib.suppress(Exception):
            await self.input_client.release_all_held()
        await self.input_client.close()
        self._reap_reparented_zombies()

    # ------------------------------------------------------------------
    # Shared State / Lock / Window Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _compact_line(el: UIElement) -> str:
        return daemon_compact_line(el)

    def _is_chrome_window(self, win: dict[str, Any] | None) -> bool:
        launcher_pid = (
            getattr(getattr(self.browser, "launcher", None), "pid", None)
            if getattr(self, "browser", None) is not None
            else None
        )
        return is_chrome_window_dict(win, launcher_pid)

    @staticmethod
    def _is_terminal_window(win: dict[str, Any] | None) -> bool:
        return is_terminal_window_dict(win)

    def _desktop_locked_result(self) -> dict[str, Any]:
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
                url_before=None,
                url_after=None,
            ).to_dict(),
            **(lock.lock_diagnostics if lock is not None and isinstance(getattr(lock, "lock_diagnostics", None), dict) else {}),
        }

    async def _guarded_ai_call(self, fn: Any, *, check_lock: bool = True) -> Any:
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

    def _mark_snapshot_stale(self, reason: str = "", *, bump_epoch: bool = False) -> None:
        self._snapshot_invalidated = True
        try:
            self._snapshot_stale_generation = int(getattr(self, "_snapshot_stale_generation", 0) or 0) + 1
        except Exception:  # pragma: no cover - defensive
            pass
        if bump_epoch:
            lock = getattr(self, "action_lock", None)
            try:
                lock.stale_snapshot_epoch = int(getattr(lock, "stale_snapshot_epoch", 0)) + 1  # type: ignore[union-attr]
            except Exception:  # pragma: no cover - defensive
                pass
        logger.debug("snapshot marked stale (%s)", reason or "changed")

    @staticmethod
    def _window_rect(win: dict[str, Any] | None) -> dict[str, Any]:
        return ScrollEngine.window_rect(win)

    @staticmethod
    def _normalize_active_window_dict(win: dict[str, Any] | None) -> dict[str, Any]:
        return ObserveEngine.normalize_active_window_dict(win)

    @staticmethod
    def _resolve_target_window(
        windows: list[dict[str, Any]],
        window_id: int | None = None,
        *,
        overview: bool = False,
    ) -> dict[str, Any] | None:
        return ObserveEngine.resolve_target_window(windows, window_id, overview=overview)

    # ------------------------------------------------------------------
    # Delegating Facade: ScrollEngine
    # ------------------------------------------------------------------

    async def _resolve_scroll_viewport_px(self, *, unit: str, explicit: Any = None) -> float | None:
        return await self._get_scroll_engine().resolve_scroll_viewport_dim("y", unit=unit, explicit=explicit)

    async def _resolve_scroll_viewport_width_px(self, *, unit: str, explicit: Any = None) -> float | None:
        return await self._get_scroll_engine().resolve_scroll_viewport_dim("x", unit=unit, explicit=explicit)

    @staticmethod
    def _extract_scroll_fields(state: dict[str, Any], src: Any) -> None:
        ScrollEngine.extract_scroll_fields(state, src)

    async def _fetch_live_scroll_metrics(self) -> dict[str, Any]:
        return await self._get_scroll_engine().fetch_live_scroll_metrics()

    @staticmethod
    def _container_backend_id(container: Any) -> Any:
        return ScrollEngine.container_backend_id(container)

    @classmethod
    def _resolve_container_scroll_metrics(cls, container: dict[str, Any], containers: Any) -> dict[str, Any] | None:
        return ScrollEngine.resolve_container_scroll_metrics(container, containers)

    def _snapshot_channel_is_chrome(self, snap: Any) -> bool | None:
        return self._get_scroll_engine().snapshot_channel_is_chrome(snap)

    async def _capture_scroll_state(
        self, container: dict[str, Any] | None = None, *, window_id: Any = None, fresh: bool = False
    ) -> dict[str, Any]:
        return await self._get_scroll_engine().capture_scroll_state(container, window_id=window_id, fresh=fresh)

    @staticmethod
    def _container_doc_rect(container: dict[str, Any]) -> list[float] | None:
        return ScrollEngine.container_doc_rect(container)

    def _detect_scroll_container(
        self,
        *,
        window_id: Any = None,
        windows: list[dict[str, Any]] | None = None,
        target_win: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        return self._get_scroll_engine().detect_scroll_container(
            window_id=window_id, windows=windows, target_win=target_win
        )

    async def _detect_scroll_container_live(self, window_id: Any = None) -> dict[str, Any] | None:
        return await self._get_scroll_engine().detect_scroll_container_live(window_id=window_id)

    def _chrome_page_offsets(
        self,
        scroll_state: dict[str, Any] | None = None,
        container: dict[str, Any] | None = None,
    ) -> tuple[float, float, float]:
        return self._get_scroll_engine().chrome_page_offsets(scroll_state=scroll_state, container=container)

    async def _scroll_point_for_container(
        self, container: dict[str, Any] | None, *, scroll_state: dict[str, Any] | None = None
    ) -> tuple[float, float] | None:
        return await self._get_scroll_engine().scroll_point_for_container(container, scroll_state=scroll_state)

    async def _viewport_center_xy(self) -> tuple[float, float]:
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
        sway = getattr(self, "sway", None)
        if not callable(getattr(sway, "list_windows", None)):
            return None
        return await self._get_scroll_engine().scroll_selector_channel_is_native(window_id)

    async def _execute_scroll_to(self, args: dict[str, Any], cadence: str) -> dict[str, Any]:
        return await self._get_scroll_engine().execute_scroll_to(
            args, cadence, resolve_target_fn=self._resolve_target
        )

    # ------------------------------------------------------------------
    # Delegating Facade: ObserveEngine & browser_eval
    # ------------------------------------------------------------------

    @staticmethod
    def _format_native_table(elements: list[UIElement]) -> str:
        lines: list[str] = []
        current_group: tuple[str, ...] = ()
        for el in elements:
            handle = el.backend_handle or {}
            group_path = tuple(str(g) for g in (handle.get("group_path") or []))
            if not group_path:
                frame = str(handle.get("frame_title") or handle.get("group_title") or "")
                if frame:
                    group_path = (frame,)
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
        return self._get_observe_engine().adapter_base_snapshot_id(base_snapshot_id)

    @staticmethod
    def _dedup_merge_elements(
        primary: list[UIElement],
        secondary: list[UIElement],
        stats: dict[str, Any] | None = None,
    ) -> list[UIElement]:
        return ObserveEngine.dedup_merge_elements(primary, secondary, stats=stats)

    def _next_ref_number(self, elements: list[UIElement]) -> int:
        return ObserveEngine.next_ref_number(elements)

    @staticmethod
    def _is_dialog_origin_element(el: UIElement, dialog_window_id: Any = None) -> bool:
        return ObserveEngine.is_dialog_origin_element(el, dialog_window_id=dialog_window_id)

    def _raise_if_latest_snapshot_stale(self, context: str = "ui_find") -> None:
        self._get_observe_engine().raise_if_latest_snapshot_stale(context=context)

    @staticmethod
    def _native_nearby_controls(
        matched: UIElement,
        elements: list[UIElement],
        *,
        cap: int = 5,
        max_distance_px: float = 400.0,
    ) -> list[UIElement]:
        return ObserveEngine.native_nearby_controls(
            matched, elements, cap=cap, max_distance_px=max_distance_px
        )

    async def _ensure_snapshot_for_found(self, found: list[UIElement], mode_used: str) -> ObservationSnapshot:
        return await self._get_observe_engine().ensure_snapshot_for_found(found, mode_used)

    async def observe(
        self,
        mode: str = "auto",
        include_screenshot: bool = False,
        som: bool = False,
        max_elements: int = 120,
        view: str = "auto",
        text_offset: int = 0,
        text_max_chars: int = 6000,
        text_scope: str | None = None,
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
        return await GhostDeskDaemon._daemon_engine(self, "_observe_engine", ObserveEngine).observe(
            mode=mode,
            include_screenshot=include_screenshot,
            som=som,
            max_elements=max_elements,
            view=view,
            text_offset=text_offset,
            text_max_chars=text_max_chars,
            text_scope=text_scope,
            scope=scope,
            window_id=window_id,
            region=region,
            diff=diff,
            base_snapshot_id=base_snapshot_id,
            offset=offset,
            max_chars=max_chars,
            query=query,
            include_controls=include_controls,
        )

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
        return await self._get_observe_engine().ui_find(
            text=text,
            pattern=pattern,
            role=role,
            selector=selector,
            checked=checked,
            near_text=near_text,
            in_viewport=in_viewport,
            window_id=window_id,
            offset=offset,
            limit=limit,
        )

    async def browser_eval(
        self,
        expression: str | None = None,
        *,
        world: str = "isolated",
        timeout_s: float = 10.0,
    ) -> dict[str, Any]:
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
            except Exception as exc:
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

        serial = getattr(lock, "serial_lock", None) if lock is not None else None
        if serial is not None:
            async with serial:
                if lock is not None and getattr(lock, "blocks_ai_actions", False):
                    return self._desktop_locked_result()
                result = await _run_eval()
        else:
            result = await _run_eval()
        result = dict(result)
        if "value" in result:
            result["value"] = sanitize_eval_value(result.get("value"))
        if isinstance(result.get("error"), str):
            result["error"] = sanitize_untrusted_text(result["error"], 2000)
        result.setdefault("allow_js_eval", True)
        return result

    # ------------------------------------------------------------------
    # Delegating Facade: ActionExecutor
    # ------------------------------------------------------------------

    def _lookup_ref(self, ref: str, snapshot_id: str | None = None) -> UIElement:
        return GhostDeskDaemon._daemon_engine(self, "_action_executor", ActionExecutor).lookup_ref(
            ref, snapshot_id=snapshot_id
        )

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
        return await GhostDeskDaemon._daemon_engine(self, "_action_executor", ActionExecutor).resolve_target(
            ref=ref,
            text=text,
            x=x,
            y=y,
            coord_space=coord_space,
            snapshot_id=snapshot_id,
            cadence=cadence,
            role=role,
            index=index,
            near_text=near_text,
        )

    @staticmethod
    def _browser_state_url_known(bstate: Any) -> bool:
        return ActionExecutor.browser_state_url_known(bstate)

    def _annotate_pre_state_url(self, pre_state: Any, bstate: Any) -> Any:
        return self._get_action_executor().annotate_pre_state_url(pre_state, bstate)

    async def _post_verify_context(
        self,
        pre_state: Any = None,
        mode: str = "light",
    ) -> tuple[dict[str, Any], list[UIElement] | None, bool, str]:
        return await self._get_action_executor().post_verify_context(pre_state=pre_state, mode=mode)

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
        return await self._get_action_executor().ui_action(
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

    async def _ui_action_locked(self, **kwargs: Any) -> dict[str, Any]:
        return await self._get_action_executor().ui_action_locked(**kwargs)

    async def execute_action(
        self,
        op_name: str,
        args: dict[str, Any],
        allow_during_human_takeover: bool = False,
        verify_override: str | None = None,
        *,
        _serial_held: bool = False,
    ) -> dict[str, Any]:
        return await self._get_action_executor().execute_action(
            op_name,
            args,
            allow_during_human_takeover=allow_during_human_takeover,
            verify_override=verify_override,
            _serial_held=_serial_held,
        )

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
        return await self._get_action_executor().execute_batch(
            steps,
            verify=verify,
            cadence_default=cadence_default,
            stop_on_error=stop_on_error,
            include_screenshot=include_screenshot,
            max_width=max_width,
            timeout_s=timeout_s,
        )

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
        return await self._get_action_executor().execute_batch_locked(
            steps,
            verify=verify,
            cadence_default=cadence_default,
            stop_on_error=stop_on_error,
            include_screenshot=include_screenshot,
            max_width=max_width,
            timeout_s=timeout_s,
        )

    # ------------------------------------------------------------------
    # Confined `/workspace` File Staging & TerminalManager Delegation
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

        if resolved_within(ws_root, base_dir) is None:
            raise HTTPException(status_code=403, detail="Path traversal outside /workspace is forbidden")
        base_dir.mkdir(parents=True, exist_ok=True)

        if action == "list":
            items: list[dict[str, Any]] = []
            for entry in sorted(base_dir.iterdir(), key=lambda e: e.name):
                if entry.name.startswith("."):
                    continue
                try:
                    resolved = resolved_within(ws_root, entry)
                    if resolved is None:
                        continue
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
        try:
            target = resolve_confined_workspace_path(
                ws_root,
                raw_rel,
                box=box,
                allow_subdirs=(box == "workspace"),
            )
        except ValueError as exc:
            msg = str(exc)
            status = 403 if any(k in msg for k in ("traversal", "Nested", "escapes")) else 400
            raise HTTPException(status_code=status, detail=msg) from exc

        if action == "upload":
            b64 = str(body.get("content_b64") or "")
            try:
                raw_bytes = base64.b64decode(b64, validate=False)
            except Exception as exc:
                raise HTTPException(status_code=400, detail=f"Invalid base64 payload: {exc}") from exc
            if len(raw_bytes) > MAX_STAGE_BYTES:
                raise HTTPException(status_code=413, detail="File exceeds 128 MiB stage limit")
            if resolved_within(ws_root, target.parent) is None:
                raise HTTPException(status_code=403, detail="Path traversal outside /workspace is forbidden")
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
        self._get_terminal_manager().complete_bg_job(job_id, proc)

    async def _watch_bg_job(self, job_id: str, proc: Any) -> None:
        await self._get_terminal_manager().watch_bg_job(job_id, proc)

    def _terminal_kill_grace_seconds(self, body: dict[str, Any] | None = None) -> float:
        return self._get_terminal_manager().kill_grace_seconds(body)

    @staticmethod
    def _signal_process_group(proc: Any, sig: int) -> None:
        TerminalManager.signal_process_group(proc, sig)

    @staticmethod
    async def _await_proc_bounded(awaitable_or_none: Any, timeout: float) -> bool:
        return await TerminalManager.await_proc_bounded(awaitable_or_none, timeout)

    async def _reap_killed_terminal_proc(
        self, proc: Any, grace_s: float | None = None
    ) -> tuple[bytes, bytes]:
        return await self._get_terminal_manager().reap_killed_terminal_proc(proc, grace_s=grace_s)

    async def _terminate_bg_jobs(self) -> None:
        await self._get_terminal_manager().terminate_bg_jobs()

    async def terminal_exec(self, body: dict[str, Any]) -> dict[str, Any]:
        return await self._get_terminal_manager().terminal_exec(body)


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
    validate_daemon_token(os.environ.get("GHOSTDESK_DAEMON_TOKEN", ""))
    app = create_app()
    uvicorn.run(app, host=args.host, port=args.port, log_level=args.log_level.lower())


if __name__ == "__main__":
    main()
