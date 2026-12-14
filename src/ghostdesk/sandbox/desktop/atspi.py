"""Isolated AT-SPI2 desktop accessibility collector and XWayland/Qt/Wine app launcher.

Directly resolves the 3 AT-SPI2 desktop pitfalls from `PLAN.md` Section 3.3 & Section 4.B:
1. **Pitfall 1 (25s D-Bus Freeze)**: Runs `gi.repository.Atspi` / `pyatspi` introspection inside a
   dedicated subprocess worker with a strict `1.5s` hard timeout (`SIGKILL` + `wait()` reap on stall,
   streaming NDJSON lines so healthy apps' nodes are retained even when a frozen app stalls D-Bus).
   Enforces `max_depth <= 14` and `max_nodes <= 250`, keeping only `showing` & `visible` interactive
   or text-bearing nodes.
2. **Pitfall 2 (Wayland `(0, 0)` Window-Relative Coordinates)**: Correlates AT-SPI application PID /
   root frame title against `swaymsg` window `content_rect_screen`, automatically shifting descendant
   bounding boxes by `(wx - root_fx, wy - root_fy)` whenever AT-SPI reports window-local coordinates.
3. **Pitfall 3 (Qt / Legacy Electron Wayland Bridge & Wine)**: `DesktopAppLauncher` populates full
   session accessibility variables (`GTK_MODULES=gail:atk-bridge`, `QT_ACCESSIBILITY=1`,
   `QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1`, `ACCESSIBILITY_ENABLED=1`), injects `QT_QPA_PLATFORM=xcb`
   for Qt binaries, `--ozone-platform=x11` for `app_type="xwayland"`, and `wine64` for `.exe`/Wine.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import shlex
import shutil
import sys
from typing import Any

from ghostdesk.models import ElementSource, UIElement
from ghostdesk.sandbox.desktop.sway import SwayController

logger = logging.getLogger(__name__)

ROLE_NORMALIZATION: dict[str, str] = {
    "push button": "button",
    "button": "button",
    "toggle button": "button",
    "radio button": "checkbox",
    "check box": "checkbox",
    "checkbox": "checkbox",
    "check menu item": "menuitem",
    "radio menu item": "menuitem",
    "menu item": "menuitem",
    "menu": "menuitem",
    "menu bar": "menubar",
    "text": "textbox",
    "entry": "textbox",
    "password text": "textbox",
    "spin button": "textbox",
    "combo box": "combobox",
    "link": "link",
    "page tab": "tab",
    "list item": "listitem",
    "table cell": "cell",
    "tree item": "treeitem",
    "slider": "slider",
    "scroll bar": "scrollbar",
    "label": "text_block",
    "static": "text_block",
    "heading": "heading",
    "frame": "window",
    "window": "window",
    "dialog": "dialog",
    "file chooser": "dialog",
    "alert": "dialog",
    "icon": "icon_candidate",
}

INTERACTIVE_ROLES = frozenset(
    {
        "button",
        "checkbox",
        "menuitem",
        "textbox",
        "combobox",
        "link",
        "tab",
        "listitem",
        "cell",
        "treeitem",
        "slider",
        "icon_candidate",
    }
)

KNOWN_QT_APPS = frozenset(
    {
        "keepassxc",
        "vlc",
        "qbittorrent",
        "okular",
        "dolphin",
        "kate",
        "kwrite",
        "konsole",
        "krita",
        "obs",
        "wireshark",
        "texstudio",
        "anki",
        "calibre",
        "freecad",
        "qgis",
        "virtualbox",
        "pcmanfm-qt",
        "featherpad",
        "ark",
        "gwenview",
        "spectacle",
    }
)


def _pid_ancestry(pid: int | None, max_hops: int = 5) -> set[int]:
    """Return `{pid, ppid, ...}` from `/proc/<pid>/stat` for matching wrapper child PIDs to Sway PIDs."""
    chain: set[int] = set()
    cur = pid
    for _ in range(max_hops):
        if not cur or cur <= 1 or cur in chain:
            break
        chain.add(cur)
        stat_path = f"/proc/{cur}/stat"
        try:
            with open(stat_path, "r", encoding="utf-8", errors="ignore") as fh:
                raw = fh.read()
            rparen = raw.rfind(")")
            if rparen == -1:
                break
            fields = raw[rparen + 2 :].split()
            ppid = int(fields[1])
            cur = ppid
        except Exception:
            break
    return chain


def fix_wayland_offset(
    raw_nodes: list[dict[str, Any]],
    sway_windows: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Correct Wayland window-relative `(0, 0)` AT-SPI coordinates using Sway window rects.

    Matches each raw AT-SPI node's `app_pid` / `frame_title` / `app_name` against `sway_windows`.
    When an AT-SPI root frame reports local `(root_x, root_y)` near `(0, 0)` while Sway places its
    `content_rect_screen` at `(wx, wy)` away from `(0, 0)`, shifts all nodes of that frame by
    `(wx - root_x, wy - root_y)`.
    """
    if not raw_nodes or not sway_windows:
        return raw_nodes

    pid_to_win: dict[int, dict[str, Any]] = {}
    for w in sway_windows:
        wpid = w.get("pid")
        if wpid:
            # Prefer focused/visible window if an app owns multiple windows
            prev = pid_to_win.get(int(wpid))
            if prev is None or (w.get("focused") and not prev.get("focused")):
                pid_to_win[int(wpid)] = w

    corrected: list[dict[str, Any]] = []
    for item in raw_nodes:
        node = dict(item)
        bbox = list(node.get("bbox") or [0, 0, 0, 0])
        if len(bbox) != 4:
            continue

        app_pid = node.get("app_pid")
        frame_title = str(node.get("frame_title") or "").strip().lower()
        app_name = str(node.get("app_name") or "").strip().lower()
        root_bbox = node.get("frame_bbox") or [0, 0, 0, 0]

        matched_win: dict[str, Any] | None = None

        # 1. Exact frame title + PID match (handles multi-window apps accurately)
        if frame_title:
            for w in sway_windows:
                wname = str(w.get("name") or "").strip().lower()
                if wname and (wname == frame_title or frame_title in wname or wname in frame_title):
                    if not app_pid or w.get("pid") == app_pid or (
                        w.get("pid") in _pid_ancestry(int(app_pid))
                    ):
                        matched_win = w
                        break

        # 2. PID or PID ancestry match
        if matched_win is None and app_pid:
            ancestry = _pid_ancestry(int(app_pid))
            for anc_pid in ancestry:
                if anc_pid in pid_to_win:
                    matched_win = pid_to_win[anc_pid]
                    break

        # 3. Fallback app_id / title match
        if matched_win is None and (frame_title or app_name):
            for w in sway_windows:
                wapp = str(w.get("app_id") or w.get("window_class") or "").strip().lower()
                wname = str(w.get("name") or "").strip().lower()
                if (frame_title and wname and frame_title == wname) or (
                    app_name and wapp and app_name in wapp
                ):
                    matched_win = w
                    break

        if matched_win is not None:
            crect = matched_win.get("content_rect_screen") or matched_win.get("rect") or {}
            wx = int(crect.get("x", 0))
            wy = int(crect.get("y", 0))
            ww = int(crect.get("width", 0))
            wh = int(crect.get("height", 0))

            rfx = int(root_bbox[0]) if len(root_bbox) == 4 else 0
            rfy = int(root_bbox[1]) if len(root_bbox) == 4 else 0

            # Detect Wayland surface-local coords: root frame reported near (0, 0) while Sway
            # positioned window elsewhere on screen, and node isn't already shifted into [wx, wx+ww]
            needs_shift = False
            if (abs(wx - rfx) > 3 or abs(wy - rfy) > 3) and abs(rfx) <= 48 and abs(rfy) <= 64:
                nx, ny, nw, nh = int(bbox[0]), int(bbox[1]), int(bbox[2]), int(bbox[3])
                # If root frame itself is at (rfx, rfy) != (wx, wy), AT-SPI is definitely surface-relative
                if ww > 0 and wh > 0 and (nx < wx - 4 or ny < wy - 4 or (rfx == 0 and rfy == 0 and (wx > 0 or wy > 0))):
                    needs_shift = True

            if needs_shift:
                shift_x = wx - rfx
                shift_y = wy - rfy
                bbox = [int(bbox[0]) + shift_x, int(bbox[1]) + shift_y, int(bbox[2]), int(bbox[3])]
                node["wayland_offset_applied"] = [shift_x, shift_y]
            node["window_id"] = matched_win.get("id")

        node["bbox"] = bbox
        corrected.append(node)

    return corrected


class AtspiCollector:
    """Subprocess-isolated AT-SPI2 tree collector with a strict `1.5s` hard timeout."""

    def __init__(
        self,
        timeout_sec: float = 1.5,
        max_depth: int = 14,
        max_nodes: int = 250,
    ) -> None:
        self.timeout_sec = min(float(timeout_sec), 1.5)
        self.max_depth = min(int(max_depth), 14)
        self.max_nodes = min(int(max_nodes), 250)

    def _worker_env(self) -> dict[str, str]:
        env = dict(os.environ)
        env.setdefault("GTK_MODULES", "gail:atk-bridge")
        env.setdefault("QT_ACCESSIBILITY", "1")
        env.setdefault("QT_LINUX_ACCESSIBILITY_ALWAYS_ON", "1")
        env.setdefault("ACCESSIBILITY_ENABLED", "1")
        # Ensure PYTHONPATH includes our package `src/` root so `-m ghostdesk.sandbox.desktop.atspi` resolves
        pkg_src = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
        cur_pp = env.get("PYTHONPATH", "")
        if pkg_src not in cur_pp.split(os.pathsep):
            env["PYTHONPATH"] = f"{pkg_src}{os.pathsep}{cur_pp}".strip(os.pathsep)
        return env

    async def _run_isolated_worker(
        self,
        worker_args: list[str],
        timeout_sec: float,
    ) -> tuple[list[dict[str, Any]], bool]:
        """Spawn isolated worker, stream NDJSON lines, and enforce hard SIGKILL on timeout."""
        cmd = [sys.executable, "-m", "ghostdesk.sandbox.desktop.atspi", "--worker", *worker_args]
        records: list[dict[str, Any]] = []
        timed_out = False

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
                env=self._worker_env(),
            )
        except Exception as exc:
            logger.debug("Failed to spawn AT-SPI worker: %s", exc)
            return ([], False)

        async def _consume_lines() -> None:
            assert proc.stdout is not None
            while True:
                line = await proc.stdout.readline()
                if not line:
                    break
                try:
                    obj = json.loads(line.decode("utf-8", errors="replace"))
                    if isinstance(obj, dict) and obj.get("kind") == "node":
                        records.append(obj)
                except Exception:
                    continue
            await proc.wait()

        try:
            await asyncio.wait_for(_consume_lines(), timeout=timeout_sec)
        except asyncio.TimeoutError:
            timed_out = True
            logger.warning(
                "AT-SPI2 worker hit %.2fs hard timeout (frozen D-Bus window); killing worker cleanly (partial=%d)",
                timeout_sec,
                len(records),
            )
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            try:
                await asyncio.wait_for(proc.wait(), timeout=0.5)
            except Exception:
                pass
        except Exception as exc:
            logger.debug("AT-SPI2 worker error: %s", exc)
            try:
                proc.kill()
                await proc.wait()
            except Exception:
                pass

        return (records, timed_out)

    async def collect(
        self,
        sway_windows: list[dict[str, Any]] | None = None,
        exclude_chrome: bool = False,
        target_pid: int | None = None,
        screen_size: tuple[int, int] = (1920, 1080),
    ) -> tuple[list[UIElement], dict[str, Any]]:
        """Collect AT-SPI2 UIElements within strict `1.5s` budget and apply Wayland coord fix."""
        args = [
            "--max-depth",
            str(self.max_depth),
            "--max-nodes",
            str(self.max_nodes),
        ]
        if exclude_chrome:
            args.append("--exclude-chrome")
        if target_pid is not None:
            args.extend(["--target-pid", str(int(target_pid))])

        raw_nodes, timed_out = await self._run_isolated_worker(args, timeout_sec=self.timeout_sec)
        fixed_nodes = fix_wayland_offset(raw_nodes, sway_windows or [])

        sw, sh = int(screen_size[0]), int(screen_size[1])
        elements: list[UIElement] = []

        for item in fixed_nodes[: self.max_nodes]:
            bx, by, bw, bh = [int(v) for v in item["bbox"]]
            if bw <= 1 or bh <= 1:
                continue
            states = list(item.get("states") or [])
            if bx + bw <= 0 or by + bh <= 0 or bx >= sw or by >= sh:
                if "offscreen" not in states:
                    states.append("offscreen")

            cx = bx + bw // 2
            cy = by + bh // 2
            elements.append(
                UIElement(
                    ref="",
                    source=ElementSource.ATSPI.value,
                    role=str(item.get("role") or "widget"),
                    name=str(item.get("name") or ""),
                    value=item.get("value"),
                    states=states,
                    bbox_screen=[bx, by, bw, bh],
                    bbox_viewport=None,
                    center=[cx, cy],
                    confidence=1.0,
                    backend_handle={
                        "atspi_path": item.get("atspi_path"),
                        "app_pid": item.get("app_pid"),
                        "app_name": item.get("app_name"),
                        "frame_title": item.get("frame_title"),
                        "window_id": item.get("window_id"),
                    },
                )
            )

        meta = {
            "timed_out": timed_out,
            "raw_count": len(raw_nodes),
            "element_count": len(elements),
        }
        return (elements, meta)

    async def relocate_element(
        self,
        backend_handle: dict[str, Any],
        sway_windows: list[dict[str, Any]] | None = None,
    ) -> list[int] | None:
        """Re-query a single AT-SPI path (`0.75s` hard timeout) for pre-action drift check."""
        atspi_path = backend_handle.get("atspi_path")
        if not atspi_path:
            return None
        args = ["--lookup-path", json.dumps(atspi_path)]
        records, _ = await self._run_isolated_worker(args, timeout_sec=0.75)
        if not records:
            return None
        fixed = fix_wayland_offset(records, sway_windows or [])
        bbox = fixed[0].get("bbox")
        if isinstance(bbox, list) and len(bbox) == 4 and bbox[2] > 1 and bbox[3] > 1:
            return [int(v) for v in bbox]
        return None


def find_wine_binary() -> str | None:
    """Locate `wine64` or `wine` binary across standard PATH and Debian multiarch `/usr/lib/wine`."""
    for cand in (
        shutil.which("wine64"),
        "/usr/lib/wine/wine64",
        shutil.which("wine"),
        "/usr/lib/wine/wine",
    ):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


class DesktopAppLauncher:
    """Launches desktop GUI apps into Sway with AT-SPI2, Qt XWayland (`xcb`), and Wine bridges."""

    def __init__(self, sway: SwayController | None = None) -> None:
        self.sway = sway or SwayController()
        self.spawned_pids: list[int] = []
        self.spawned_wineprefixes: set[str] = set()

    @staticmethod
    def _detect_qt_binary(executable: str) -> bool:
        base = os.path.basename(executable).lower()
        for prefix in KNOWN_QT_APPS:
            if base == prefix or base.startswith(f"{prefix}-"):
                return True
        resolved = shutil.which(executable) if not os.path.isabs(executable) else executable
        if resolved and os.path.isfile(resolved):
            try:
                # Fast binary header/symbol scan (first 256 KB) for libQt5 / libQt6 linkage
                with open(resolved, "rb") as fh:
                    chunk = fh.read(262144)
                if b"libQt5" in chunk or b"libQt6" in chunk or b"Qt_5" in chunk or b"Qt_6" in chunk:
                    return True
            except Exception:
                pass
        return False

    def _detect_x11_display(self) -> str:
        resolved = self.sway.resolve_xwayland_display()
        if resolved:
            return resolved
        if os.environ.get("DISPLAY"):
            return os.environ["DISPLAY"]
        return ":0"

    def prepare_launch_spec(
        self,
        command: str | None = None,
        argv: list[str] | None = None,
        app_type: str = "auto",
        extra_env: dict[str, str] | None = None,
    ) -> tuple[list[str], dict[str, str], str]:
        """Build final `(cmd_argv, env, resolved_app_type)` applying Pitfall 3 rules."""
        if argv:
            cmd_list = [str(a) for a in argv if str(a)]
        elif command:
            cmd_list = shlex.split(command)
        else:
            raise ValueError("Either command or argv must be provided")

        if not cmd_list:
            raise ValueError("Empty application command")

        exe = cmd_list[0]
        exe_low = exe.lower()
        mode = (app_type or "auto").lower().strip()

        if mode == "auto":
            if exe_low.endswith((".exe", ".msi")):
                mode = "wine"
            elif self._detect_qt_binary(exe):
                mode = "qt"
            else:
                mode = "wayland"

        env = dict(os.environ)
        xdg = env.setdefault("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
        wdisp = self.sway.resolve_wayland_display()
        if wdisp:
            env["WAYLAND_DISPLAY"] = wdisp
        swaysock = self.sway.resolve_swaysock()
        if swaysock:
            env["SWAYSOCK"] = swaysock
        env["DISPLAY"] = self._detect_x11_display()
        if not env.get("DBUS_SESSION_BUS_ADDRESS") and os.path.exists(os.path.join(xdg, "bus")):
            env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={os.path.join(xdg, 'bus')}"

        # Universal AT-SPI2 accessibility bridge variables
        env["GTK_MODULES"] = "gail:atk-bridge"
        env["QT_ACCESSIBILITY"] = "1"
        env["QT_LINUX_ACCESSIBILITY_ALWAYS_ON"] = "1"
        env["ACCESSIBILITY_ENABLED"] = "1"
        env["GNOME_ACCESSIBILITY"] = "1"

        if mode == "qt":
            # Route Qt through XWayland so Qt's AT-SPI2 D-Bus bridge exposes complete trees
            env["QT_QPA_PLATFORM"] = "xcb"
        elif mode == "xwayland":
            env["GDK_BACKEND"] = "x11"
            env["QT_QPA_PLATFORM"] = "xcb"
            env["SDL_VIDEODRIVER"] = "x11"
            env["ELECTRON_OZONE_PLATFORM_HINT"] = "x11"
            if not any(a.startswith("--ozone-platform") for a in cmd_list):
                # Append --ozone-platform=x11 for Electron / Chromium apps when explicitly requested
                base_name = os.path.basename(exe_low)
                if any(k in base_name for k in ("electron", "code", "slack", "discord", "obsidian", "chrome", "chromium")):
                    cmd_list.append("--ozone-platform=x11")
        elif mode == "wine":
            wine_bin = find_wine_binary() or "wine64"
            if os.path.basename(exe_low) in ("wine", "wine64") and not os.path.isabs(exe):
                cmd_list[0] = wine_bin
            elif os.path.basename(exe_low) not in ("wine", "wine64"):
                cmd_list = [wine_bin, *cmd_list]
            if os.path.isdir("/usr/lib/wine"):
                cur_path = env.get("PATH", "/usr/bin:/bin")
                if "/usr/lib/wine" not in cur_path.split(os.pathsep):
                    env["PATH"] = f"/usr/lib/wine{os.pathsep}{cur_path}"
            env.setdefault("WINEDLLOVERRIDES", "mscoree,mshtml=;winemenubuilder.exe=d")
            env.setdefault("WINEDEBUG", "-all")

        if extra_env:
            for k, v in extra_env.items():
                env[str(k)] = str(v)

        return (cmd_list, env, mode)

    async def launch(
        self,
        command: str | None = None,
        argv: list[str] | None = None,
        app_type: str = "auto",
        cwd: str | None = None,
        env: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        cmd_list, proc_env, resolved_mode = self.prepare_launch_spec(
            command=command, argv=argv, app_type=app_type, extra_env=env
        )
        ws_fallback = os.environ.get("GHOSTDESK_WORKSPACE_DIR") or os.getcwd()
        if not cwd:
            work_dir = "/workspace" if os.path.isdir("/workspace") else ws_fallback
        elif cwd == "/workspace" and not os.path.isdir("/workspace"):
            work_dir = ws_fallback
        elif cwd.startswith("/workspace/") and not os.path.isdir("/workspace"):
            work_dir = os.path.join(ws_fallback, cwd[len("/workspace/") :])
        else:
            work_dir = cwd
        os.makedirs(work_dir, exist_ok=True)

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd_list,
                cwd=work_dir,
                env=proc_env,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
                start_new_session=True,
            )
        except PermissionError as exc:
            if cmd_list and cmd_list[0].endswith(".sh") and os.path.isfile(cmd_list[0]):
                cmd_list = ["/bin/sh", *cmd_list]
                try:
                    proc = await asyncio.create_subprocess_exec(
                        *cmd_list,
                        cwd=work_dir,
                        env=proc_env,
                        stdout=asyncio.subprocess.DEVNULL,
                        stderr=asyncio.subprocess.DEVNULL,
                        start_new_session=True,
                    )
                except OSError as exc2:
                    return {"ok": False, "error": f"Permission denied launching {cmd_list}: {exc2} (check if filesystem is mounted noexec, e.g. /dev/shm)"}
            else:
                return {"ok": False, "error": f"Permission denied launching {cmd_list[0]}: {exc} (note: /dev/shm is mounted noexec; place binaries under /tmp or workspace)"}
        except OSError as exc:
            return {"ok": False, "error": f"Failed to launch {cmd_list}: {exc}"}
        self.spawned_pids.append(proc.pid)
        if resolved_mode == "wine" and proc_env.get("WINEPREFIX"):
            self.spawned_wineprefixes.add(proc_env["WINEPREFIX"])
        await asyncio.sleep(0.15)
        return {
            "ok": True,
            "pid": proc.pid,
            "argv": cmd_list,
            "app_type": resolved_mode,
            "display": proc_env.get("DISPLAY"),
            "qt_qpa_platform": proc_env.get("QT_QPA_PLATFORM"),
        }

    async def cleanup_all(self) -> None:
        """Cleanly shut down any spawned Wine prefixes (`wineserver -k`) and desktop app process groups."""
        import signal as _signal

        wineserver_bin = (
            shutil.which("wineserver")
            or ("/usr/lib/wine/wineserver" if os.path.isfile("/usr/lib/wine/wineserver") else None)
            or ("/usr/lib/wine/wineserver64" if os.path.isfile("/usr/lib/wine/wineserver64") else None)
        )
        if wineserver_bin and self.spawned_wineprefixes:
            for wp in list(self.spawned_wineprefixes):
                try:
                    p = await asyncio.create_subprocess_exec(
                        wineserver_bin,
                        "-k",
                        env={**os.environ, "WINEPREFIX": wp},
                        stdout=asyncio.subprocess.DEVNULL,
                        stderr=asyncio.subprocess.DEVNULL,
                    )
                    await asyncio.wait_for(p.wait(), timeout=2.5)
                except Exception:
                    pass
            self.spawned_wineprefixes.clear()

        for pid in reversed(self.spawned_pids):
            if pid <= 1:
                continue
            try:
                os.killpg(pid, _signal.SIGTERM)
            except OSError:
                try:
                    os.kill(pid, _signal.SIGTERM)
                except OSError:
                    pass
        await asyncio.sleep(0.15)
        for pid in reversed(self.spawned_pids):
            if pid <= 1:
                continue
            try:
                os.killpg(pid, _signal.SIGKILL)
            except OSError:
                try:
                    os.kill(pid, _signal.SIGKILL)
                except OSError:
                    pass
        self.spawned_pids.clear()


# ---------------------------------------------------------------------------
# Isolated Subprocess Worker Entrypoint (`python3 -m ghostdesk.sandbox.desktop.atspi --worker`)
# ---------------------------------------------------------------------------


def _extract_node_record(
    acc: Any,
    Atspi: Any,
    app_name: str,
    app_pid: int | None,
    frame_title: str,
    frame_bbox: list[int],
    path: list[int],
) -> tuple[dict[str, Any] | None, bool]:
    """Inspect a single `Atspi.Accessible` node inside the isolated worker process.

    Returns `(node_record_or_None, should_traverse_children)`.
    """
    try:
        state_set = acc.get_state_set()
        states_ok_visible = state_set.contains(Atspi.StateType.VISIBLE)
        states_ok_showing = state_set.contains(Atspi.StateType.SHOWING)
    except Exception:
        return (None, False)

    try:
        raw_role = (acc.get_role_name() or "").strip().lower()
    except Exception:
        raw_role = ""

    # Containers like application/frame/panel may wrap showing children; prune invisible subtrees
    if not (states_ok_visible and states_ok_showing):
        if raw_role in ("application", "frame", "window", "dialog", "file chooser", "alert"):
            return (None, True)
        return (None, False)

    norm_role = ROLE_NORMALIZATION.get(raw_role, raw_role or "widget")

    bbox = [0, 0, 0, 0]
    try:
        comp = acc.get_component_iface()
        if comp is not None:
            rect = comp.get_extents(Atspi.CoordType.SCREEN)
            bbox = [int(rect.x), int(rect.y), int(rect.width), int(rect.height)]
    except Exception:
        pass

    try:
        name = (acc.get_name() or "").strip()
    except Exception:
        name = ""

    val_str: str | None = None
    if norm_role in ("textbox", "combobox", "text_block", "heading", "slider"):
        try:
            txt_iface = acc.get_text_iface()
            if txt_iface is not None:
                ccount = txt_iface.get_character_count()
                if ccount > 0:
                    extracted = txt_iface.get_text(0, min(ccount, 200)).strip()
                    if norm_role in ("text_block", "heading") and not name:
                        name = extracted
                    elif extracted:
                        val_str = extracted
        except Exception:
            pass

    if val_str is None and norm_role == "slider":
        try:
            v_iface = acc.get_value_iface()
            if v_iface is not None:
                val_str = str(round(float(v_iface.get_current_value()), 3))
        except Exception:
            pass

    is_interactive = norm_role in INTERACTIVE_ROLES
    try:
        act_iface = acc.get_action_iface()
        if act_iface is not None and act_iface.get_n_actions() > 0:
            is_interactive = True
            if norm_role not in INTERACTIVE_ROLES and norm_role == "widget":
                norm_role = "button"
    except Exception:
        pass

    has_meaningful_text = bool(name) and norm_role in ("text_block", "heading", "dialog", "window")
    if not (is_interactive or has_meaningful_text):
        return (None, True)

    if bbox[2] <= 1 or bbox[3] <= 1:
        return (None, True)

    states: list[str] = []
    try:
        if state_set.contains(Atspi.StateType.FOCUSED):
            states.append("focused")
        if not state_set.contains(Atspi.StateType.ENABLED) or not state_set.contains(
            Atspi.StateType.SENSITIVE
        ):
            states.append("disabled")
        if state_set.contains(Atspi.StateType.CHECKED) or state_set.contains(Atspi.StateType.SELECTED):
            states.append("checked")
        if state_set.contains(Atspi.StateType.EXPANDED):
            states.append("expanded")
    except Exception:
        pass

    rec = {
        "kind": "node",
        "role": norm_role,
        "raw_role": raw_role,
        "name": name[:160],
        "value": val_str[:160] if val_str else None,
        "states": states,
        "bbox": bbox,
        "app_name": app_name,
        "app_pid": app_pid,
        "frame_title": frame_title,
        "frame_bbox": frame_bbox,
        "atspi_path": path,
    }
    return (rec, True)


def _worker_main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker", action="store_true")
    parser.add_argument("--max-depth", type=int, default=14)
    parser.add_argument("--max-nodes", type=int, default=250)
    parser.add_argument("--exclude-chrome", action="store_true")
    parser.add_argument("--target-pid", type=int, default=None)
    parser.add_argument("--lookup-path", type=str, default=None)
    ns = parser.parse_args(argv)

    try:
        import gi

        gi.require_version("Atspi", "2.0")
        from gi.repository import Atspi
    except Exception:
        return 0

    try:
        desktop = Atspi.get_desktop(0)
        if desktop is None:
            return 0
    except Exception:
        return 0

    # Fast single-node lookup mode for pre-action drift check
    if ns.lookup_path:
        try:
            target_path = [int(x) for x in json.loads(ns.lookup_path)]
            cur = desktop
            app_name = ""
            app_pid = None
            frame_title = ""
            frame_bbox = [0, 0, 0, 0]
            for depth_idx, child_idx in enumerate(target_path):
                cur = cur.get_child_at_index(child_idx)
                if cur is None:
                    return 0
                if depth_idx == 0:
                    app_name = cur.get_name() or ""
                    try:
                        app_pid = int(cur.get_process_id())
                    except Exception:
                        app_pid = None
                elif depth_idx == 1:
                    frame_title = cur.get_name() or ""
                    try:
                        c_if = cur.get_component_iface()
                        if c_if is not None:
                            r = c_if.get_extents(Atspi.CoordType.SCREEN)
                            frame_bbox = [int(r.x), int(r.y), int(r.width), int(r.height)]
                    except Exception:
                        pass
            rec, _ = _extract_node_record(
                cur, Atspi, app_name, app_pid, frame_title, frame_bbox, target_path
            )
            if rec is not None:
                sys.stdout.write(json.dumps(rec, ensure_ascii=False) + "\n")
                sys.stdout.flush()
        except Exception:
            pass
        return 0

    emitted = 0
    max_depth = min(max(1, ns.max_depth), 14)
    max_nodes = min(max(1, ns.max_nodes), 250)

    try:
        app_count = desktop.get_child_count()
    except Exception:
        return 0

    for app_idx in range(app_count):
        if emitted >= max_nodes:
            break
        try:
            app = desktop.get_child_at_index(app_idx)
            if app is None:
                continue
            app_name = (app.get_name() or "").strip()
            try:
                pid_val = int(app.get_process_id())
                app_pid = pid_val if pid_val > 0 else None
            except Exception:
                app_pid = None

            if ns.target_pid is not None and app_pid is not None and app_pid != ns.target_pid:
                if ns.target_pid not in _pid_ancestry(app_pid):
                    continue

            low_app = app_name.lower()
            if ns.exclude_chrome and any(k in low_app for k in ("chrome", "chromium")):
                # Still inspect native file-chooser dialogs if any, otherwise skip browser web tree
                pass

            frame_count = min(app.get_child_count(), 32)
        except Exception:
            continue

        for f_idx in range(frame_count):
            if emitted >= max_nodes:
                break
            try:
                frame = app.get_child_at_index(f_idx)
                if frame is None:
                    continue
                frame_title = (frame.get_name() or "").strip()
                frame_role = (frame.get_role_name() or "").strip().lower()
                if ns.exclude_chrome and any(k in low_app for k in ("chrome", "chromium")):
                    if frame_role not in ("file chooser", "dialog", "alert"):
                        continue

                frame_bbox = [0, 0, 0, 0]
                try:
                    fc = frame.get_component_iface()
                    if fc is not None:
                        fr = fc.get_extents(Atspi.CoordType.SCREEN)
                        frame_bbox = [int(fr.x), int(fr.y), int(fr.width), int(fr.height)]
                except Exception:
                    pass
            except Exception:
                continue

            # Iterative DFS bounded by max_depth and max_nodes
            stack: list[tuple[Any, int, list[int]]] = [(frame, 1, [app_idx, f_idx])]
            while stack and emitted < max_nodes:
                node, depth, path = stack.pop()
                rec, go_deeper = _extract_node_record(
                    node, Atspi, app_name, app_pid, frame_title, frame_bbox, path
                )
                if rec is not None:
                    sys.stdout.write(json.dumps(rec, ensure_ascii=False) + "\n")
                    sys.stdout.flush()
                    emitted += 1
                    if emitted >= max_nodes:
                        break

                if go_deeper and depth < max_depth:
                    try:
                        c_cnt = min(node.get_child_count(), 96)
                    except Exception:
                        c_cnt = 0
                    for c_idx in range(c_cnt - 1, -1, -1):
                        try:
                            ch = node.get_child_at_index(c_idx)
                            if ch is not None:
                                stack.append((ch, depth + 1, [*path, c_idx]))
                        except Exception:
                            continue

    return 0


if __name__ == "__main__":
    raise SystemExit(_worker_main(sys.argv[1:]))
