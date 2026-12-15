"""Sway Wayland compositor IPC controller (`swaymsg`) and `grim` native screenshot capture."""

from __future__ import annotations

import asyncio
import glob
import io
import json
import logging
import os
import re
import shutil
import socket
import struct
from typing import Any

from PIL import Image

logger = logging.getLogger(__name__)

PRESET_RESOLUTIONS = frozenset(
    {"1280x720", "1366x768", "1440x900", "1600x900", "1920x1080", "2560x1440"}
)
RESOLUTION_RE = re.compile(r"^(\d{3,4})x(\d{3,4})$")
SWAY_SOCK_PID_RE = re.compile(r"sway-ipc\.\d+\.(\d+)\.sock$")


def _escape_sway_criteria_value(value: str, field: str) -> str:
    """Escape a value for a double-quoted Sway criteria string.

    Backslashes must be escaped *before* quotes: with the reverse order
    an input backslash would consume the quote escape we add (``\\``
    parses back to a single backslash, leaving the following quote to
    close the string early and turning the rest into a second command).
    Newlines are rejected outright — they cannot be represented safely
    in the one-line IPC command and would split it into a second command.
    """
    if "\n" in value or "\r" in value:
        raise ValueError(f"Invalid {field}: newline not allowed in Sway criteria")
    return value.replace("\\", "\\\\").replace('"', '\\"')


def parse_png_dimensions(png_bytes: bytes) -> tuple[int, int]:
    """Fast O(1) PNG IHDR dimension parser with Pillow fallback."""
    if len(png_bytes) >= 24 and png_bytes[:8] == b"\x89PNG\r\n\x1a\n" and png_bytes[12:16] == b"IHDR":
        w, h = struct.unpack(">II", png_bytes[16:24])
        return (int(w), int(h))
    with Image.open(io.BytesIO(png_bytes)) as im:
        return im.size


def compute_content_rect_screen(
    rect: dict[str, int],
    window_rect: dict[str, int],
) -> dict[str, int]:
    """Resolve global physical screen coordinates of a Sway container's inner client surface.

    In Sway/i3 IPC `get_tree`, `rect` is global screen `{x, y, width, height}` of the container
    body, while `window_rect` is `{x, y, width, height}` relative to `rect` (or occasionally global
    in synthetic mocks). Handles both without ambiguity.
    """
    rx = int(rect.get("x", 0))
    ry = int(rect.get("y", 0))
    rw = int(rect.get("width", 0))
    rh = int(rect.get("height", 0))

    wx = int(window_rect.get("x", 0))
    wy = int(window_rect.get("y", 0))
    ww = int(window_rect.get("width", 0))
    wh = int(window_rect.get("height", 0))

    if ww <= 0 or wh <= 0:
        return {"x": rx, "y": ry, "width": rw, "height": rh}

    # Standard Sway IPC: window_rect.(x, y) is local offset inside rect
    if 0 <= wx <= max(0, rw - ww + 4) and 0 <= wy <= max(0, rh - wh + 4):
        return {"x": rx + wx, "y": ry + wy, "width": ww, "height": wh}

    return {"x": wx, "y": wy, "width": ww, "height": wh}


class SwayController:
    """Async controller for Sway IPC window tree, window management, and `grim` screenshots."""

    def __init__(
        self,
        default_output: str = "HEADLESS-1",
        child_tracker: Any = None,
    ) -> None:
        self.default_output = default_output
        self._cached_screen_size: tuple[int, int] = (1920, 1080)
        # In-flight one-shot child registry: an optional daemon-injected
        # tracker (shared with the input client) plus this controller's
        # own pid set. Spawn points register on spawn and unregister once
        # reaped so the daemon subreaper never steals swaymsg/grim exits.
        self.child_tracker = child_tracker
        self._inflight_child_pids: set[int] = set()

    def _tracker_call(self, verb: str, proc: Any, pid: int | None) -> None:
        tracker = getattr(self, "child_tracker", None)
        if tracker is None:
            return
        if verb == "register":
            names = ("register_proc", "register", "track")
        else:
            names = ("unregister_proc", "unregister", "untrack")
        for name in names:
            fn = getattr(tracker, name, None)
            if callable(fn):
                fn(proc)
                return
        # Set-like tracker fallback.
        try:
            if verb == "register" and pid is not None:
                tracker.add(pid)  # type: ignore[attr-defined]
            elif verb == "unregister" and pid is not None:
                tracker.discard(pid)  # type: ignore[attr-defined]
        except Exception:
            pass

    def _track_child_proc(self, proc: Any) -> None:
        pid = getattr(proc, "pid", None)
        try:
            pid_int = int(pid) if pid is not None else None
        except (TypeError, ValueError):
            pid_int = None
        if pid_int is not None:
            inflight = getattr(self, "_inflight_child_pids", None)
            if not isinstance(inflight, set):
                inflight = set()
                self._inflight_child_pids = inflight
            inflight.add(pid_int)
        self._tracker_call("register", proc, pid_int)

    def _untrack_child_proc(self, proc: Any) -> None:
        pid = getattr(proc, "pid", None)
        try:
            pid_int = int(pid) if pid is not None else None
        except (TypeError, ValueError):
            pid_int = None
        if pid_int is not None:
            inflight = getattr(self, "_inflight_child_pids", None)
            if isinstance(inflight, set):
                inflight.discard(pid_int)
        self._tracker_call("unregister", proc, pid_int)

    def tracked_child_pids(self) -> set[int]:
        """Pids of this controller's in-flight one-shot children (reaper guard)."""
        tracked = set(getattr(self, "_inflight_child_pids", set()) or set())
        tracker = getattr(self, "child_tracker", None)
        pids_fn = getattr(tracker, "pids", None)
        if callable(pids_fn):
            try:
                tracked |= {int(v) for v in pids_fn()}
            except Exception:
                pass
        elif isinstance(tracker, (set, frozenset, list, tuple)):
            try:
                tracked |= {int(v) for v in tracker}
            except (TypeError, ValueError):
                pass
        return tracked

    @staticmethod
    def resolve_swaysock() -> str | None:
        env_sock = os.environ.get("SWAYSOCK")
        if env_sock and os.path.exists(env_sock):
            return env_sock
        xdg = os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
        candidates = sorted(glob.glob(os.path.join(xdg, "sway-ipc.*.sock")), key=os.path.getmtime, reverse=True)
        if candidates:
            return candidates[0]
        return env_sock

    @staticmethod
    def resolve_wayland_display() -> str | None:
        env_disp = os.environ.get("WAYLAND_DISPLAY")
        xdg = os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
        if env_disp and os.path.exists(os.path.join(xdg, env_disp)):
            return env_disp
        for name in ("wayland-1", "wayland-0"):
            if os.path.exists(os.path.join(xdg, name)):
                return name
        return env_disp

    @classmethod
    def resolve_xwayland_display(cls) -> str | None:
        """Resolve the exact live XWayland `:N` display owned by the active Sway compositor."""
        swaysock = cls.resolve_swaysock() or ""
        m = SWAY_SOCK_PID_RE.search(swaysock)
        if m and os.path.isdir("/proc"):
            sway_pid = int(m.group(1))
            fd_dir = f"/proc/{sway_pid}/fd"
            if os.path.isdir(fd_dir):
                inodes: set[str] = set()
                try:
                    for name in os.listdir(fd_dir):
                        try:
                            target = os.readlink(os.path.join(fd_dir, name))
                            if target.startswith("socket:[") and target.endswith("]"):
                                inodes.add(target[8:-1])
                        except OSError:
                            continue
                except OSError:
                    pass
                if inodes and os.path.isfile("/proc/net/unix"):
                    try:
                        with open("/proc/net/unix", "r", encoding="utf-8", errors="ignore") as fh:
                            for line in fh:
                                parts = line.split()
                                if (
                                    len(parts) >= 8
                                    and parts[6] in inodes
                                    and parts[7].startswith("/tmp/.X11-unix/X")
                                ):
                                    num = parts[7][len("/tmp/.X11-unix/X") :]
                                    if num.isdigit():
                                        return f":{num}"
                    except OSError:
                        pass

            # Once XWayland has launched, Xwayland (not sway) holds /tmp/.X11-unix/X<N>;
            # match Xwayland :<N> process sharing this Sway instance's XDG_RUNTIME_DIR.
            sway_xdg = os.path.dirname(os.path.abspath(swaysock))
            try:
                for p_entry in os.listdir("/proc"):
                    if not p_entry.isdigit():
                        continue
                    try:
                        with open(f"/proc/{p_entry}/comm", "r", encoding="utf-8", errors="ignore") as cf:
                            if "xwayland" not in cf.read().strip().lower():
                                continue
                        with open(f"/proc/{p_entry}/environ", "rb") as ef:
                            env_raw = ef.read().decode("utf-8", errors="ignore")
                        if f"XDG_RUNTIME_DIR={sway_xdg}" not in env_raw:
                            continue
                        with open(f"/proc/{p_entry}/cmdline", "rb") as af:
                            args = [a.decode("utf-8", errors="ignore") for a in af.read().split(b"\x00") if a]
                        for tok in args[1:4]:
                            if tok.startswith(":") and tok[1:].isdigit():
                                return tok
                    except OSError:
                        continue
            except OSError:
                pass

        # Fallback: verify live AF_UNIX listening socket (skipping stale dead X0 sockets!)
        env_disp = os.environ.get("DISPLAY", "").strip()
        candidates: list[str] = []
        if env_disp.startswith(":") and env_disp[1:].split(".")[0].isdigit():
            candidates.append(env_disp.split(".")[0][1:])
        if os.path.isdir("/tmp/.X11-unix"):
            try:
                xs = [
                    s[1:]
                    for s in os.listdir("/tmp/.X11-unix")
                    if s.startswith("X") and s[1:].isdigit()
                ]
                for num in sorted(xs, key=int, reverse=True):
                    if num not in candidates:
                        candidates.append(num)
            except OSError:
                pass

        for num in candidates:
            sock_path = f"/tmp/.X11-unix/X{num}"
            if not os.path.exists(sock_path):
                continue
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(0.15)
            try:
                s.connect(sock_path)
                return f":{num}"
            except OSError:
                continue
            finally:
                try:
                    s.close()
                except OSError:
                    pass

        return env_disp or None

    def _build_env(self) -> dict[str, str]:
        env = dict(os.environ)
        xdg = env.setdefault("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
        sock = self.resolve_swaysock()
        if sock:
            env["SWAYSOCK"] = sock
        wdisp = self.resolve_wayland_display()
        if wdisp:
            env["WAYLAND_DISPLAY"] = wdisp
        env.setdefault("XDG_SESSION_TYPE", "wayland")
        _ = xdg
        return env

    @staticmethod
    async def _reap_after_cancel(proc: Any) -> None:
        """Cancellation回收 (与 atspi `_reap_after_cancel` 同口径): kill + await wait.

       best-effort: kill失败/已退出均吞错, wait把子进程真回收掉不留孤儿/僵尸;
        调用方须以 `asyncio.shield(...)` 包裹后原样 re-raise CancelledError。
        """
        if proc is None:
            return
        try:
            if getattr(proc, "returncode", None) is None:
                proc.kill()
        except Exception:
            pass
        try:
            await proc.wait()
        except Exception:
            pass

    async def _run_swaymsg(self, args: list[str], timeout: float = 6.0) -> tuple[int, str, str]:
        swaymsg_bin = shutil.which("swaymsg")
        if not swaymsg_bin:
            return (127, "", "swaymsg binary not found")
        cmd = [swaymsg_bin]
        sock = self.resolve_swaysock()
        if sock:
            cmd.extend(["-s", sock])
        cmd.extend(args)
        for attempt in range(2):
            proc = None
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env=self._build_env(),
                )
                self._track_child_proc(proc)
                out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
                return (
                    proc.returncode or 0,
                    out_b.decode("utf-8", errors="replace"),
                    err_b.decode("utf-8", errors="replace"),
                )
            except asyncio.CancelledError:
                await asyncio.shield(self._reap_after_cancel(proc))
                raise
            except asyncio.TimeoutError:
                try:
                    proc.kill()
                    await proc.wait()
                except Exception:
                    pass
                if attempt == 0:
                    await asyncio.sleep(0.05)
                    continue
                return (124, "", "swaymsg timed out")
            except Exception as exc:
                return (1, "", str(exc))
            finally:
                self._untrack_child_proc(proc)
        return (124, "", "swaymsg timed out")

    async def get_outputs(self) -> list[dict[str, Any]]:
        rc, out, _ = await self._run_swaymsg(["-t", "get_outputs", "-r"])
        if rc != 0 or not out.strip():
            return []
        try:
            data = json.loads(out)
            return data if isinstance(data, list) else []
        except Exception:
            return []

    async def get_screen_size(self) -> tuple[int, int]:
        outputs = await self.get_outputs()
        for item in outputs:
            if not item.get("active", True):
                continue
            rect = item.get("rect") or {}
            mode = item.get("current_mode") or {}
            w = int(rect.get("width") or mode.get("width") or 0)
            h = int(rect.get("height") or mode.get("height") or 0)
            if w > 0 and h > 0:
                self._cached_screen_size = (w, h)
                if item.get("name"):
                    self.default_output = str(item["name"])
                return (w, h)
        return self._cached_screen_size

    @staticmethod
    def extract_windows_from_tree(tree: dict[str, Any]) -> list[dict[str, Any]]:
        """Extract all leaf application windows from a `swaymsg -t get_tree` JSON object."""
        windows: list[dict[str, Any]] = []

        def walk(
            node: dict[str, Any],
            output_name: str = "",
            workspace_name: str = "",
            in_floating: bool = False,
        ) -> None:
            ntype = str(node.get("type") or "")
            name = str(node.get("name") or "")
            if ntype == "output":
                output_name = name
            elif ntype == "workspace":
                workspace_name = name

            children = node.get("nodes") or []
            floating_children = node.get("floating_nodes") or []

            is_leaf_window = (
                ntype in ("con", "floating_con")
                and not children
                and (
                    node.get("pid") is not None
                    or node.get("app_id") is not None
                    or node.get("window") is not None
                    or node.get("window_properties") is not None
                )
            )

            if is_leaf_window:
                win_props = node.get("window_properties") or {}
                rect = node.get("rect") or {"x": 0, "y": 0, "width": 0, "height": 0}
                win_rect = node.get("window_rect") or {"x": 0, "y": 0, "width": 0, "height": 0}
                deco_rect = node.get("deco_rect") or {"x": 0, "y": 0, "width": 0, "height": 0}
                floating_state = str(node.get("floating") or "")
                is_floating = (
                    in_floating
                    or ntype == "floating_con"
                    or floating_state in ("user_on", "auto_on")
                )
                is_scratch = workspace_name == "__i3_scratch"
                content_rect = compute_content_rect_screen(rect, win_rect)

                windows.append(
                    {
                        "id": int(node.get("id", 0)),
                        "pid": int(node["pid"]) if node.get("pid") is not None else None,
                        "app_id": node.get("app_id"),
                        "window_class": win_props.get("class"),
                        "window_properties": win_props,
                        "name": name,
                        "focused": bool(node.get("focused", False)),
                        "visible": bool(node.get("visible", not is_scratch)) and not is_scratch,
                        "floating": is_floating,
                        "fullscreen_mode": int(node.get("fullscreen_mode", 0)),
                        "rect": {
                            "x": int(rect.get("x", 0)),
                            "y": int(rect.get("y", 0)),
                            "width": int(rect.get("width", 0)),
                            "height": int(rect.get("height", 0)),
                        },
                        "window_rect": {
                            "x": int(win_rect.get("x", 0)),
                            "y": int(win_rect.get("y", 0)),
                            "width": int(win_rect.get("width", 0)),
                            "height": int(win_rect.get("height", 0)),
                        },
                        "deco_rect": {
                            "x": int(deco_rect.get("x", 0)),
                            "y": int(deco_rect.get("y", 0)),
                            "width": int(deco_rect.get("width", 0)),
                            "height": int(deco_rect.get("height", 0)),
                        },
                        "content_rect_screen": content_rect,
                        "workspace": workspace_name,
                        "output": output_name,
                    }
                )

            for child in children:
                if isinstance(child, dict):
                    walk(child, output_name, workspace_name, in_floating=in_floating)
            for fchild in floating_children:
                if isinstance(fchild, dict):
                    walk(fchild, output_name, workspace_name, in_floating=True)

        if isinstance(tree, dict):
            walk(tree)
        return windows

    async def list_windows(self) -> list[dict[str, Any]]:
        rc, out, _ = await self._run_swaymsg(["-t", "get_tree", "-r"])
        if rc != 0 or not out.strip():
            return []
        try:
            tree = json.loads(out)
        except Exception:
            return []
        return self.extract_windows_from_tree(tree)

    async def get_active_window(self) -> dict[str, Any] | None:
        wins = await self.list_windows()
        for w in wins:
            if w.get("focused"):
                return w
        for w in wins:
            if w.get("visible"):
                return w
        return wins[0] if wins else None

    async def find_chrome_window(self, chrome_pid: int | None = None) -> dict[str, Any] | None:
        """Locate the primary Google Chrome / Chromium browser window in Sway (excluding floating file dialogs)."""
        wins = await self.list_windows()
        chrome_tokens = ("google-chrome", "chromium", "chrome")

        def _is_main_chrome(w: dict[str, Any]) -> bool:
            if w.get("floating") and any(
                t in str(w.get("name") or "").lower()
                for t in ("open file", "save file", "save as", "choose file", "打开文件", "保存文件", "选择文件")
            ):
                return False
            app_str = f"{w.get('app_id') or ''} {w.get('window_class') or ''}".lower()
            return bool(
                (chrome_pid and w.get("pid") == chrome_pid)
                or any(tok in app_str for tok in chrome_tokens)
            )

        # 1. Focused non-dialog Chrome window first
        for w in wins:
            if w.get("focused") and _is_main_chrome(w):
                return w

        # 2. Match by exact PID (preferring tiled main browser window)
        if chrome_pid:
            for w in wins:
                if w.get("pid") == chrome_pid and w.get("visible") and _is_main_chrome(w):
                    return w

        # 3. Match any visible main Chrome window
        for w in wins:
            if w.get("visible") and _is_main_chrome(w):
                return w

        return None

    async def _resolve_target_con_id(
        self,
        window_id: int | str | None = None,
        pid: int | None = None,
        app_id: str | None = None,
        title: str | None = None,
    ) -> int | None:
        if window_id is not None:
            try:
                return int(window_id)
            except (TypeError, ValueError):
                pass

        wins = await self.list_windows()
        for w in wins:
            if pid is not None and w.get("pid") == int(pid):
                return int(w["id"])
            if app_id:
                cand_app = str(w.get("app_id") or w.get("window_class") or "")
                if app_id.lower() in cand_app.lower():
                    return int(w["id"])
            if title:
                cand_name = str(w.get("name") or "")
                if title.lower() in cand_name.lower():
                    return int(w["id"])
        return None

    async def control_window(
        self,
        window_id: int | str | None = None,
        pid: int | None = None,
        app_id: str | None = None,
        title: str | None = None,
        action: str = "focus",
        resolution: str | None = None,
    ) -> dict[str, Any]:
        """Execute window management or output resolution command via `swaymsg`."""
        act = action.lower().strip()
        if act == "resolution":
            res_str = (resolution or "1920x1080").strip().lower()
            m = RESOLUTION_RE.match(res_str)
            if not m:
                raise ValueError(f"Invalid resolution format: {res_str!r} (expected WxH, e.g. 1920x1080)")
            w, h = int(m.group(1)), int(m.group(2))
            if not (640 <= w <= 3840 and 480 <= h <= 2160):
                raise ValueError(f"Resolution out of bounds: {w}x{h}")

            # Refresh default_output name if Sway is running
            await self.get_screen_size()
            rc, out, err = await self._run_swaymsg(
                ["output", self.default_output, "resolution", f"{w}x{h}"]
            )
            if rc == 0:
                self._cached_screen_size = (w, h)
            return {
                "ok": rc == 0,
                "action": "resolution",
                "output": self.default_output,
                "screen_size": [w, h],
                "presets": sorted(PRESET_RESOLUTIONS),
                "error": err.strip() if rc != 0 else "",
            }

        # Reject newlines in criteria-bound fields before any matching or
        # command construction, so no criteria/command string is ever
        # built from them. ValueError matches this function's other
        # validation (resolution/action), which the daemon maps to 400.
        for _field, _val in (("app_id", app_id), ("title", title)):
            if isinstance(_val, str) and ("\n" in _val or "\r" in _val):
                raise ValueError(f"Invalid {_field}: newline not allowed in Sway criteria")

        con_id = await self._resolve_target_con_id(
            window_id=window_id, pid=pid, app_id=app_id, title=title
        )
        if con_id is not None:
            criteria = f"[con_id={con_id}]"
        elif pid is not None:
            criteria = f"[pid={int(pid)}]"
        elif app_id:
            safe_app = _escape_sway_criteria_value(app_id, "app_id")
            criteria = f'[app_id="{safe_app}"]'
        elif title:
            safe_title = _escape_sway_criteria_value(title, "title")
            criteria = f'[title="{safe_title}"]'
        else:
            criteria = ""

        cmd_map = {
            "focus": "focus",
            "fullscreen": "focus; fullscreen toggle",
            "fullscreen_on": "focus; fullscreen enable",
            "fullscreen_off": "fullscreen disable",
            "floating": "floating enable; focus",
            "floating_toggle": "floating toggle",
            "tiled": "floating disable; focus",
            "close": "kill",
            "kill": "kill",
        }
        sway_cmd = cmd_map.get(act)
        if not sway_cmd:
            raise ValueError(f"Unsupported window action: {action!r}")

        full_cmd = f"{criteria} {sway_cmd}".strip() if criteria else sway_cmd
        rc, out, err = await self._run_swaymsg([full_cmd])
        return {
            "ok": rc == 0,
            "action": act,
            "con_id": con_id,
            "command": full_cmd,
            "error": err.strip() if rc != 0 else "",
        }

    async def capture_screenshot(
        self,
        region: list[int] | tuple[int, int, int, int] | None = None,
        allow_placeholder: bool = False,
    ) -> tuple[bytes, tuple[int, int]]:
        """Capture native lossless PNG screenshot via `grim` (full screen or `-g "x,y wxh"`)."""
        grim_bin = shutil.which("grim")
        if grim_bin:
            cmd = [grim_bin]
            if region is not None and len(region) == 4:
                rx, ry, rw, rh = (
                    max(0, int(region[0])),
                    max(0, int(region[1])),
                    max(1, int(region[2])),
                    max(1, int(region[3])),
                )
                cmd.extend(["-g", f"{rx},{ry} {rw}x{rh}"])
            cmd.extend(["-t", "png", "-"])

            for attempt in range(4):
                proc = None
                try:
                    proc = await asyncio.create_subprocess_exec(
                        *cmd,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                        env=self._build_env(),
                    )
                    self._track_child_proc(proc)
                    png_bytes, err_b = await asyncio.wait_for(proc.communicate(), timeout=8.0)
                    if proc.returncode == 0 and png_bytes.startswith(b"\x89PNG"):
                        dims = parse_png_dimensions(png_bytes)
                        if region is None:
                            self._cached_screen_size = dims
                        return (png_bytes, dims)
                    err_msg = err_b.decode("utf-8", errors="replace").strip()
                    logger.debug("grim attempt %d returned rc=%s: %s", attempt + 1, proc.returncode, err_msg)
                except asyncio.CancelledError:
                    await asyncio.shield(self._reap_after_cancel(proc))
                    raise
                except asyncio.TimeoutError:
                    try:
                        proc.kill()
                        await proc.wait()
                    except Exception:
                        pass
                    logger.warning("grim screenshot timed out (attempt %d)", attempt + 1)
                except Exception as exc:
                    logger.debug("grim execution failed (attempt %d): %s", attempt + 1, exc)
                finally:
                    self._untrack_child_proc(proc)
                if attempt < 3:
                    await asyncio.sleep(0.04)

        if allow_placeholder:
            if region is not None and len(region) == 4:
                pw, ph = max(1, int(region[2])), max(1, int(region[3]))
            else:
                pw, ph = self._cached_screen_size
            img = Image.new("RGB", (pw, ph), color=(17, 24, 39))
            buf = io.BytesIO()
            img.save(buf, format="PNG")
            return (buf.getvalue(), (pw, ph))

        raise RuntimeError("Failed to capture Wayland screenshot via grim (compositor not active)")
