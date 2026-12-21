"""Host X11 desktop controller (`xdotool` / `xprop` / `xrandr`) with native X11 screenshot capture.

`X11Controller` is a drop-in duck-typed replacement for
:class:`ghostdesk.sandbox.desktop.sway.SwayController`: the daemon assigns it to
``self.sway`` and every `observe` / `ui_find` / `ui_action` / `scroll` / `verify`
route keeps working unchanged, but window enumeration, window management and
pixel capture are served by the real X11 server named by ``DISPLAY`` instead of
Sway's IPC.

Highlights:

* ``list_windows()`` returns the exact same window-dict schema as the Sway
  controller (``id``/``pid``/``app_id``/``window_class``/``name``/``rect``/
  ``content_rect_screen``/``focused``/``visible``/``floating``/…), so pure
  helpers such as ``is_chrome_window_dict`` / ``select_dialog_window`` and the
  AT-SPI relocation code keep working untouched.
* ``capture_screenshot(region=None, allow_placeholder=False)`` returns
  ``(png_bytes, (width, height))`` from Pillow's ``ImageGrab.grab(xdisplay=…)``
  with ``ffmpeg -f x11grab`` and ``xwd -root`` fallbacks. It never fabricates a
  black placeholder unless the caller explicitly allows one.
* All one-shot helpers (`xdotool`, `xprop`, `xrandr`, `xdpyinfo`, `ffmpeg`,
  `xwd`) are short-lived asyncio children registered on the daemon's shared
  child tracker, so the subreaper never steals their exit codes.
"""

from __future__ import annotations

import asyncio
import io
import logging
import os
import re
import shutil
import struct
from typing import Any

from PIL import Image

from ghostdesk.proc_utils import ChildTrackerMixin, reap_after_cancel
from ghostdesk.sandbox.desktop.sway import PRESET_RESOLUTIONS, parse_png_dimensions
from ghostdesk.text_sanitize import RESOLUTION_RE

logger = logging.getLogger(__name__)

DEFAULT_X11_DISPLAY = ":10"

# Window types that are desktop furniture rather than application windows: the
# root "desktop" window and panels/docks. Sway's tree never reports those as
# containers, and including them here would make `get_active_window()` report a
# panel whenever no application holds focus.
_IGNORED_WINDOW_TYPE_MARKERS = (
    "_NET_WM_WINDOW_TYPE_DESKTOP",
    "_NET_WM_WINDOW_TYPE_DOCK",
)

# Window types / states that Sway would report as `floating`.
_FLOATING_WINDOW_TYPE_MARKERS = (
    "_NET_WM_WINDOW_TYPE_DIALOG",
    "_NET_WM_WINDOW_TYPE_UTILITY",
    "_NET_WM_WINDOW_TYPE_SPLASH",
    "_NET_WM_WINDOW_TYPE_POPUP_MENU",
    "_NET_WM_WINDOW_TYPE_TOOLTIP",
    "_NET_WM_WINDOW_TYPE_DROPDOWN_MENU",
)
_FLOATING_STATE_MARKERS = ("_NET_WM_STATE_MODAL", "_NET_WM_STATE_ABOVE")

_DIALOG_TITLE_HINTS = (
    "open file",
    "open files",
    "save file",
    "save as",
    "choose file",
    "打开文件",
    "保存文件",
    "选择文件",
)

_XRANDR_OUTPUT_RE = re.compile(r"^(?P<name>\S+)\s+(?P<state>connected|disconnected)\b(?P<rest>.*)$")
_XRANDR_RECT_RE = re.compile(r"(?P<w>\d+)x(?P<h>\d+)\+(?P<x>-?\d+)\+(?P<y>-?\d+)")
_XPROP_LINE_RE = re.compile(r"^(?P<key>[A-Za-z0-9_]+)(?:\((?P<type>[^)]*)\))?(?::\s*(?P<missing>not found\.)|\s*=\s*(?P<value>.*))$")
_QUOTED_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
_GEOMETRY_INT_RE = re.compile(r"^-?\d+$")


def parse_xrandr_outputs(text: str) -> list[dict[str, Any]]:
    """Parse `xrandr --query` into Sway-shaped output dicts (pure).

    Only top-level output lines are considered (mode lines are indented), and
    `connected`/`disconnected` is mapped onto `active`. The first connected
    output that carries a pixel geometry is marked `focused`.
    """
    outputs: list[dict[str, Any]] = []
    for raw_line in (text or "").splitlines():
        if not raw_line or raw_line[0].isspace():
            continue
        m = _XRANDR_OUTPUT_RE.match(raw_line.strip())
        if not m:
            continue
        name = m.group("name")
        rest = m.group("rest") or ""
        connected = m.group("state") == "connected"
        rect_m = _XRANDR_RECT_RE.search(rest)
        rect = {"x": 0, "y": 0, "width": 0, "height": 0}
        if rect_m:
            rect = {
                "x": int(rect_m.group("x")),
                "y": int(rect_m.group("y")),
                "width": int(rect_m.group("w")),
                "height": int(rect_m.group("h")),
            }
        outputs.append(
            {
                "name": name,
                "active": bool(connected and rect["width"] > 0 and rect["height"] > 0),
                "rect": rect,
                "current_mode": {"width": rect["width"], "height": rect["height"]},
                "primary": "primary" in rest.split(),
                "modes": [],
                "focused": False,
            }
        )

    for item in outputs:
        if item["active"]:
            item["focused"] = True
            break
    return outputs


def parse_xprop_output(text: str) -> dict[str, Any]:
    """Parse the subset of `xprop` output the controller needs (pure)."""
    props: dict[str, Any] = {}
    for raw_line in (text or "").splitlines():
        m = _XPROP_LINE_RE.match(raw_line.strip())
        if not m:
            continue
        key = m.group("key")
        if m.group("missing"):
            props[key] = None
            continue
        value = (m.group("value") or "").strip()
        props[key] = value

    quoted = _QUOTED_RE.findall(str(props.get("WM_CLASS") or ""))
    instance = _unescape_xprop(quoted[0]) if len(quoted) > 0 else ""
    wm_class = _unescape_xprop(quoted[1]) if len(quoted) > 1 else instance

    title = _unescape_xprop(_strip_xprop_quotes(props.get("_NET_WM_NAME"))) or _unescape_xprop(
        _strip_xprop_quotes(props.get("WM_NAME"))
    )

    pid: int | None = None
    raw_pid = str(props.get("_NET_WM_PID") or "").strip()
    if raw_pid.isdigit():
        pid = int(raw_pid)

    return {
        "title": title,
        "instance": instance,
        "wm_class": wm_class,
        "pid": pid,
        "states": _split_xprop_atoms(props.get("_NET_WM_STATE")),
        "window_types": _split_xprop_atoms(props.get("_NET_WM_WINDOW_TYPE")),
        "desktop": str(props.get("_NET_WM_DESKTOP") or "").strip(),
    }


def parse_xdotool_geometry_blocks(text: str) -> dict[int, dict[str, int]]:
    """Parse chained `xdotool getwindowgeometry --shell` blocks into `{id: rect}` (pure)."""
    result: dict[int, dict[str, int]] = {}
    current: dict[str, int] = {}
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line or "=" not in line:
            continue
        key, _, raw_value = line.partition("=")
        key = key.strip()
        raw_value = raw_value.strip()
        if key == "WINDOW":
            current = {}
            if raw_value.isdigit():
                result[int(raw_value)] = current
            continue
        if not _GEOMETRY_INT_RE.match(raw_value):
            continue
        if not current and result:
            current = list(result.values())[-1]
        field = {"X": "x", "Y": "y", "WIDTH": "width", "HEIGHT": "height"}.get(key)
        if field is None:
            # Other chained fields (SCREEN=…) do not belong to the rect schema.
            continue
        current[field] = int(raw_value)
    return {wid: rect for wid, rect in result.items() if "width" in rect and "height" in rect}


def parse_xdpyinfo_dimensions(text: str) -> tuple[int, int] | None:
    """Parse `xdpyinfo`'s `dimensions: WxH pixels` line (pure)."""
    m = re.search(r"dimensions:\s*(\d+)x(\d+)\s+pixels", text or "")
    if m:
        return (int(m.group(1)), int(m.group(2)))
    return None


def parse_xrandr_current_size(text: str) -> tuple[int, int] | None:
    """Parse `xrandr --query`'s `current W x H` summary (pure)."""
    m = re.search(r"current\s+(\d+)\s*x\s*(\d+)", text or "")
    if m:
        return (int(m.group(1)), int(m.group(2)))
    return None


def parse_xwd_image(data: bytes) -> Image.Image | None:
    """Decode a `xwd -root` dump (ZPixmap, 24/32bpp) into a Pillow RGB image.

    Returns `None` for unsupported layouts instead of raising so the capture
    chain can keep trying other backends.
    """
    if len(data) < 100:
        return None
    try:
        header = struct.unpack(">25I", data[:100])
    except struct.error:
        return None
    (
        header_size,
        file_version,
        _pixmap_format,
        pixmap_depth,
        width,
        height,
        _xoffset,
        byte_order,
        _bitmap_unit,
        _bitmap_bit_order,
        _bitmap_pad,
        bits_per_pixel,
        bytes_per_line,
        _visual_class,
        _red_mask,
        _green_mask,
        _blue_mask,
        _bits_per_rgb,
        _colormap_entries,
        ncolors,
        _window_width,
        _window_height,
        _window_x,
        _window_y,
        _window_bdrwidth,
    ) = header
    if file_version != 7 or width <= 0 or height <= 0:
        return None
    if pixmap_depth not in (24, 32) or bits_per_pixel not in (24, 32):
        return None
    pixel_offset = int(header_size) + int(ncolors) * 12
    if pixel_offset >= len(data):
        return None
    body = data[pixel_offset:]
    bpl = int(bytes_per_line)
    if bpl <= 0 or len(body) < bpl * height:
        return None
    try:
        import numpy as np
    except Exception:  # pragma: no cover - numpy is a hard project dependency
        return None
    arr = np.frombuffer(body, dtype=np.uint8, count=bpl * height).reshape(height, bpl)
    nch = bits_per_pixel // 8
    arr = arr[:, : width * nch].reshape(height, width, nch)
    if nch == 4:
        bgr = arr[:, :, :3]
    else:
        bgr = arr[:, :, :3]
    if byte_order == 0:  # LSBFirst: bytes are B, G, R
        rgb = bgr[:, :, ::-1]
    else:  # MSBFirst: bytes are R, G, B
        rgb = bgr
    try:
        return Image.fromarray(np.ascontiguousarray(rgb), "RGB")
    except Exception:
        return None


def _strip_xprop_quotes(value: Any) -> str:
    text = str(value or "").strip()
    if len(text) >= 2 and text.startswith('"') and text.endswith('"'):
        return text[1:-1]
    return text


def _unescape_xprop(value: str) -> str:
    """Decode xprop's C-style escapes (`\\n`, `\\"`, `\\\\`, `\\xyz` octal)."""
    if not value or "\\" not in value:
        return value
    out: list[str] = []
    idx = 0
    length = len(value)
    while idx < length:
        ch = value[idx]
        if ch != "\\":
            out.append(ch)
            idx += 1
            continue
        idx += 1
        if idx >= length:
            break
        esc = value[idx]
        idx += 1
        simple = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "'": "'"}
        if esc in simple:
            out.append(simple[esc])
            continue
        if esc in "01234567":
            digits = esc
            while len(digits) < 3 and idx < length and value[idx] in "01234567":
                digits += value[idx]
                idx += 1
            try:
                out.append(chr(int(digits, 8) & 0xFF))
            except ValueError:
                pass
            continue
        out.append(esc)
    return "".join(out)


def _split_xprop_atoms(value: Any) -> list[str]:
    return [tok.strip() for tok in str(value or "").split(",") if tok.strip()]


class X11Controller(ChildTrackerMixin):
    """Async controller for real X11 window management and native X11 screenshots."""

    def __init__(
        self,
        display: str | None = None,
        default_output: str = "X11-1",
        child_tracker: Any = None,
    ) -> None:
        resolved = str(display or os.environ.get("DISPLAY") or DEFAULT_X11_DISPLAY).strip()
        self.display = resolved or DEFAULT_X11_DISPLAY
        self.default_output = default_output
        self._cached_screen_size: tuple[int, int] = (1920, 1080)
        self.child_tracker = child_tracker
        self._inflight_child_pids: set[int] = set()

    # ------------------------------------------------------------------
    # Display/backend resolution (SwayController-compatible, X11 flavour)
    # ------------------------------------------------------------------

    @staticmethod
    def resolve_swaysock() -> None:
        """X11 has no Sway IPC socket: always `None` so Sway-only paths skip."""
        return None

    @staticmethod
    def resolve_wayland_display() -> None:
        """X11 has no Wayland display: always `None` so Wayland-only paths skip."""
        return None

    def resolve_xwayland_display(self) -> str:
        """The real X11 display owned by this controller (`DISPLAY`)."""
        return self.display

    def _build_env(self) -> dict[str, str]:
        env = dict(os.environ)
        env["DISPLAY"] = self.display
        env["XDG_SESSION_TYPE"] = "x11"
        # Never let a Wayland/Sway environment leak into helper processes: a
        # stray SWAYSOCK/WAYLAND_DISPLAY makes GTK/xdotool clients try
        # compositor paths that do not exist on a plain X11 host.
        env.pop("SWAYSOCK", None)
        env.pop("WAYLAND_DISPLAY", None)
        return env

    @staticmethod
    async def _reap_after_cancel(proc: Any) -> None:
        """Cancellation回收: delegate to `ghostdesk.proc_utils.reap_after_cancel`."""
        await reap_after_cancel(proc)

    async def _run(self, binary: str, args: list[str], timeout: float = 6.0) -> tuple[int, str, str]:
        """Run one short-lived X11 helper, tracking it on the shared child tracker."""
        exe = shutil.which(binary) or (binary if os.path.isabs(binary) else None)
        if not exe:
            return (127, "", f"{binary} binary not found")
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                exe,
                *args,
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
            return (124, "", f"{binary} timed out")
        except Exception as exc:
            return (1, "", str(exc))
        finally:
            self._untrack_child_proc(proc)

    async def _xd(self, args: list[str], timeout: float = 6.0) -> tuple[int, str, str]:
        """Run one `xdotool` command (single choke point for tests to stub)."""
        return await self._run("xdotool", args, timeout=timeout)

    # ------------------------------------------------------------------
    # Outputs & screen geometry
    # ------------------------------------------------------------------

    async def get_outputs(self) -> list[dict[str, Any]]:
        rc, out, _ = await self._run("xrandr", ["--query"], timeout=5.0)
        if rc != 0 or not out.strip():
            return []
        return parse_xrandr_outputs(out)

    async def get_screen_size(self) -> tuple[int, int]:
        rc, out, _ = await self._xd(["getdisplaygeometry"], timeout=4.0)
        if rc == 0:
            parts = out.split()
            if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
                w, h = int(parts[0]), int(parts[1])
                if w > 0 and h > 0:
                    self._cached_screen_size = (w, h)
                    return (w, h)

        rc, out, _ = await self._run("xdpyinfo", ["-display", self.display], timeout=5.0)
        if rc == 0:
            dims = parse_xdpyinfo_dimensions(out)
            if dims:
                self._cached_screen_size = dims
                return dims

        rc, out, _ = await self._run("xrandr", ["--query"], timeout=5.0)
        if rc == 0:
            dims = parse_xrandr_current_size(out)
            if dims:
                self._cached_screen_size = dims
                return dims
        return self._cached_screen_size

    # ------------------------------------------------------------------
    # Window enumeration
    # ------------------------------------------------------------------

    async def _get_active_window_id(self) -> int | None:
        rc, out, _ = await self._xd(["getactivewindow"], timeout=3.0)
        if rc != 0:
            return None
        token = out.strip().splitlines()[0].strip() if out.strip() else ""
        return int(token) if token.isdigit() else None

    async def _window_props(self, window_id: int) -> dict[str, Any]:
        rc, out, _ = await self._run(
            "xprop",
            [
                "-id",
                str(int(window_id)),
                "_NET_WM_NAME",
                "WM_NAME",
                "WM_CLASS",
                "_NET_WM_PID",
                "_NET_WM_STATE",
                "_NET_WM_WINDOW_TYPE",
                "_NET_WM_DESKTOP",
            ],
            timeout=4.0,
        )
        if rc != 0 or not out.strip():
            return {}
        return parse_xprop_output(out)

    async def _window_geometries(self, window_ids: list[int]) -> dict[int, dict[str, int]]:
        """Fetch geometries for many windows via one chained `xdotool` invocation per chunk."""
        rects: dict[int, dict[str, int]] = {}
        chunk_size = 40
        for start in range(0, len(window_ids), chunk_size):
            chunk = window_ids[start : start + chunk_size]
            args: list[str] = []
            for wid in chunk:
                args.extend(["getwindowgeometry", "--shell", str(int(wid))])
            rc, out, _ = await self._xd(args, timeout=6.0)
            if rc == 0 and out.strip():
                rects.update(parse_xdotool_geometry_blocks(out))
        return rects

    @staticmethod
    def _is_floating(props: dict[str, Any]) -> bool:
        types = [str(t) for t in (props.get("window_types") or [])]
        states = [str(s) for s in (props.get("states") or [])]
        return any(t in _FLOATING_WINDOW_TYPE_MARKERS for t in types) or any(
            s in _FLOATING_STATE_MARKERS for s in states
        )

    def _build_window_dict(
        self,
        window_id: int,
        props: dict[str, Any],
        rect: dict[str, int],
        *,
        active_id: int | None,
        screen_size: tuple[int, int],
        dock_rects: list[dict[str, int]] | None = None,
    ) -> dict[str, Any] | None:
        width = int(rect.get("width") or 0)
        height = int(rect.get("height") or 0)
        x = int(rect.get("x") or 0)
        y = int(rect.get("y") or 0)
        if width <= 1 or height <= 1:
            return None
        sw, sh = screen_size
        if x >= sw or y >= sh or x + width <= 0 or y + height <= 0:
            return None

        types = [str(t) for t in (props.get("window_types") or [])]
        if any(t in _IGNORED_WINDOW_TYPE_MARKERS for t in types):
            return None
        if not types and dock_rects:
            # Panel plugins (XEmbed GtkPlug wrappers, tray icons, nm-applet…)
            # are untyped top-level windows sitting inside a `_NET_WM_WINDOW_TYPE_DOCK`
            # panel. They are desktop furniture, not application windows.
            for dock in dock_rects:
                dx, dy = int(dock.get("x") or 0), int(dock.get("y") or 0)
                dw, dh = int(dock.get("width") or 0), int(dock.get("height") or 0)
                if (
                    dw > 0
                    and dh > 0
                    and x >= dx - 1
                    and y >= dy - 1
                    and x + width <= dx + dw + 1
                    and y + height <= dy + dh + 1
                ):
                    return None

        states = [str(s) for s in (props.get("states") or [])]
        hidden = "_NET_WM_STATE_HIDDEN" in states
        title = str(props.get("title") or "")
        instance = str(props.get("instance") or "")
        wm_class = str(props.get("wm_class") or instance)
        app_id = instance or wm_class
        focused = bool(active_id is not None and int(window_id) == int(active_id))
        fullscreen = "_NET_WM_STATE_FULLSCREEN" in states

        geometry = {"x": x, "y": y, "width": width, "height": height}
        return {
            "id": int(window_id),
            "pid": props.get("pid"),
            "app_id": app_id or None,
            "window_class": wm_class or None,
            "window_properties": {
                "class": wm_class or None,
                "instance": instance or None,
                "title": title,
            },
            "name": title,
            "title": title,
            "focused": focused,
            "visible": not hidden,
            "floating": self._is_floating(props),
            "fullscreen_mode": 1 if fullscreen else 0,
            "rect": dict(geometry),
            "window_rect": {"x": 0, "y": 0, "width": width, "height": height},
            "deco_rect": {"x": 0, "y": 0, "width": 0, "height": 0},
            "content_rect_screen": dict(geometry),
            "workspace": str(props.get("desktop") or ""),
            "output": self.default_output,
        }

    async def list_windows(self) -> list[dict[str, Any]]:
        rc, out, _ = await self._xd(["search", "--onlyvisible", "--name", "."], timeout=5.0)
        if rc != 0 or not out.strip():
            return []
        window_ids: list[int] = []
        seen: set[int] = set()
        for token in out.split():
            token = token.strip()
            if not token.isdigit():
                continue
            wid = int(token)
            if wid in seen:
                continue
            seen.add(wid)
            window_ids.append(wid)
        if not window_ids:
            return []

        screen_size = await self.get_screen_size()
        active_id = await self._get_active_window_id()
        props_list = await asyncio.gather(
            *[self._window_props(wid) for wid in window_ids],
            return_exceptions=True,
        )
        geometries = await self._window_geometries(window_ids)

        dock_rects: list[dict[str, int]] = []
        for wid, props in zip(window_ids, props_list):
            if not isinstance(props, dict):
                continue
            if "_NET_WM_WINDOW_TYPE_DOCK" in (props.get("window_types") or []):
                rect = geometries.get(wid)
                if rect:
                    dock_rects.append(rect)

        windows: list[dict[str, Any]] = []
        for wid, props in zip(window_ids, props_list):
            if not isinstance(props, dict) or not props:
                continue
            rect = geometries.get(wid)
            if not rect:
                continue
            win = self._build_window_dict(
                wid,
                props,
                rect,
                active_id=active_id,
                screen_size=screen_size,
                dock_rects=dock_rects,
            )
            if win is not None:
                windows.append(win)
        return windows

    async def get_active_window(self) -> dict[str, Any] | None:
        wins = await self.list_windows()
        for w in wins:
            if w.get("focused"):
                return w
        for w in wins:
            if w.get("visible"):
                return w
        return wins[0] if wins else None

    @staticmethod
    def _is_main_chrome_win(w: dict[str, Any], chrome_pid: int | None) -> bool:
        if w.get("floating") and any(t in str(w.get("name") or "").lower() for t in _DIALOG_TITLE_HINTS):
            return False
        label = f"{w.get('app_id') or ''} {w.get('window_class') or ''}".lower()
        if "chrome" in label or "chromium" in label:
            return True
        if chrome_pid is None or w.get("pid") is None:
            return False
        try:
            return int(w["pid"]) == int(chrome_pid)
        except (TypeError, ValueError):
            return False

    async def find_chrome_window(self, chrome_pid: int | None = None) -> dict[str, Any] | None:
        """Locate the primary Chrome/Chromium window (excluding native file dialogs)."""
        wins = await self.list_windows()
        for w in wins:
            if w.get("focused") and self._is_main_chrome_win(w, chrome_pid):
                return w
        if chrome_pid:
            for w in wins:
                if w.get("visible") and self._is_main_chrome_win(w, chrome_pid):
                    return w
        for w in wins:
            if w.get("visible") and self._is_main_chrome_win(w, chrome_pid):
                return w
        return None

    async def _resolve_window_id(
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
                cand = f"{w.get('app_id') or ''} {w.get('window_class') or ''}"
                if app_id.lower() in cand.lower():
                    return int(w["id"])
            if title:
                if title.lower() in str(w.get("name") or "").lower():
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
        x: int | None = None,
        y: int | None = None,
        width: int | None = None,
        height: int | None = None,
    ) -> dict[str, Any]:
        """Execute window management (or an X11 output resolution change) via `xdotool`/`xrandr`."""
        act = action.lower().strip()

        if act == "resolution":
            return await self._control_resolution(resolution)

        if act not in ("focus", "move", "resize", "close", "kill", "raise"):
            return {
                "ok": False,
                "action": act,
                "con_id": None,
                "command": "",
                "error": f"Unsupported window action on X11: {action!r}",
            }

        target = await self._resolve_window_id(
            window_id=window_id, pid=pid, app_id=app_id, title=title
        )
        if target is None:
            return {
                "ok": False,
                "action": act,
                "con_id": None,
                "command": "",
                "error": "No matching X11 window found",
            }

        if act == "focus":
            rc, _, err = await self._xd(["windowactivate", "--sync", str(target)], timeout=4.0)
            if rc != 0:
                # windowactivate waits for an EWMH WM; windowfocus works without one.
                rc, _, err2 = await self._xd(["windowfocus", str(target)], timeout=3.0)
                err = err2 or err
            command = f"windowactivate --sync {target}"
        elif act == "raise":
            rc, _, err = await self._xd(
                ["windowraise", str(target), "windowactivate", "--sync", str(target)], timeout=4.0
            )
            command = f"windowraise {target}"
        elif act == "move":
            if x is None or y is None:
                raise ValueError("action='move' requires x and y")
            rc, _, err = await self._xd(
                ["windowmove", str(target), str(int(x)), str(int(y))], timeout=4.0
            )
            command = f"windowmove {target} {int(x)} {int(y)}"
        elif act == "resize":
            if width is None or height is None:
                raise ValueError("action='resize' requires width and height")
            if int(width) <= 0 or int(height) <= 0:
                raise ValueError(f"Invalid window size: {width}x{height}")
            rc, _, err = await self._xd(
                ["windowsize", str(target), str(int(width)), str(int(height))], timeout=4.0
            )
            command = f"windowsize {target} {int(width)} {int(height)}"
        else:  # close / kill
            rc, _, err = await self._xd(["windowclose", str(target)], timeout=4.0)
            command = f"windowclose {target}"

        return {
            "ok": rc == 0,
            "action": act,
            "con_id": target,
            "window_id": target,
            "command": command,
            "error": err.strip() if rc != 0 else "",
        }

    async def _control_resolution(self, resolution: str | None) -> dict[str, Any]:
        res_str = (resolution or "1920x1080").strip().lower()
        m = RESOLUTION_RE.match(res_str)
        if not m:
            raise ValueError(f"Invalid resolution format: {res_str!r} (expected WxH, e.g. 1920x1080)")
        w, h = int(m.group(1)), int(m.group(2))
        if not (640 <= w <= 3840 and 480 <= h <= 2160):
            raise ValueError(f"Resolution out of bounds: {w}x{h}")

        outputs = await self.get_outputs()
        active = next((o for o in outputs if o.get("active")), None)
        output_name = str((active or {}).get("name") or self.default_output)

        rc, out, err = await self._run("xrandr", ["--query"], timeout=5.0)
        mode_available = rc == 0 and f" {w}x{h}" in out
        if not mode_available:
            return {
                "ok": False,
                "action": "resolution",
                "output": output_name,
                "screen_size": list(self._cached_screen_size),
                "presets": sorted(PRESET_RESOLUTIONS),
                "error": f"Mode {w}x{h} is not offered by X11 output {output_name!r}",
            }

        rc, _, err = await self._run(
            "xrandr", ["--output", output_name, "--mode", f"{w}x{h}"], timeout=8.0
        )
        if rc == 0:
            self._cached_screen_size = (w, h)
        return {
            "ok": rc == 0,
            "action": "resolution",
            "output": output_name,
            "screen_size": [w, h] if rc == 0 else list(self._cached_screen_size),
            "presets": sorted(PRESET_RESOLUTIONS),
            "error": err.strip() if rc != 0 else "",
        }

    # ------------------------------------------------------------------
    # Screenshot capture
    # ------------------------------------------------------------------

    async def _grab_pillow(self, rx: int, ry: int, rw: int, rh: int) -> bytes | None:
        def _sync() -> bytes | None:
            try:
                from PIL import ImageGrab

                img = ImageGrab.grab(
                    bbox=(rx, ry, rx + rw, ry + rh),
                    xdisplay=self.display,
                )
            except Exception as exc:
                logger.debug("Pillow X11 grab failed: %s", exc)
                return None
            try:
                buf = io.BytesIO()
                img.convert("RGB").save(buf, format="PNG", compress_level=1)
                return buf.getvalue()
            except Exception as exc:
                logger.debug("Pillow PNG encode failed: %s", exc)
                return None

        return await asyncio.to_thread(_sync)

    async def _grab_ffmpeg(self, rx: int, ry: int, rw: int, rh: int) -> bytes | None:
        ffmpeg = shutil.which("ffmpeg")
        if not ffmpeg:
            return None
        base_display = self.display.split(".")[0]
        args = [
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "x11grab",
            "-draw_mouse",
            "0",
            "-video_size",
            f"{rw}x{rh}",
            "-i",
            f"{base_display}.0+{rx},{ry}",
            "-frames:v",
            "1",
            "-f",
            "image2pipe",
            "-vcodec",
            "png",
            "-",
        ]
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                ffmpeg,
                *args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=self._build_env(),
            )
            self._track_child_proc(proc)
            out_b, _err_b = await asyncio.wait_for(proc.communicate(), timeout=8.0)
            if proc.returncode == 0 and out_b.startswith(b"\x89PNG"):
                return out_b
            return None
        except asyncio.CancelledError:
            await asyncio.shield(self._reap_after_cancel(proc))
            raise
        except Exception as exc:
            logger.debug("ffmpeg x11grab failed: %s", exc)
            return None
        finally:
            self._untrack_child_proc(proc)

    async def _grab_xwd(self, rx: int, ry: int, rw: int, rh: int) -> bytes | None:
        xwd = shutil.which("xwd")
        if not xwd:
            return None
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                xwd,
                "-root",
                "-silent",
                "-display",
                self.display,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=self._build_env(),
            )
            self._track_child_proc(proc)
            out_b, _err_b = await asyncio.wait_for(proc.communicate(), timeout=10.0)
        except asyncio.CancelledError:
            await asyncio.shield(self._reap_after_cancel(proc))
            raise
        except Exception as exc:
            logger.debug("xwd capture failed: %s", exc)
            return None
        finally:
            self._untrack_child_proc(proc)
        if proc.returncode != 0 or not out_b:
            return None
        img = await asyncio.to_thread(parse_xwd_image, out_b)
        if img is None:
            return None
        cropped = img.crop((rx, ry, rx + rw, ry + rh))
        buf = io.BytesIO()
        cropped.convert("RGB").save(buf, format="PNG", compress_level=1)
        return buf.getvalue()

    async def capture_screenshot(
        self,
        region: list[int] | tuple[int, int, int, int] | None = None,
        allow_placeholder: bool = False,
    ) -> tuple[bytes, tuple[int, int]]:
        """Capture a native PNG screenshot of the X11 display (or one region of it)."""
        sw, sh = await self.get_screen_size()
        if region is not None and len(region) == 4:
            rx = max(0, min(int(region[0]), max(0, sw - 1)))
            ry = max(0, min(int(region[1]), max(0, sh - 1)))
            rw = max(1, min(int(region[2]), sw - rx))
            rh = max(1, min(int(region[3]), sh - ry))
        else:
            rx, ry, rw, rh = 0, 0, max(1, sw), max(1, sh)

        for grabber in (self._grab_pillow, self._grab_ffmpeg, self._grab_xwd):
            png = await grabber(rx, ry, rw, rh)
            if not png:
                continue
            try:
                dims = parse_png_dimensions(png)
            except Exception as exc:
                logger.debug("X11 screenshot decode failed (%s), trying next backend", exc)
                continue
            if region is None:
                self._cached_screen_size = dims
            return (png, dims)

        if allow_placeholder:
            pw, ph = (rw, rh) if region is not None else self._cached_screen_size
            img = Image.new("RGB", (max(1, int(pw)), max(1, int(ph))), color=(17, 24, 39))
            buf = io.BytesIO()
            img.save(buf, format="PNG")
            return (buf.getvalue(), (max(1, int(pw)), max(1, int(ph))))

        raise RuntimeError(
            f"Failed to capture X11 screenshot on display {self.display!r} "
            "(Pillow ImageGrab, ffmpeg x11grab and xwd all failed)"
        )
