"""Unit tests for the native X11 / host-native backend (`GHOSTDESK_BACKEND=x11`).

These tests are hermetic: every `xdotool` / `xprop` / `xrandr`/`xdpyinfo` /
`ffmpeg` / `xwd` invocation is answered by a recording fake, so no mouse move,
click or keystroke is ever sent to the real `DISPLAY`. The only optional live
checks are read-only screenshot/geometry probes, gated behind
`GHOSTDESK_X11_LIVE_TESTS=1`.

Covered surfaces:
- `ghostdesk.sandbox.desktop.x11` pure parsers (xrandr / xprop / xdotool / xwd)
- `X11Controller` duck-typed parity with `SwayController`
  (`get_screen_size`, `get_outputs`, `list_windows`, `get_active_window`,
  `find_chrome_window`, `control_window`, `capture_screenshot`,
  `resolve_*`)
- `HumanizedInputClient` X11 transport (pointer path, buttons, wheel,
  key chords, `xdotool type`, clipboard paste, X11 clipboard argv)
- `GhostDeskDaemon` backend wiring and `TerminalManager` host-native cwd
- `ChromeLauncher` X11 ozone hint and Flatpak Chrome discovery
"""

from __future__ import annotations

import io
import os
import struct
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import HTTPException
from PIL import Image

from ghostdesk.sandbox import input_client as input_client_mod
from ghostdesk.sandbox.browser import launcher as launcher_mod
from ghostdesk.sandbox.daemon import GhostDeskDaemon
from ghostdesk.sandbox.desktop import x11 as x11_mod
from ghostdesk.sandbox.desktop.sway import SwayController
from ghostdesk.sandbox.desktop.x11 import (
    X11Controller,
    parse_xdpyinfo_dimensions,
    parse_xdotool_geometry_blocks,
    parse_xprop_output,
    parse_xrandr_current_size,
    parse_xrandr_outputs,
    parse_xwd_image,
)
from ghostdesk.sandbox.input_client import (
    HumanizedInputClient,
    filter_x11_clipboard_targets,
    parse_x11_mouselocation,
    x11_backend_enabled,
    x11_chord_name,
    x11_key_event_name,
)


@pytest.fixture(autouse=True)
def _reset_between_tests() -> Any:
    """Override `tests/conftest.py`'s live-stack autouse fixture: these tests need no sandbox."""
    yield


@pytest.fixture(autouse=True)
def _daemon_token(monkeypatch) -> None:
    """The daemon refuses to boot without a bearer token unless auth is disabled explicitly."""
    monkeypatch.setenv("GHOSTDESK_DAEMON_TOKEN", "x11-backend-test-token")


# ---------------------------------------------------------------------------
# Recording fakes (no real X server contact)
# ---------------------------------------------------------------------------

XRANDR_QUERY = """Screen 0: minimum 256 x 256, current 1920 x 1080, maximum 16384 x 16384
rdp0 connected primary 1920x1080+0+0 0mm x 0mm
   1920x1080     50.00*+
   1280x720      50.00
HDMI-1 disconnected (normal left inverted right x axis y axis)
"""


class FakeX11Binaries:
    """Answers `X11Controller._run(binary, args)` calls and records every argv."""

    def __init__(self, *, screen: tuple[int, int] = (1920, 1080)) -> None:
        self.screen = screen
        self.calls: list[tuple[str, list[str]]] = []
        self.search_ids: list[int] = []
        self.geometries: dict[int, dict[str, int]] = {}
        self.props: dict[int, str] = {}
        self.active_id: int | None = None
        self.xrandr_query = XRANDR_QUERY
        self.display_geometry_rc = 0

    @property
    def xdotool_calls(self) -> list[list[str]]:
        return [args for binary, args in self.calls if binary == "xdotool"]

    async def run(self, binary: str, args: list[str], timeout: float = 6.0) -> tuple[int, str, str]:
        _ = timeout
        self.calls.append((binary, list(args)))
        if binary == "xdotool":
            return self._xdotool(args)
        if binary == "xprop":
            wid = int(args[1])
            return (0, self.props.get(wid, ""), "")
        if binary == "xrandr":
            if args == ["--query"]:
                return (0, self.xrandr_query, "")
            return (1, "", "xrandr: cannot run in test")
        if binary == "xdpyinfo":
            return (0, f"dimensions: {self.screen[0]}x{self.screen[1]} pixels", "")
        return (127, "", f"{binary} not available in tests")

    def _xdotool(self, args: list[str]) -> tuple[int, str, str]:
        head = args[0] if args else ""
        if head == "getdisplaygeometry":
            if self.display_geometry_rc != 0:
                return (self.display_geometry_rc, "", "no display")
            return (0, f"{self.screen[0]} {self.screen[1]}\n", "")
        if head == "search":
            return (0, "\n".join(str(wid) for wid in self.search_ids), "")
        if head == "getactivewindow":
            return (0, f"{self.active_id}\n", "") if self.active_id else (1, "", "no active window")
        if head == "getwindowgeometry":
            blocks: list[str] = []
            for wid in [int(a) for a in args if a.isdigit()]:
                rect = self.geometries.get(wid)
                if not rect:
                    continue
                blocks.append(
                    "\n".join(
                        [
                            f"WINDOW={wid}",
                            f"X={rect['x']}",
                            f"Y={rect['y']}",
                            f"WIDTH={rect['width']}",
                            f"HEIGHT={rect['height']}",
                            "SCREEN=0",
                        ]
                    )
                )
            return (0, "\n".join(blocks), "")
        if head == "getmouselocation":
            return (0, "X=640\nY=480\nSCREEN=0\nWINDOW=1\n", "")
        return (0, "", "")


def make_controller(fake: FakeX11Binaries, monkeypatch: pytest.MonkeyPatch) -> X11Controller:
    ctl = X11Controller(display=":10")
    monkeypatch.setattr(ctl, "_run", fake.run)
    return ctl


def prop_text(
    *,
    title: str,
    instance: str,
    klass: str,
    pid: int,
    state: str | None = None,
    wtype: str | None = "_NET_WM_WINDOW_TYPE_NORMAL",
) -> str:
    lines = [
        f'_NET_WM_NAME(UTF8_STRING) = "{title}"',
        f'WM_NAME(STRING) = "{title}"',
        f'WM_CLASS(STRING) = "{instance}", "{klass}"',
        f"_NET_WM_PID(CARDINAL) = {pid}",
    ]
    if state:
        lines.append(f"_NET_WM_STATE(ATOM) = {state}")
    else:
        lines.append("_NET_WM_STATE:  not found.")
    if wtype:
        lines.append(f"_NET_WM_WINDOW_TYPE(ATOM) = {wtype}")
    else:
        # XEmbed panel plugins / tray icons are untyped top-level windows.
        lines.append("_NET_WM_WINDOW_TYPE:  not found.")
    lines.append("_NET_WM_DESKTOP(CARDINAL) = 0")
    return "\n".join(lines) + "\n"


def png_bytes(width: int, height: int, color: tuple[int, int, int] = (10, 20, 30)) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (width, height), color).save(buf, format="PNG")
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Pure parsers
# ---------------------------------------------------------------------------


def test_parse_xrandr_outputs_extracts_connected_rects() -> None:
    outputs = parse_xrandr_outputs(XRANDR_QUERY)
    assert [o["name"] for o in outputs] == ["rdp0", "HDMI-1"]
    rdp0, hdmi = outputs
    assert rdp0["active"] is True
    assert rdp0["primary"] is True
    assert rdp0["focused"] is True
    assert rdp0["rect"] == {"x": 0, "y": 0, "width": 1920, "height": 1080}
    assert rdp0["current_mode"] == {"width": 1920, "height": 1080}
    # A disconnected output has no geometry and must never be active/focused.
    assert hdmi["active"] is False
    assert hdmi["focused"] is False
    assert hdmi["rect"]["width"] == 0


def test_parse_xrandr_outputs_ignores_indented_mode_lines() -> None:
    outputs = parse_xrandr_outputs(XRANDR_QUERY)
    assert len(outputs) == 2, "mode lines ('   1920x1080 50.00*') must not become outputs"


def test_parse_xprop_output_maps_title_class_pid_and_states() -> None:
    props = parse_xprop_output(
        prop_text(
            title="Inbox (3) - example",
            instance="google-chrome",
            klass="Google-chrome",
            pid=4242,
            state="_NET_WM_STATE_FOCUSED, _NET_WM_STATE_MAXIMIZED_HORZ",
        )
    )
    assert props["title"] == "Inbox (3) - example"
    assert props["instance"] == "google-chrome"
    assert props["wm_class"] == "Google-chrome"
    assert props["pid"] == 4242
    assert props["states"] == ["_NET_WM_STATE_FOCUSED", "_NET_WM_STATE_MAXIMIZED_HORZ"]
    assert props["window_types"] == ["_NET_WM_WINDOW_TYPE_NORMAL"]


def test_parse_xprop_output_handles_missing_fields_and_escapes() -> None:
    text = (
        '_NET_WM_NAME(UTF8_STRING) = "a\\nb"\n'
        "WM_NAME:  not found.\n"
        "WM_CLASS:  not found.\n"
        "_NET_WM_PID:  not found.\n"
        "_NET_WM_STATE:  not found.\n"
        "_NET_WM_WINDOW_TYPE:  not found.\n"
    )
    props = parse_xprop_output(text)
    assert props["title"] == "a\nb"
    assert props["pid"] is None
    assert props["instance"] == ""
    assert props["wm_class"] == ""
    assert props["states"] == []


def test_parse_xdotool_geometry_blocks_multiple_windows() -> None:
    text = (
        "WINDOW=101\nX=0\nY=0\nWIDTH=800\nHEIGHT=600\nSCREEN=0\n"
        "WINDOW=102\nX=-5\nY=17\nWIDTH=300\nHEIGHT=200\nSCREEN=0\n"
    )
    rects = parse_xdotool_geometry_blocks(text)
    assert rects[101] == {"x": 0, "y": 0, "width": 800, "height": 600}
    assert rects[102] == {"x": -5, "y": 17, "width": 300, "height": 200}


def test_parse_xdotool_mouselocation() -> None:
    assert parse_x11_mouselocation("X=650\nY=814\nSCREEN=0\nWINDOW=1\n") == (650.0, 814.0)
    assert parse_x11_mouselocation("garbage") is None


def test_parse_display_size_fallbacks() -> None:
    assert parse_xdpyinfo_dimensions("  dimensions:    1920x1080 pixels") == (1920, 1080)
    assert parse_xdpyinfo_dimensions("nothing here") is None
    assert parse_xrandr_current_size("current 2560 x 1440, maximum 16384 x 16384") == (2560, 1440)
    assert parse_xrandr_current_size("nope") is None


def test_parse_xwd_image_decodes_bgrx_pixels() -> None:
    width, height, bpl = 2, 1, 8
    header = struct.pack(
        ">25I",
        100, # header_size
        7, # file_version
        2, # pixmap_format (ZPixmap)
        24, # pixmap_depth
        width,
        height,
        0, # xoffset
        0, # byte_order (LSBFirst)
        32, # bitmap_unit
        0, # bitmap_bit_order
        32, # bitmap_pad
        32, # bits_per_pixel
        bpl, # bytes_per_line
        4, # visual_class
        0xFF0000,
        0x00FF00,
        0x0000FF,
        8, # bits_per_rgb
        0, # colormap_entries
        0, # ncolors
        width,
        height,
        0,
        0,
        0, # window_bdrwidth
    )
    pixels = bytes([0, 0, 255, 0, 0, 255, 0, 0])  # red then green, BGRX
    img = parse_xwd_image(header + pixels)
    assert img is not None
    assert img.size == (2, 1)
    assert img.getpixel((0, 0)) == (255, 0, 0)
    assert img.getpixel((1, 0)) == (0, 255, 0)
    assert parse_xwd_image(b"short") is None


# ---------------------------------------------------------------------------
# X11Controller: geometry / outputs
# ---------------------------------------------------------------------------


async def test_get_screen_size_uses_xdotool(fake_x11, monkeypatch) -> None:
    ctl = make_controller(fake_x11, monkeypatch)
    assert await ctl.get_screen_size() == (1920, 1080)
    assert fake_x11.xdotool_calls[0] == ["getdisplaygeometry"]


async def test_get_screen_size_falls_back_to_xdpyinfo(fake_x11, monkeypatch) -> None:
    fake_x11.display_geometry_rc = 1
    fake_x11.screen = (2560, 1440)
    ctl = make_controller(fake_x11, monkeypatch)
    assert await ctl.get_screen_size() == (2560, 1440)
    assert any(binary == "xdpyinfo" for binary, _ in fake_x11.calls)


async def test_get_screen_size_falls_back_to_xrandr(fake_x11, monkeypatch) -> None:
    fake_x11.display_geometry_rc = 1

    async def run(binary: str, args: list[str], timeout: float = 6.0):
        fake_x11.calls.append((binary, list(args)))
        if binary == "xrandr":
            return (0, "current 1280 x 720", "")
        return (1, "", "unavailable")

    ctl = X11Controller(display=":10")
    monkeypatch.setattr(ctl, "_run", run)
    assert await ctl.get_screen_size() == (1280, 720)


async def test_get_outputs_parses_xrandr(fake_x11, monkeypatch) -> None:
    ctl = make_controller(fake_x11, monkeypatch)
    outputs = await ctl.get_outputs()
    assert outputs[0]["name"] == "rdp0"
    assert outputs[0]["rect"]["width"] == 1920


# ---------------------------------------------------------------------------
# X11Controller: window enumeration / control
# ---------------------------------------------------------------------------


@pytest.fixture()
def fake_x11(monkeypatch) -> FakeX11Binaries:
    fake = FakeX11Binaries()
    fake.search_ids = [101, 102, 103, 104, 105, 106]
    fake.active_id = 101
    fake.geometries = {
        101: {"x": 0, "y": 0, "width": 1200, "height": 800},
        102: {"x": 200, "y": 150, "width": 500, "height": 300},
        103: {"x": 0, "y": 0, "width": 1920, "height": 26},
        104: {"x": -99, "y": -99, "width": 1, "height": 1},
        105: {"x": 1471, "y": 0, "width": 105, "height": 26},
        106: {"x": 100, "y": 200, "width": 300, "height": 220},
    }
    fake.props = {
        101: prop_text(
            title="GitHub - Google Chrome",
            instance="google-chrome",
            klass="Google-chrome",
            pid=4242,
            state="_NET_WM_STATE_FOCUSED",
        ),
        102: prop_text(
            title="Open File",
            instance="google-chrome",
            klass="Google-chrome",
            pid=4242,
            state="_NET_WM_STATE_MODAL",
            wtype="_NET_WM_WINDOW_TYPE_DIALOG",
        ),
        103: prop_text(
            title="xfce4-panel",
            instance="xfce4-panel",
            klass="Xfce4-panel",
            pid=777,
            state="_NET_WM_STATE_SKIP_TASKBAR",
            wtype="_NET_WM_WINDOW_TYPE_DOCK",
        ),
        104: prop_text(
            title="hidden helper",
            instance="helper",
            klass="Helper",
            pid=888,
        ),
        # Typeless XEmbed panel plugin inside the panel rect (e.g. wrapper-2.0).
        105: prop_text(
            title="wrapper-2.0",
            instance="wrapper-2.0",
            klass="Wrapper-2.0",
            pid=999,
            wtype=None,
        ),
        # Typeless real application window: must NOT be dropped.
        106: prop_text(
            title="Legacy Xlib App",
            instance="legacyapp",
            klass="Legacyapp",
            pid=1001,
            wtype=None,
        ),
    }
    return fake


async def test_list_windows_filters_furniture_only(fake_x11, monkeypatch) -> None:
    ctl = make_controller(fake_x11, monkeypatch)
    windows = await ctl.list_windows()

    ids = [w["id"] for w in windows]
    # 103 is a dock/panel, 104 a 1x1 off-screen helper, 105 an untyped panel
    # plugin sitting inside the dock rect: all furniture. 106 is a typeless but
    # real app window and must survive.
    assert ids == [101, 102, 106]

    chrome = windows[0]
    for key in (
        "id",
        "pid",
        "app_id",
        "window_class",
        "window_properties",
        "name",
        "title",
        "focused",
        "visible",
        "floating",
        "fullscreen_mode",
        "rect",
        "window_rect",
        "deco_rect",
        "content_rect_screen",
        "workspace",
        "output",
    ):
        assert key in chrome, f"list_windows() must expose {key!r} for daemon consumers"

    assert chrome["pid"] == 4242
    assert chrome["app_id"] == "google-chrome"
    assert chrome["window_class"] == "Google-chrome"
    assert chrome["focused"] is True
    assert chrome["floating"] is False
    assert chrome["rect"] == {"x": 0, "y": 0, "width": 1200, "height": 800}
    assert chrome["content_rect_screen"] == chrome["rect"]

    dialog = windows[1]
    assert dialog["focused"] is False
    assert dialog["floating"] is True


async def test_get_active_window_prefers_focused(fake_x11, monkeypatch) -> None:
    ctl = make_controller(fake_x11, monkeypatch)
    active = await ctl.get_active_window()
    assert active is not None and active["id"] == 101


async def test_get_active_window_returns_none_without_windows(fake_x11, monkeypatch) -> None:
    fake_x11.search_ids = []
    ctl = make_controller(fake_x11, monkeypatch)
    assert await ctl.get_active_window() is None


async def test_find_chrome_window_prefers_main_over_file_dialog(fake_x11, monkeypatch) -> None:
    ctl = make_controller(fake_x11, monkeypatch)
    win = await ctl.find_chrome_window(4242)
    assert win is not None and win["id"] == 101, "the floating 'Open File' dialog must be skipped"


async def test_find_chrome_window_matches_pid_without_class(fake_x11, monkeypatch) -> None:
    fake_x11.props[101] = prop_text(
        title="Some window", instance="custom-app", klass="Custom", pid=4242
    )
    ctl = make_controller(fake_x11, monkeypatch)
    win = await ctl.find_chrome_window(4242)
    assert win is not None and win["id"] == 101


async def test_control_window_focus_move_resize_close(fake_x11, monkeypatch) -> None:
    ctl = make_controller(fake_x11, monkeypatch)

    focus = await ctl.control_window(window_id=101, action="focus")
    assert focus["ok"] is True and focus["con_id"] == 101
    assert fake_x11.xdotool_calls[-1] == ["windowactivate", "--sync", "101"]

    moved = await ctl.control_window(window_id=101, action="move", x=10, y=20)
    assert moved["ok"] is True
    assert fake_x11.xdotool_calls[-1] == ["windowmove", "101", "10", "20"]

    resized = await ctl.control_window(window_id=101, action="resize", width=800, height=600)
    assert resized["ok"] is True
    assert fake_x11.xdotool_calls[-1] == ["windowsize", "101", "800", "600"]

    closed = await ctl.control_window(title="GitHub", action="close")
    assert closed["ok"] is True and closed["con_id"] == 101
    assert fake_x11.xdotool_calls[-1] == ["windowclose", "101"]


async def test_control_window_focus_falls_back_to_windowfocus(fake_x11, monkeypatch) -> None:
    ctl = make_controller(fake_x11, monkeypatch)

    async def run(binary: str, args: list[str], timeout: float = 6.0):
        fake_x11.calls.append((binary, list(args)))
        if args[:1] == ["windowactivate"]:
            return (1, "", "no wm")
        if args[:1] == ["windowfocus"]:
            return (0, "", "")
        return await fake_x11.run(binary, args, timeout)

    monkeypatch.setattr(ctl, "_run", run)
    res = await ctl.control_window(window_id=101, action="focus")
    assert res["ok"] is True
    assert ["windowfocus", "101"] in fake_x11.xdotool_calls


async def test_control_window_resolution_rejects_missing_mode(fake_x11, monkeypatch) -> None:
    ctl = make_controller(fake_x11, monkeypatch)
    res = await ctl.control_window(action="resolution", resolution="2560x1440")
    assert res["ok"] is False
    assert res["action"] == "resolution"
    assert "2560x1440" in res["error"]
    assert not any(args[:1] == ["--output"] for _, args in fake_x11.calls)


async def test_control_window_resolution_applies_available_mode(fake_x11, monkeypatch) -> None:
    ctl = make_controller(fake_x11, monkeypatch)

    async def run(binary: str, args: list[str], timeout: float = 6.0):
        fake_x11.calls.append((binary, list(args)))
        if binary == "xrandr" and args[:1] == ["--query"]:
            return (0, XRANDR_QUERY, "")
        if binary == "xrandr" and args[:1] == ["--output"]:
            return (0, "", "")
        if binary == "xdotool":
            return fake_x11._xdotool(args)
        return (1, "", "")

    monkeypatch.setattr(ctl, "_run", run)
    res = await ctl.control_window(action="resolution", resolution="1280x720")
    assert res["ok"] is True
    assert ["--output", "rdp0", "--mode", "1280x720"] in [args for _, args in fake_x11.calls]
    assert ctl._cached_screen_size == (1280, 720)


async def test_control_window_rejects_invalid_resolution_format(fake_x11, monkeypatch) -> None:
    ctl = make_controller(fake_x11, monkeypatch)
    with pytest.raises(ValueError):
        await ctl.control_window(action="resolution", resolution="huge")


async def test_control_window_reports_unsupported_action_without_raising(fake_x11, monkeypatch) -> None:
    ctl = make_controller(fake_x11, monkeypatch)
    res = await ctl.control_window(window_id=101, action="fullscreen")
    assert res["ok"] is False
    assert "Unsupported" in res["error"]


async def test_resolve_helpers_are_wayland_free(monkeypatch) -> None:
    ctl = X11Controller(display=":42")
    assert ctl.resolve_wayland_display() is None
    assert ctl.resolve_swaysock() is None
    assert ctl.resolve_xwayland_display() == ":42"
    # Static calls (as issued by ChromeLauncher/DesktopAppLauncher) also work.
    assert X11Controller.resolve_wayland_display() is None
    assert X11Controller.resolve_swaysock() is None


def test_x11_controller_is_duck_type_compatible_with_sway() -> None:
    for name in (
        "get_screen_size",
        "get_outputs",
        "list_windows",
        "get_active_window",
        "find_chrome_window",
        "control_window",
        "capture_screenshot",
        "resolve_wayland_display",
        "resolve_swaysock",
        "resolve_xwayland_display",
    ):
        assert hasattr(X11Controller, name), f"X11Controller must implement SwayController.{name}"
    assert issubclass(SwayController, object)
    assert isinstance(X11Controller().default_output, str)


# ---------------------------------------------------------------------------
# X11Controller: screenshots
# ---------------------------------------------------------------------------


async def test_capture_screenshot_fullscreen_uses_pillow(fake_x11, monkeypatch) -> None:
    ctl = make_controller(fake_x11, monkeypatch)
    captured: list[tuple[int, int, int, int]] = []

    async def grab(rx, ry, rw, rh):
        captured.append((rx, ry, rw, rh))
        return png_bytes(rw, rh)

    monkeypatch.setattr(ctl, "_grab_pillow", grab)
    png, dims = await ctl.capture_screenshot()
    assert captured == [(0, 0, 1920, 1080)]
    assert png.startswith(b"\x89PNG")
    assert dims == (1920, 1080)


async def test_capture_screenshot_region_is_cropped_and_clamped(fake_x11, monkeypatch) -> None:
    ctl = make_controller(fake_x11, monkeypatch)
    captured: list[tuple[int, int, int, int]] = []

    async def grab(rx, ry, rw, rh):
        captured.append((rx, ry, rw, rh))
        return png_bytes(rw, rh)

    monkeypatch.setattr(ctl, "_grab_pillow", grab)
    _png, dims = await ctl.capture_screenshot(region=[1900, 1000, 200, 200])
    assert captured == [(1900, 1000, 20, 80)]
    assert dims == (20, 80)


async def test_capture_screenshot_falls_back_to_ffmpeg_then_xwd(fake_x11, monkeypatch) -> None:
    ctl = make_controller(fake_x11, monkeypatch)
    attempts: list[str] = []

    async def pillow(rx, ry, rw, rh):
        attempts.append("pillow")
        return None

    async def ffmpeg(rx, ry, rw, rh):
        attempts.append("ffmpeg")
        return png_bytes(rw, rh)

    async def xwd(rx, ry, rw, rh):
        attempts.append("xwd")
        return png_bytes(rw, rh)

    monkeypatch.setattr(ctl, "_grab_pillow", pillow)
    monkeypatch.setattr(ctl, "_grab_ffmpeg", ffmpeg)
    monkeypatch.setattr(ctl, "_grab_xwd", xwd)
    _png, dims = await ctl.capture_screenshot()
    assert attempts == ["pillow", "ffmpeg"]
    assert dims == (1920, 1080)


async def test_capture_screenshot_never_silently_placeholders(fake_x11, monkeypatch) -> None:
    ctl = make_controller(fake_x11, monkeypatch)

    async def none_grab(rx, ry, rw, rh):
        return None

    for name in ("_grab_pillow", "_grab_ffmpeg", "_grab_xwd"):
        monkeypatch.setattr(ctl, name, none_grab)

    with pytest.raises(RuntimeError):
        await ctl.capture_screenshot()

    png, dims = await ctl.capture_screenshot(region=[0, 0, 40, 30], allow_placeholder=True)
    assert dims == (40, 30)
    assert Image.open(io.BytesIO(png)).size == (40, 30)


# ---------------------------------------------------------------------------
# HumanizedInputClient: X11 transport
# ---------------------------------------------------------------------------

class RecordingXdotool:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    async def __call__(self, args: list[str], timeout: float = 5.0) -> tuple[int, str, str]:
        _ = timeout
        self.calls.append(list(args))
        if args and args[0] == "getmouselocation":
            return (0, "X=111\nY=222\n", "")
        return (0, "", "")


@pytest.fixture()
def x11_input(monkeypatch) -> tuple[HumanizedInputClient, RecordingXdotool]:
    client = HumanizedInputClient(backend="x11", display=":10", rng_seed=7)
    rec = RecordingXdotool()
    monkeypatch.setattr(client, "_run_xdotool", rec)
    return client, rec


def test_x11_backend_detection(monkeypatch) -> None:
    monkeypatch.delenv("GHOSTDESK_BACKEND", raising=False)
    assert x11_backend_enabled(None) is False
    assert x11_backend_enabled("wayland") is False
    assert x11_backend_enabled("x11") is True
    monkeypatch.setenv("GHOSTDESK_BACKEND", " X11 ")
    assert x11_backend_enabled(None) is True
    client = HumanizedInputClient(rng_seed=1)
    assert client.is_x11 is True
    client2 = HumanizedInputClient(backend="wayland", rng_seed=1)
    assert client2.is_x11 is False


def test_filter_x11_clipboard_targets_drops_protocol_atoms() -> None:
    assert filter_x11_clipboard_targets(
        ["TIMESTAMP", "TARGETS", "SAVE_TARGETS", "UTF8_STRING", "text/plain", "text/plain", ""]
    ) == ["UTF8_STRING", "text/plain"]
    assert filter_x11_clipboard_targets([]) == []


def test_x11_keysym_mapping() -> None:
    assert x11_key_event_name("Return") == "Return"
    assert x11_key_event_name("Escape") == "Escape"
    assert x11_key_event_name("BackSpace") == "BackSpace"
    assert x11_key_event_name("Control_L") == "ctrl"
    assert x11_key_event_name("Control_R") == "Control_R"
    assert x11_key_event_name("+") == "plus"
    assert x11_chord_name(["Control_L"], "c") == "ctrl+c"
    assert x11_chord_name(["Control_L", "Shift_L"], "a") == "ctrl+shift+a"
    assert x11_chord_name(["Super_L"], None) == "super"
    assert x11_chord_name([], "Return") == "Return"


async def test_x11_get_pos_reads_mouselocation(x11_input) -> None:
    client, rec = x11_input
    assert await client.get_pos() == (111.0, 222.0)
    assert rec.calls[0] == ["getmouselocation", "--shell"]


async def test_x11_move_to_replays_planned_path_without_inputd(x11_input, monkeypatch) -> None:
    client, rec = x11_input

    async def boom(*args, **kwargs):
        raise AssertionError("wlr-inputd RPC must never be used in X11 mode")

    monkeypatch.setattr(client, "_rpc", boom)
    plan = await client.move_to(900, 500, cadence="fast")
    assert plan["points"], "trajectory planner still drives the movement"

    flat = " ".join(" ".join(c) for c in rec.calls)
    assert "mousemove --sync" in flat
    path_call = [c for c in rec.calls if c and c[0] == "mousemove"]
    assert path_call, "the planned trajectory must be replayed through xdotool"
    chain = path_call[-1]
    moves: list[tuple[int, int]] = []
    for idx, token in enumerate(chain):
        if token == "mousemove" and idx + 3 < len(chain) and chain[idx + 1] == "--sync":
            moves.append((int(chain[idx + 2]), int(chain[idx + 3])))
    assert len(moves) >= 2, "a multi-point Bézier path must produce several mousemove steps"
    last_x, last_y = moves[-1]
    assert abs(last_x - 900) <= 3 and abs(last_y - 500) <= 3
    assert client._cur_x == 900.0 and client._cur_y == 500.0


async def test_x11_click_uses_core_button_numbers(x11_input, monkeypatch) -> None:
    client, rec = x11_input

    async def boom(*args, **kwargs):
        raise AssertionError("wlr-inputd RPC must never be used in X11 mode")

    monkeypatch.setattr(client, "_rpc", boom)
    await client.click(x=400, y=300, button="right", exact=True, cadence="fast")
    assert ["mousedown", "3"] in rec.calls
    assert ["mouseup", "3"] in rec.calls
    assert not any(c[0] in ("mousedown", "mouseup") and c[1] == "1" for c in rec.calls)


async def test_x11_scroll_emits_wheel_buttons(x11_input, monkeypatch) -> None:
    client, rec = x11_input

    async def boom(*args, **kwargs):
        raise AssertionError("wlr-inputd RPC must never be used in X11 mode")

    monkeypatch.setattr(client, "_rpc", boom)
    result = await client.scroll(dy=120.0, unit="px", cadence="fast")
    assert result["steps"] > 0
    assert rec.calls, "wheel scroll must reach xdotool"
    pressed: list[str] = []
    for call in rec.calls:
        for idx, token in enumerate(call):
            if token == "click" and idx + 1 < len(call):
                pressed.append(call[idx + 1])
    assert pressed, "wheel scroll must issue xdotool click commands"
    assert "5" in pressed, "positive dy scrolls down (button 5)"
    assert "4" not in pressed


async def test_x11_press_sends_clearmodifiers_chord(x11_input, monkeypatch) -> None:
    client, rec = x11_input

    async def boom(*args, **kwargs):
        raise AssertionError("wlr-inputd RPC must never be used in X11 mode")

    monkeypatch.setattr(client, "_rpc", boom)
    res = await client.press("Ctrl+A")
    assert res["chord"] == "ctrl+a"
    assert res["ok"] is True
    assert ["key", "--clearmodifiers", "ctrl+a"] in rec.calls
    assert not any(c[0] in ("keydown", "keyup") for c in rec.calls)

    await client.press("Return")
    assert ["key", "--clearmodifiers", "Return"] in rec.calls

    await client.press("A")
    assert ["key", "--clearmodifiers", "shift+a"] in rec.calls, "capital letters keep their implicit Shift"

    await client.press("Ctrl+V", hold_ms=80)
    assert ["keydown", "ctrl"] in rec.calls and ["keydown", "v"] in rec.calls
    assert ["keyup", "v"] in rec.calls and ["keyup", "ctrl"] in rec.calls


async def test_x11_key_down_up_use_keysym_names(x11_input) -> None:
    client, rec = x11_input
    await client.key_down("Control+Shift")
    await client.key_up("all")
    assert ["keydown", "ctrl"] in rec.calls
    assert ["keydown", "shift"] in rec.calls
    assert ["keyup", "shift"] in rec.calls
    assert ["keyup", "ctrl"] in rec.calls
    assert client.held_keys == []


async def test_x11_type_text_ascii_uses_xdotool_type(x11_input, monkeypatch) -> None:
    client, rec = x11_input

    async def boom(*args, **kwargs):
        raise AssertionError("wlr-inputd RPC must never be used in X11 mode")

    monkeypatch.setattr(client, "_rpc", boom)
    res = await client.type_text("hello world", cadence="fast")
    assert res["strategy_used"] == "key"
    typed = [c for c in rec.calls if c[0] == "type"]
    assert typed, "ASCII typing must go through xdotool type"
    cmd = typed[0]
    assert "--clearmodifiers" in cmd
    assert cmd[cmd.index("--") + 1] == "hello world"


async def test_x11_type_text_cjk_pastes_via_clipboard(x11_input, monkeypatch) -> None:
    client, rec = x11_input
    written: list[bytes] = []

    async def boom(*args, **kwargs):
        raise AssertionError("wlr-inputd RPC must never be used in X11 mode")

    monkeypatch.setattr(client, "_rpc", boom)

    async def fake_backup():
        return (False, b"", None)

    async def fake_write(data, mime_type=None):
        written.append(data or b"")
        return True

    monkeypatch.setattr(client, "_backup_wayland_clipboard", fake_backup)
    monkeypatch.setattr(client, "_x11_clipboard_write", fake_write)

    res = await client.type_text("你好世界", cadence="fast")
    assert res["strategy_used"] == "clipboard"
    assert written[0].decode("utf-8") == "你好世界"
    assert ["key", "--clearmodifiers", "ctrl+v"] in rec.calls
    # Clipboard restored after the paste.
    assert written[-1] == b""


async def test_x11_clipboard_prefers_xclip_when_present(x11_input, monkeypatch) -> None:
    client, _rec = x11_input
    recorded: list[tuple[list[str], bytes | None]] = []

    monkeypatch.setattr(
        HumanizedInputClient, "_x11_clipboard_tool", staticmethod(lambda: "/usr/bin/xclip")
    )

    async def fake_cmd(argv, *, stdin_data=None, timeout=4.0):
        recorded.append((list(argv), stdin_data))
        if "TARGETS" in argv:
            return (0, b"TIMESTAMP\nTARGETS\nUTF8_STRING\ntext/plain\n", "")
        if "-o" in argv:
            return (0, "clip".encode(), "")
        return (0, b"", "")

    monkeypatch.setattr(client, "_run_clipboard_cmd", fake_cmd)

    # X11 selection protocol atoms (TIMESTAMP/TARGETS) are not clipboard content.
    assert await client._x11_clipboard_targets() == ["UTF8_STRING", "text/plain"]
    ok, data = await client._x11_clipboard_read("text/plain")
    assert ok and data == b"clip"
    assert await client._x11_clipboard_write(b"hello", "text/plain") is True
    argv, stdin_data = recorded[-1]
    assert argv[:4] == ["/usr/bin/xclip", "-selection", "clipboard", "-i"]
    assert "-t" in argv and stdin_data == b"hello"


# ---------------------------------------------------------------------------
# Daemon wiring
# ---------------------------------------------------------------------------


def test_daemon_uses_x11_controller_when_backend_is_x11(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("GHOSTDESK_BACKEND", "x11")
    monkeypatch.setenv("DISPLAY", ":10")
    monkeypatch.setenv("GHOSTDESK_WORKSPACE_DIR", str(tmp_path / "ws"))
    daemon = GhostDeskDaemon()
    assert isinstance(daemon.sway, X11Controller)
    assert daemon.sway.display == ":10"
    assert daemon.input_client.is_x11 is True
    assert daemon.input_client.display == ":10"
    # Every engine that consumes the window handle sees the same object.
    assert daemon.chrome_launcher.sway is daemon.sway
    assert daemon.verify_engine.sway is daemon.sway
    assert daemon.app_launcher.sway is daemon.sway


def test_daemon_keeps_sway_controller_by_default(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("GHOSTDESK_BACKEND", raising=False)
    monkeypatch.setenv("GHOSTDESK_WORKSPACE_DIR", str(tmp_path / "ws"))
    daemon = GhostDeskDaemon()
    assert isinstance(daemon.sway, SwayController)
    assert daemon.input_client.is_x11 is False


# ---------------------------------------------------------------------------
# TerminalManager: host-native cwd
# ---------------------------------------------------------------------------


def _make_daemon(tmp_path) -> GhostDeskDaemon:
    return GhostDeskDaemon(workspace_dir=str(tmp_path / "ws"))


async def test_terminal_exec_host_native_allows_any_existing_cwd(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("GHOSTDESK_HOST_NATIVE", "1")
    daemon = _make_daemon(tmp_path)
    outside = tmp_path / "outside-workspace"
    outside.mkdir()
    out = await daemon.terminal_exec({"command": "pwd", "cwd": str(outside), "timeout_ms": 5000})
    assert out["ok"] is True, out
    assert out["stdout"].strip() == str(outside.resolve())


async def test_terminal_exec_host_native_rejects_missing_cwd(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("GHOSTDESK_HOST_NATIVE", "1")
    daemon = _make_daemon(tmp_path)
    with pytest.raises(HTTPException) as exc:
        await daemon.terminal_exec(
            {"command": "pwd", "cwd": str(tmp_path / "does-not-exist"), "timeout_ms": 5000}
        )
    assert exc.value.status_code == 400


async def test_terminal_exec_sandbox_still_confines_cwd_to_workspace(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("GHOSTDESK_HOST_NATIVE", raising=False)
    daemon = _make_daemon(tmp_path)
    with pytest.raises(HTTPException) as exc:
        await daemon.terminal_exec({"command": "pwd", "cwd": "/tmp", "timeout_ms": 5000})
    assert exc.value.status_code == 403


async def test_terminal_exec_strips_daemon_token_in_host_native(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("GHOSTDESK_HOST_NATIVE", "1")
    monkeypatch.setenv("GHOSTDESK_DAEMON_TOKEN", "super-secret-token")
    daemon = _make_daemon(tmp_path)
    out = await daemon.terminal_exec(
        {"command": 'echo "${GHOSTDESK_DAEMON_TOKEN:-MISSING}"', "timeout_ms": 5000}
    )
    assert out["ok"] is True, out
    assert out["stdout"].strip() == "MISSING"


# ---------------------------------------------------------------------------
# ChromeLauncher: X11 ozone hint & Flatpak discovery
# ---------------------------------------------------------------------------


def _launcher(tmp_path) -> launcher_mod.ChromeLauncher:
    return launcher_mod.ChromeLauncher(
        profile_dir=str(tmp_path / "profile"),
        download_dir=str(tmp_path / "downloads"),
        sway=X11Controller(display=":10"),
    )


def test_chrome_launcher_uses_x11_ozone_hint(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("GHOSTDESK_BACKEND", "x11")
    monkeypatch.delenv("GHOSTDESK_CHROME_OZONE", raising=False)
    monkeypatch.setattr(launcher_mod, "find_chrome_binary", lambda: "/usr/bin/google-chrome")
    cmd = _launcher(tmp_path).build_command_args(mode="zero_cdp")
    assert "--ozone-platform-hint=x11" in cmd
    assert "--ozone-platform-hint=wayland" not in cmd


def test_chrome_launcher_keeps_wayland_ozone_hint_by_default(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("GHOSTDESK_BACKEND", raising=False)
    monkeypatch.delenv("GHOSTDESK_CHROME_OZONE", raising=False)
    monkeypatch.setattr(launcher_mod, "find_chrome_binary", lambda: "/usr/bin/google-chrome")
    cmd = _launcher(tmp_path).build_command_args(mode="zero_cdp")
    assert "--ozone-platform-hint=wayland" in cmd


def test_find_flatpak_chrome_uses_exported_wrapper(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(launcher_mod.shutil, "which", lambda name: "/usr/bin/flatpak" if name == "flatpak" else None)
    monkeypatch.setattr(
        launcher_mod.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout="com.google.Chrome", stderr=""),
    )
    monkeypatch.setattr(
        launcher_mod.os.path,
        "expanduser",
        lambda p: "/var/lib/flatpak/exports/bin/com.google.Chrome",
    )
    monkeypatch.setattr(launcher_mod.os, "access", lambda path, mode: True)
    assert launcher_mod.find_flatpak_chrome() == "/var/lib/flatpak/exports/bin/com.google.Chrome"


def test_find_flatpak_chrome_returns_none_when_not_installed(monkeypatch) -> None:
    monkeypatch.setattr(launcher_mod.shutil, "which", lambda name: "/usr/bin/flatpak" if name == "flatpak" else None)
    monkeypatch.setattr(
        launcher_mod.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=1, stdout="", stderr="not installed"),
    )
    assert launcher_mod.find_flatpak_chrome() is None


def test_find_chrome_binary_error_mentions_flatpak_and_override(monkeypatch) -> None:
    monkeypatch.delenv("GHOSTDESK_CHROME_BIN", raising=False)
    monkeypatch.setattr(launcher_mod.shutil, "which", lambda name: None)
    monkeypatch.setattr(launcher_mod.os, "access", lambda path, mode: False)
    monkeypatch.setattr(launcher_mod, "find_flatpak_chrome", lambda: None)
    with pytest.raises(FileNotFoundError) as exc:
        launcher_mod.find_chrome_binary()
    message = str(exc.value)
    assert "flatpak" in message.lower() or "Flatpak" in message
    assert "GHOSTDESK_CHROME_BIN" in message


# ---------------------------------------------------------------------------
# Optional read-only live probes on the real display (never sends input)
# ---------------------------------------------------------------------------


LIVE = os.environ.get("GHOSTDESK_X11_LIVE_TESTS", "").strip() == "1"


@pytest.mark.skipif(not LIVE, reason="set GHOSTDESK_X11_LIVE_TESTS=1 for read-only X11 probes")
async def test_live_x11_screen_size_and_screenshot_are_read_only() -> None:
    display = os.environ.get("DISPLAY", ":10")
    if not os.path.exists("/tmp/.X11-unix/X" + display.split(":")[-1].split(".")[0]):
        pytest.skip(f"{display} is not available")
    ctl = X11Controller(display=display)
    width, height = await ctl.get_screen_size()
    assert width > 0 and height > 0
    png, dims = await ctl.capture_screenshot()
    assert png.startswith(b"\x89PNG")
    assert dims == (width, height)
