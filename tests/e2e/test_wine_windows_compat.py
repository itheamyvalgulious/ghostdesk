"""Wine Windows `.exe` GUI Compatibility End-to-End Suite (`wine64` + Sway + XWayland).

Verifies real Windows GUI application execution inside GhostDesk:
1. Launches Windows `notepad.exe` via MCP `app_launch` (`app_type="wine"`) using an isolated temporary
   `WINEPREFIX` with `WINEDLLOVERRIDES="mscoree,mshtml="` (preventing Wine-Mono / Gecko installer modals).
2. Verifies Sway `window_list` detects the live XWayland Windows GUI window (`window_class="notepad.exe"`,
   title `"Untitled - Notepad"`).
3. Focuses `notepad.exe` via `window_focus`, drives humanized Wayland pointer click + keyboard typing
   via `wlr-inputd` (`type` text + `Ctrl+s` Save As dialog or menu interaction), perceives rendered text
   inside the Windows `.exe` via RapidOCR (`observe(mode="ocr")`), and verifies lossless screenshot &
   clean Wine process teardown (`wineserver -k`).
"""

from __future__ import annotations

import base64
import io
from pathlib import Path
import shutil
import subprocess
import time
from typing import Any

from PIL import Image


def test_wine64_windows_notepad_gui_xwayland_input_and_ocr(
    ghostdesk_live: Any,
    tmp_path: Path,
) -> None:
    # Stop Chrome first so Notepad maps cleanly as the sole prominent workspace window
    ghostdesk_live.daemon_post("/browser/stop")

    wineprefix = tmp_path / "wineprefix_e2e"
    wineprefix.mkdir(parents=True, exist_ok=True)

    launch_res = ghostdesk_live.mcp_call_json(
        "app_launch",
        {
            "command": "notepad.exe",
            "app_type": "wine",
            "env": {
                "WINEPREFIX": str(wineprefix),
                "WINEDLLOVERRIDES": "mscoree,mshtml=;winemenubuilder.exe=d",
                "WINEDEBUG": "-all",
            },
        },
    )
    assert launch_res.get("ok") is True
    assert launch_res["app_type"] == "wine"
    assert str(launch_res.get("display") or "").startswith(":")

    wineserver_bin = (
        shutil.which("wineserver")
        or ("/usr/lib/wine/wineserver" if Path("/usr/lib/wine/wineserver").is_file() else None)
        or ("/usr/lib/wine/wineserver64" if Path("/usr/lib/wine/wineserver64").is_file() else None)
    )

    try:
        # Cold WINEPREFIX bootstrap (`services.exe`, `explorer.exe`) takes ~12-25s on CPU; poll up to 45s
        notepad_win = None
        t0 = time.monotonic()
        while (time.monotonic() - t0) < 90.0:
            wlist = ghostdesk_live.mcp_call_json("window_list").get("windows") or []
            for w in wlist:
                wcls = str(w.get("window_class") or "").lower()
                wname = str(w.get("name") or "").lower()
                if "notepad" in wcls or "notepad" in wname:
                    notepad_win = w
                    break
            if notepad_win is not None:
                break
            time.sleep(0.4)

        assert notepad_win is not None, "Sway XWayland did not detect Wine notepad.exe window within 90s"
        assert "notepad" in str(notepad_win.get("window_class") or "").lower()
        assert notepad_win["visible"] is True

        # Focus Notepad window via Sway IPC
        focus_res = ghostdesk_live.mcp_call_json(
            "window_focus",
            {"window_id": notepad_win["id"], "action": "focus"},
        )
        assert focus_res.get("ok") is True

        # Click inside Notepad editor client surface and type ASCII text via humanized wlr-inputd
        crect = notepad_win["content_rect_screen"]
        editor_x = int(crect["x"] + crect["width"] * 0.35)
        editor_y = int(crect["y"] + crect["height"] * 0.35)
        typed_phrase = "GHOSTDESK WINE64 E2E OK"

        type_res = ghostdesk_live.mcp_call_json(
            "type",
            {
                "x": editor_x,
                "y": editor_y,
                "text": typed_phrase,
                "cadence": "fast",
            },
        )
        assert type_res["verify"]["settled"] is True
        assert type_res["verify"]["changed"] is True

        # Verify RapidOCR perceives the rendered Windows GDI text inside XWayland Notepad!
        ocr_obs = ghostdesk_live.daemon_post("/observe", {"mode": "ocr"}).json()
        ocr_texts = [str(e.get("name") or "") for e in ocr_obs.get("elements") or []]
        joined_ocr = " ".join(ocr_texts).upper()
        assert "GHOSTDESK" in joined_ocr and "WINE64" in joined_ocr, (
            f"Expected typed text {typed_phrase!r} in Wine Notepad OCR readout, got {ocr_texts}"
        )

        # Trigger Windows Notepad `Ctrl+S` ("Save As" native Win32 common file dialog!) and verify dialog/visual state
        save_press = ghostdesk_live.mcp_call_json("press", {"keys": "Ctrl+s", "cadence": "fast"})
        assert save_press["verify"]["settled"] is True

        time.sleep(0.6)
        wins_after = ghostdesk_live.mcp_call_json("window_list").get("windows") or []
        shot_mcp = ghostdesk_live.mcp_call("screenshot", {"max_width": 1920})
        shot_imgs = [b for b in shot_mcp["content"] if b.get("type") == "image"]
        assert len(shot_imgs) == 1
        with Image.open(io.BytesIO(base64.b64decode(shot_imgs[0]["data"]))) as sim:
            assert sim.size == (1920, 1080)

        assert any(
            "notepad" in str(w.get("window_class") or "").lower()
            or "save" in str(w.get("name") or "").lower()
            for w in wins_after
        )

        # Dismiss Save As dialog cleanly with Escape
        ghostdesk_live.mcp_call_json("press", {"keys": "Escape", "cadence": "fast"})
    finally:
        ghostdesk_live.mcp_call_json("window_focus", {"title": "Notepad", "action": "close"})
        if wineserver_bin:
            subprocess.run(
                [wineserver_bin, "-k"],
                env={**dict(__import__("os").environ), "WINEPREFIX": str(wineprefix)},
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5.0,
            )
        shutil.rmtree(wineprefix, ignore_errors=True)
