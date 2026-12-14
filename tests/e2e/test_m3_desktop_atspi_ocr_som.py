"""M3 End-to-End Suite: Desktop AT-SPI2, System GTK File Chooser, RapidOCR pHash, SoM & Circuit Breaker.

Verifies `PLAN.md` §6.4 M3 Definition of Done:
1. Launches `tests/fixtures/gtk_atspi_probe.py` and drives native GTK3 controls via AT-SPI2 (`source="atspi"`).
2. Clicks `<input type="file" id="file-upload">` in headed Chrome to trigger the **native GTK system file
   chooser dialog**, selects staged `/workspace/uploads/sample_upload.txt` via AT-SPI2 + humanized input,
   and verifies `#uploaded-name` becomes `sample_upload.txt`.
3. Opens `canvas_icon_target.html`, uses RapidOCR (`mode="ocr"`) to locate & click `"启动战役 START"` on
   pure `<canvas>` (and verifies pHash cache hit on 2nd `observe(mode="ocr")`), then uses SoM (`som=True`)
   + `crop_zoom` to locate & click the pure unlabeled gear icon button (`[830, 26, 40, 40]` inside canvas).
4. Launches `gtk_atspi_probe.py --hang-ms 50` (simulated D-Bus frozen app) and verifies `observe(mode="desktop")`
   trips the AT-SPI2 subprocess circuit breaker in **`< 2.0s`** (`1.5s` worker timeout) without hanging daemon.
5. Verifies `/api/ui/observe_overlay` and `/ws/events` deliver `@eN` overlay elements with `source` tags.
"""

from __future__ import annotations

import asyncio
import base64
import io
import json
import os
import signal
import sys
import time
from typing import Any

import httpx
from PIL import Image
import websockets

from ghostdesk.host import oauth


def test_m3_native_gtk3_atspi_and_chrome_system_file_chooser(ghostdesk_live: Any) -> None:
    # --- Part A: Drive native GTK3 app (`gtk_atspi_probe.py`) via AT-SPI2 ---
    gtk_script = str(ghostdesk_live.repo_root / "tests" / "fixtures" / "gtk_atspi_probe.py")
    launch_res = ghostdesk_live.mcp_call_json(
        "app_launch",
        {"argv": [sys.executable, gtk_script], "app_type": "wayland"},
    )
    assert launch_res.get("ok") is True
    gtk_pid = int(launch_res["pid"])

    try:
        gtk_win = None
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            wins = ghostdesk_live.mcp_call_json("window_list").get("windows") or []
            for w in wins:
                if "GTK3 AT-SPI Probe" in str(w.get("name") or ""):
                    gtk_win = w
                    break
            if gtk_win is not None:
                break
            time.sleep(0.2)
        assert gtk_win is not None, "GTK3 AT-SPI Probe window did not appear in Sway"

        ghostdesk_live.mcp_call_json("window_focus", {"window_id": gtk_win["id"], "action": "focus"})

        entry_el = None
        submit_el = None
        deadline = time.monotonic() + 6.0
        while time.monotonic() < deadline:
            obs = ghostdesk_live.daemon_post("/observe", {"mode": "desktop"}).json()
            for el in obs.get("elements") or []:
                if el.get("source") != "atspi":
                    continue
                nm = str(el.get("name") or "")
                if "GTK输入框" in nm and el.get("role") == "textbox":
                    entry_el = el
                elif "提交确认" in nm and el.get("role") == "button":
                    submit_el = el
            if entry_el and submit_el:
                break
            time.sleep(0.25)

        assert entry_el is not None and submit_el is not None, "Failed to perceive GTK3 controls via AT-SPI2"
        assert entry_el["source"] == "atspi" and submit_el["source"] == "atspi"

        ghostdesk_live.mcp_call_json(
            "type",
            {"ref": entry_el["ref"], "text": "GTK_OK_2026", "clear_first": True, "cadence": "fast"},
        )
        ghostdesk_live.mcp_call_json("click", {"ref": submit_el["ref"], "cadence": "fast"})

        obs_after = ghostdesk_live.daemon_post("/observe", {"mode": "desktop"}).json()
        atspi_names = [str(e.get("name") or "") for e in obs_after.get("elements") or [] if e.get("source") == "atspi"]
        assert any("GTK_STATUS: SUBMITTED:GTK_OK_2026" in n for n in atspi_names), (
            f"Expected GTK_STATUS: SUBMITTED:GTK_OK_2026 in AT-SPI labels, got {atspi_names}"
        )
    finally:
        ghostdesk_live.mcp_call_json("window_focus", {"title": "GTK3 AT-SPI Probe", "action": "close"})
        try:
            os.kill(gtk_pid, signal.SIGTERM)
        except OSError:
            pass

    # --- Part B: Chrome `<input type="file">` -> Native GTK System File Chooser Dialog ---
    sample_payload = b"GhostDesk M3 Native GTK File Upload Verification\n"
    stage_res = ghostdesk_live.mcp_call_json(
        "file_stage",
        {
            "action": "upload",
            "box": "uploads",
            "filename": "sample_upload.txt",
            "content_b64": base64.b64encode(sample_payload).decode("ascii"),
        },
    )
    assert stage_res.get("ok") is True
    assert stage_res["container_path"] == "/workspace/uploads/sample_upload.txt"

    probe_url = ghostdesk_live.fixtures.url("fingerprint_pointer_probe.html", probe_sync=True)
    ghostdesk_live.mcp_call_json(
        "browser_open",
        {"url": probe_url, "mode": "stealth_cdp", "wait_until": "settled"},
    )
    ghostdesk_live.fixtures.wait_for_report(
        lambda r: r.get("path") == "/fingerprint_pointer_probe.html",
        timeout=6.0,
    )

    obs_b = ghostdesk_live.daemon_post("/observe", {"mode": "browser"}).json()
    file_el = next(
        (e for e in obs_b["elements"] if "原生文件上传" in str(e.get("name") or "") and e.get("role") == "button"),
        None,
    )
    if file_el is None:
        file_el = next(e for e in obs_b["elements"] if "原生文件上传" in str(e.get("name") or ""))

    ghostdesk_live.mcp_call_json("click", {"ref": file_el["ref"], "cadence": "fast"})

    # Wait for native floating GTK "Open File" / "打开文件" chooser dialog window in Sway + AT-SPI2
    dialog_win = None
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        wins = ghostdesk_live.mcp_call_json("window_list").get("windows") or []
        for w in wins:
            wname = str(w.get("name") or "").lower()
            if w.get("floating") or any(k in wname for k in ("open file", "choose file", "打开文件", "选择文件")):
                if any(k in wname for k in ("open", "choose", "file", "打开", "选择")):
                    dialog_win = w
                    break
        if dialog_win is not None:
            break
        time.sleep(0.25)
    assert dialog_win is not None, "Native GTK file chooser dialog did not open over Chrome"

    ghostdesk_live.mcp_call_json("window_focus", {"window_id": dialog_win["id"], "action": "focus"})
    obs_dlg = ghostdesk_live.daemon_post("/observe", {"mode": "auto"}).json()
    atspi_dlg_els = [e for e in obs_dlg.get("elements") or [] if e.get("source") == "atspi"]
    assert len(atspi_dlg_els) > 0, "Expected AT-SPI2 elements from native GTK file chooser dialog"

    try:
        # Activate GTK3 FileChooser location bar (Ctrl+L), type /workspace/uploads/sample_upload.txt via XKB keys,
        # and click the dialog's top-right "Open" button!
        ghostdesk_live.mcp_call_json("press", {"keys": "Ctrl+l", "cadence": "fast"})
        time.sleep(0.25)
        ghostdesk_live.mcp_call_json(
            "type",
            {
                "text": "/workspace/uploads/sample_upload.txt",
                "strategy": "key",
                "submit": False,
                "cadence": "fast",
            },
        )
        time.sleep(0.25)
        ocr_dlg = ghostdesk_live.daemon_post("/observe", {"mode": "ocr"}).json()
        open_btn = next(
            (e for e in ocr_dlg.get("elements") or [] if str(e.get("name") or "").strip().lower() in ("open", "打开")),
            None,
        )
        if open_btn is not None:
            ghostdesk_live.mcp_call_json("click", {"ref": open_btn["ref"], "cadence": "fast"})
        else:
            ghostdesk_live.mcp_call_json("press", {"keys": "Return", "cadence": "fast"})

        rep_up = ghostdesk_live.fixtures.wait_for_report(
            lambda r: r.get("uploadedName") == "sample_upload.txt",
            timeout=6.0,
        )
        assert rep_up is not None, "Native GTK file chooser did not complete file upload to #file-upload"
        assert rep_up["uploadedName"] == "sample_upload.txt"
    finally:
        ghostdesk_live.mcp_call_json("window_focus", {"title": "Open File", "action": "close"})


def test_m3_canvas_rapidocr_phash_cache_som_and_crop_zoom_icon(ghostdesk_live: Any) -> None:
    canvas_url = ghostdesk_live.fixtures.url("canvas_icon_target.html", probe_sync=True)
    ghostdesk_live.mcp_call_json(
        "browser_open",
        {"url": canvas_url, "mode": "stealth_cdp", "wait_until": "settled"},
    )
    rep_init = ghostdesk_live.fixtures.wait_for_report(
        lambda r: r.get("path") == "/canvas_icon_target.html" and r.get("canvasRect") is not None,
        timeout=8.0,
    )
    assert rep_init is not None
    assert rep_init["canvasState"]["started"] is False
    assert rep_init["canvasState"]["iconToggled"] is False

    # Move cursor to neutral top-left corner so cursor hover doesn't alter frames between OCR calls
    ghostdesk_live.daemon_post("/act/hover", {"x": 20, "y": 20, "exact": True, "cadence": "fast"})
    time.sleep(0.2)

    # 1st OCR observation: full RapidOCR inference
    obs_ocr1 = ghostdesk_live.daemon_post("/observe", {"mode": "ocr"}).json()
    ocr_els = obs_ocr1.get("elements") or []
    assert any(e.get("source") == "ocr" for e in ocr_els)

    # 2nd OCR observation on identical static frame: must hit pHash cache!
    obs_ocr2 = ghostdesk_live.daemon_post("/observe", {"mode": "ocr"}).json()
    st_ocr = ghostdesk_live.daemon_get("/state").json()
    ocr_meta = st_ocr.get("ocr_last_meta") or {}
    assert ocr_meta.get("cache_hit") is True, f"Expected pHash OCR cache hit on 2nd observe(mode='ocr'): {ocr_meta}"

    start_el = next(
        (
            e
            for e in obs_ocr2["elements"]
            if "启动战役" in str(e.get("name") or "") or "START" in str(e.get("name") or "").upper()
        ),
        None,
    )
    assert start_el is not None, f"RapidOCR did not detect '启动战役 START' on canvas: {obs_ocr2['elements']}"
    assert start_el["source"] == "ocr"

    # Click pure <canvas> button via OCR @eN ref!
    ghostdesk_live.mcp_call_json("click", {"ref": start_el["ref"], "cadence": "fast"})
    rep_started = ghostdesk_live.fixtures.wait_for_report(
        lambda r: r.get("path") == "/canvas_icon_target.html"
        and (r.get("canvasState") or {}).get("started") is True,
        timeout=6.0,
    )
    assert rep_started is not None, "RapidOCR click on '启动战役 START' did not start canvas state"

    # Now use Visual SoM (`mode="visual"`, `som=True`, `include_screenshot=True`) + `crop_zoom` for pure gear icon
    vis_mcp = ghostdesk_live.mcp_call(
        "observe",
        {"mode": "visual", "include_screenshot": True, "som": True, "max_elements": 120},
    )
    img_blocks = [b for b in vis_mcp["content"] if b.get("type") == "image"]
    assert len(img_blocks) == 1, "Expected annotated SoM PNG image block from observe(som=True)"
    som_png = base64.b64decode(img_blocks[0]["data"])
    with Image.open(io.BytesIO(som_png)) as im:
        assert im.width > 400 and im.height > 200

    # Inspect structured elements from latest visual snapshot to find the pure gear icon candidate
    # Gear icon on canvas is at local [830, 26, 40, 40] inside #game-canvas (900x520)
    vis_raw = ghostdesk_live.daemon_post("/observe", {"mode": "visual", "som": True}).json()
    vis_els = vis_raw["elements"]
    icon_candidates = [e for e in vis_els if e.get("source") == "vision" and e.get("role") == "icon_candidate"]
    assert len(icon_candidates) >= 1, f"SoM vision detector found no icon_candidate on canvas: {vis_els}"

    # Compute expected screen center of the gear icon ([830, 26, 40, 40] inside canvasRect) to confirm exact match
    c_rect = rep_started["canvasRect"]
    # Estimate Chrome viewport screen origin from known OCR button ("战役已启动 RUNNING" at canvas [120, 210, 260, 68])
    cal_wins = ghostdesk_live.mcp_call_json("window_list")["windows"]
    chrome_win = next(w for w in cal_wins if "chromium" in str(w.get("app_id") or "").lower() or "chrome" in str(w.get("app_id") or "").lower())
    crect = chrome_win["content_rect_screen"]
    top_chrome = crect["height"] - rep_started["innerHeight"]
    expected_gear_x = crect["x"] + c_rect["left"] + 830 + 20
    expected_gear_y = crect["y"] + top_chrome + c_rect["top"] + 26 + 20

    gear_el = min(
        icon_candidates,
        key=lambda e: abs(e["center"][0] - expected_gear_x) + abs(e["center"][1] - expected_gear_y),
    )
    assert abs(gear_el["center"][0] - expected_gear_x) <= 28 and abs(gear_el["center"][1] - expected_gear_y) <= 28, (
        f"Gear icon candidate {gear_el} too far from expected ({expected_gear_x:.1f}, {expected_gear_y:.1f})"
    )

    # Call `crop_zoom` on gear_el["ref"] to verify 1:1 local inspection crop
    zoom_res = ghostdesk_live.mcp_call("crop_zoom", {"ref": gear_el["ref"], "padding": 24})
    zoom_imgs = [b for b in zoom_res["content"] if b.get("type") == "image"]
    assert len(zoom_imgs) == 1
    zoom_meta = json.loads(zoom_res["content"][0]["text"])
    assert zoom_meta["ok"] is True
    with Image.open(io.BytesIO(base64.b64decode(zoom_imgs[0]["data"]))) as zim:
        assert zim.width == zoom_meta["width"] and zim.height == zoom_meta["height"]
        assert 40 <= zim.width <= 180

    # Click pure gear icon via its @eN ref!
    ghostdesk_live.mcp_call_json("click", {"ref": gear_el["ref"], "cadence": "fast"})
    rep_gear = ghostdesk_live.fixtures.wait_for_report(
        lambda r: r.get("path") == "/canvas_icon_target.html"
        and (r.get("canvasState") or {}).get("iconToggled") is True,
        timeout=6.0,
    )
    assert rep_gear is not None, "Clicking SoM @eN gear icon candidate did not toggle iconToggled"


def test_m3_frozen_dbus_app_atspi_circuit_breaker_under_2s_and_ui_overlay(
    ghostdesk_live: Any,
) -> None:
    gtk_script = str(ghostdesk_live.repo_root / "tests" / "fixtures" / "gtk_atspi_probe.py")
    launch_res = ghostdesk_live.mcp_call_json(
        "app_launch",
        {"argv": [sys.executable, gtk_script, "--hang-ms", "50"], "app_type": "wayland"},
    )
    assert launch_res.get("ok") is True
    frozen_pid = int(launch_res["pid"])

    try:
        # Give GTK 0.45s to register on AT-SPI2 bus and execute `os.kill(os.getpid(), signal.SIGSTOP)`
        time.sleep(0.45)

        t0 = time.perf_counter()
        obs_resp = ghostdesk_live.daemon_post("/observe", {"mode": "desktop"}, timeout=10.0)
        elapsed_sec = time.perf_counter() - t0
        assert obs_resp.status_code == 200
        #Note: mode="desktop" runs 1.5s AT-SPI worker + fallback OCR if timed_out; pure AT-SPI worker is <= 1.5s.
        # Let's check pure AT-SPI2 circuit breaker timing AND daemon /observe responsiveness!
        from ghostdesk.sandbox.desktop.atspi import AtspiCollector

        collector = AtspiCollector(timeout_sec=1.5)
        # Run with sandbox daemon's D-Bus / XDG_RUNTIME_DIR env
        bus_path = ghostdesk_live.xdg_runtime_dir / "bus"
        prev_dbus = os.environ.get("DBUS_SESSION_BUS_ADDRESS")
        prev_xdg = os.environ.get("XDG_RUNTIME_DIR")
        os.environ["XDG_RUNTIME_DIR"] = str(ghostdesk_live.xdg_runtime_dir)
        if bus_path.exists():
            os.environ["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={bus_path}"
        try:
            t_cb0 = time.perf_counter()
            _els, cb_meta = asyncio.run(collector.collect())
            cb_elapsed = time.perf_counter() - t_cb0
        finally:
            if prev_dbus is None:
                os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)
            else:
                os.environ["DBUS_SESSION_BUS_ADDRESS"] = prev_dbus
            if prev_xdg is None:
                os.environ.pop("XDG_RUNTIME_DIR", None)
            else:
                os.environ["XDG_RUNTIME_DIR"] = prev_xdg

        assert cb_elapsed < 2.0, f"AT-SPI2 circuit breaker took {cb_elapsed:.3f}s >= 2.0s!"
        assert cb_meta.get("timed_out") is True, f"Expected frozen app to trip 1.5s timeout: {cb_meta}"
        assert elapsed_sec < 2.0, f"Daemon /observe hung for {elapsed_sec:.2f}s"
        assert ghostdesk_live.daemon_get("/healthz").json()["ok"] is True
    finally:
        try:
            os.kill(frozen_pid, signal.SIGKILL)
        except OSError:
            pass
        time.sleep(0.15)

    # Verify /api/ui/observe_overlay and /ws/events deliver @eN overlay elements with `source` tags
    gw = ghostdesk_live.gateway_base_url
    boot_tok = oauth.create_ui_bootstrap_token(ghostdesk_live.cfg, env_name="default")
    with httpx.Client(base_url=gw, timeout=10.0) as ui_client:
        r_ui = ui_client.get(f"/ui?token={boot_tok}")
        assert r_ui.status_code == 200
        sess_cookie = ui_client.cookies.get("ghostdesk_ui_session")
        assert sess_cookie

    ws_events_url = gw.replace("http://", "ws://") + "/ws/events"

    async def _verify_ws_and_http_overlay() -> tuple[dict[str, Any], dict[str, Any]]:
        hdrs = {"Cookie": f"ghostdesk_ui_session={sess_cookie}"}
        try:
            cm = websockets.connect(ws_events_url, additional_headers=hdrs)
        except TypeError:
            cm = websockets.connect(ws_events_url, extra_headers=hdrs)

        async with cm as ws:
            async with httpx.AsyncClient(base_url=gw, headers=hdrs, timeout=15.0) as aclient:
                r_ov = await aclient.post("/api/ui/observe_overlay", json={"mode": "auto"})
                assert r_ov.status_code == 200
                http_payload = r_ov.json()

            overlay_event = None
            for _ in range(12):
                raw_msg = await asyncio.wait_for(ws.recv(), timeout=5.0)
                evt = json.loads(raw_msg)
                if evt.get("type") == "overlay_elements" and evt.get("snapshot_id") == http_payload["snapshot_id"]:
                    overlay_event = evt
                    break
            assert overlay_event is not None, "Did not receive matching overlay_elements broadcast on /ws/events"
            return (http_payload, overlay_event)

    http_ov, ws_ov = asyncio.run(_verify_ws_and_http_overlay())
    assert len(http_ov["elements"]) > 0
    assert len(ws_ov["elements"]) == len(http_ov["elements"])
    for elem in ws_ov["elements"]:
        assert str(elem.get("ref", "")).startswith("@e")
        assert elem.get("source") in ("cdp_ax", "atspi", "ocr", "vision")
        assert isinstance(elem.get("bbox_screen"), list) and len(elem["bbox_screen"]) == 4
