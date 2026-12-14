"""M2 Smoke Suite: Stealth Pipe-CDP Browser, Zero-JS Perception, <=1.0px Accuracy & Zero-CDP Mode.

Verifies `PLAN.md` §6.4 M2 Definition of Done:
1. `ss -tlnp` shows ZERO `9222` or Chrome debugging TCP ports, and `cdp_sent_methods` contains ZERO
   `Runtime.enable` or `Debugger.enable`.
2. Shadow DOM (`#shadow-btn` -> `SHADOW_CLICKED`), `<iframe id="child-frame">` (`#iframe-btn` ->
   `IFRAME_CLICKED`), multi-tab (`browser_open(new_tab=True)`, `browser_tabs`, `browser_switch_tab`),
   and download tracking (`#download-btn` -> `probe_artifact.txt` in `browser_downloads`).
3. Measures `@eN` structured `bbox_screen` center vs actual DOM `getBoundingClientRect` click reception
   across a 6-target `1920x1080` grid and verifies **mean coordinate error <= 1.0 px**!
4. Switches to `mode="zero_cdp"` and verifies Chrome runs with zero debugging flags (`--remote-debugging-pipe`
   absent) while GhostDesk perceives via AT-SPI2/OCR and interacts via humanized Wayland input.
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import statistics
import subprocess
import time
from typing import Any


def _find_el(elements: list[dict[str, Any]], text: str, role: str | None = None) -> dict[str, Any]:
    t_low = text.lower()
    for el in elements:
        if role and el.get("role") != role:
            continue
        if t_low in str(el.get("name") or "").lower():
            return el
    raise AssertionError(f"Element {text!r} (role={role}) not found in {[e.get('name') for e in elements]}")


def test_m2_zero_debug_tcp_port_zero_runtime_enable_shadow_iframe_tabs_downloads(
    ghostdesk_live: Any,
) -> None:
    probe_url = ghostdesk_live.fixtures.url("fingerprint_pointer_probe.html", probe_sync=True)
    open_res = ghostdesk_live.mcp_call_json(
        "browser_open",
        {"url": probe_url, "mode": "stealth_cdp", "wait_until": "settled"},
    )
    assert open_res.get("ok") is True

    # 1. Verify ss -tlnp / kernel /proc/net/tcp{,6} shows ZERO 9222 or Chrome/Chromium TCP listening ports
    ss_bin = shutil.which("ss") or ("/usr/sbin/ss" if Path("/usr/sbin/ss").is_file() else None)
    if ss_bin:
        ss_out = subprocess.check_output([ss_bin, "-tlnp"], text=True, stderr=subprocess.STDOUT)
        assert ":9222 " not in ss_out and ":9222\t" not in ss_out, f"Port 9222 found in ss -tlnp:\n{ss_out}"
        for line in ss_out.splitlines():
            low = line.lower()
            assert "chromium" not in low and "google-chrome" not in low, (
                f"Chrome unexpectedly opened a TCP listening socket:\n{line}"
            )

    # Direct kernel verification across /proc/net/tcp & /proc/net/tcp6 (state 0x0A == TCP_LISTEN)
    listen_inodes: dict[str, int] = {}
    for net_file in ("/proc/net/tcp", "/proc/net/tcp6"):
        if Path(net_file).is_file():
            for ln in Path(net_file).read_text(encoding="utf-8", errors="ignore").splitlines()[1:]:
                parts = ln.split()
                if len(parts) >= 10 and parts[3].upper() == "0A":
                    port_hex = parts[1].split(":")[-1]
                    port_num = int(port_hex, 16)
                    assert port_num != 9222, f"Port 9222 TCP listener found in {net_file}: {ln}"
                    listen_inodes[parts[9]] = port_num

    for proc_dir in Path("/proc").iterdir():
        if not proc_dir.name.isdigit():
            continue
        try:
            comm = (proc_dir / "comm").read_text(encoding="utf-8", errors="ignore").strip().lower()
            if "chrom" not in comm:
                continue
            for fd_entry in (proc_dir / "fd").iterdir():
                link = os.readlink(fd_entry)
                if link.startswith("socket:[") and link.endswith("]"):
                    ino = link[8:-1]
                    assert ino not in listen_inodes, (
                        f"Chrome PID {proc_dir.name} ({comm}) listening on TCP port {listen_inodes[ino]}"
                    )
        except OSError:
            continue

    # 2. Observe structured browser tree (piercing Shadow DOM + same-origin iframe)
    raw_obs = ghostdesk_live.daemon_post("/observe", {"mode": "browser"}).json()
    elements = raw_obs["elements"]

    # Verify sent_methods_log contains ZERO Runtime.enable / Debugger.enable
    st = ghostdesk_live.daemon_get("/state").json()
    sent_methods = st.get("cdp_sent_methods") or []
    assert len(sent_methods) > 0, "Expected Pipe-CDP methods to be recorded in stealth_cdp mode"
    for forbidden_cdp in ("Runtime.enable", "Runtime.evaluate", "Debugger.enable", "Console.enable"):
        assert forbidden_cdp not in sent_methods, f"Forbidden CDP method {forbidden_cdp} sent: {sent_methods}"

    # 3. Click Shadow DOM button (#shadow-btn -> SHADOW_CLICKED)
    shadow_el = _find_el(elements, "Shadow DOM 按钮", role="button")
    ghostdesk_live.mcp_call_json("click", {"ref": shadow_el["ref"], "cadence": "fast"})
    rep_shadow = ghostdesk_live.fixtures.wait_for_report(
        lambda r: r.get("shadowBtnText") == "SHADOW_CLICKED"
        and ((r.get("probe") or {}).get("shadowClicked") is True),
        timeout=6.0,
    )
    assert rep_shadow is not None, "Shadow DOM button click failed"

    # 4. Click nested <iframe id="child-frame"> button (#iframe-btn -> IFRAME_CLICKED)
    iframe_el = _find_el(elements, "Iframe 内部按钮", role="button")
    ghostdesk_live.mcp_call_json("click", {"ref": iframe_el["ref"], "cadence": "fast"})
    rep_iframe = ghostdesk_live.fixtures.wait_for_report(
        lambda r: r.get("iframeBtnText") == "IFRAME_CLICKED",
        timeout=6.0,
    )
    assert rep_iframe is not None, "Nested iframe button click failed"

    # 5. Download tracking (#download-btn -> probe_artifact.txt in browser_downloads)
    dl_dir = ghostdesk_live.cfg.downloads_dir
    (dl_dir / "probe_artifact.txt").unlink(missing_ok=True)

    dl_el = _find_el(elements, "下载测试文件", role="link")
    ghostdesk_live.mcp_call_json("click", {"ref": dl_el["ref"], "cadence": "fast"})

    dl_res = ghostdesk_live.mcp_call_json(
        "browser_downloads",
        {"wait_for_new": True, "timeout_ms": 6000},
    )
    dl_names = [f.get("name") or f.get("filename") for f in (dl_res.get("files") or dl_res.get("downloads") or [])]
    assert "probe_artifact.txt" in dl_names, f"probe_artifact.txt missing from browser_downloads: {dl_res}"
    assert (dl_dir / "probe_artifact.txt").read_text(encoding="utf-8") == "GhostDesk Download OK"

    # 6. Multi-tab lifecycle: browser_open(new_tab=True), browser_tabs, browser_switch_tab
    tab2_url = ghostdesk_live.fixtures.url("__test/tab2", probe_sync=False)
    open_t2 = ghostdesk_live.mcp_call_json(
        "browser_open",
        {"url": tab2_url, "new_tab": True, "wait_until": "settled"},
    )
    assert open_t2.get("ok") is True

    tabs_info = ghostdesk_live.mcp_call_json("browser_tabs")
    tabs = tabs_info.get("tabs") or []
    assert len(tabs) >= 2, f"Expected >= 2 tabs, got {tabs_info}"
    assert any("Secondary Tab" in str(t.get("title") or "") or "__test/tab2" in str(t.get("url") or "") for t in tabs)

    probe_tab = next(t for t in tabs if "fingerprint_pointer_probe" in str(t.get("url") or ""))
    sec_tab = next(t for t in tabs if "__test/tab2" in str(t.get("url") or ""))
    sw_res = ghostdesk_live.mcp_call_json("browser_switch_tab", {"tab_id": probe_tab["tab_id"]})
    assert sw_res.get("ok") is True
    close_res = ghostdesk_live.mcp_call_json("browser_switch_tab", {"tab_id": sec_tab["tab_id"], "close": True})
    assert close_res.get("ok") is True

    # Re-verify ZERO Runtime.enable after full Shadow DOM + Iframe + Download + Multi-tab workflow
    sent_after = ghostdesk_live.daemon_get("/state").json().get("cdp_sent_methods") or []
    assert "Runtime.enable" not in sent_after and "Debugger.enable" not in sent_after


def test_m2_coordinate_mapping_mean_error_under_1px_at_1920x1080(
    ghostdesk_live: Any,
) -> None:
    grid_url = ghostdesk_live.fixtures.url("__test/coord_grid", probe_sync=False)
    open_res = ghostdesk_live.mcp_call_json(
        "browser_open",
        {"url": grid_url, "mode": "stealth_cdp", "wait_until": "settled"},
    )
    assert open_res.get("ok") is True

    raw_obs = ghostdesk_live.daemon_post("/observe", {"mode": "browser"}).json()
    assert raw_obs["screen_size"] == [1920, 1080]
    elements = raw_obs["elements"]

    target_labels = [
        "Target Alpha",
        "Target Beta",
        "Target Gamma",
        "Target Delta",
        "Target Epsilon",
        "Target Zeta",
    ]
    for label in target_labels:
        el = _find_el(elements, label, role="button")
        bx, by, bw, bh = el["bbox_screen"]
        cx = bx + bw / 2.0
        cy = by + bh / 2.0
        click_res = ghostdesk_live.daemon_post(
            "/act/click",
            {"x": cx, "y": cy, "exact": True, "cadence": "fast"},
        ).json()
        assert click_res.get("ok") is True

    rep = ghostdesk_live.fixtures.wait_for_report(
        lambda r: r.get("path") == "/__test/coord_grid"
        and len(r.get("coordHits") or []) >= len(target_labels),
        timeout=8.0,
    )
    assert rep is not None, "Did not receive all 6 coordinate calibration hits"
    hits = rep["coordHits"][: len(target_labels)]
    assert len(hits) == len(target_labels)
    assert all(h["trusted"] is True for h in hits)

    errors_px = [float(h["errorPx"]) for h in hits]
    mean_err = statistics.mean(errors_px)
    max_err = max(errors_px)
    assert mean_err <= 1.0, (
        f"Mean @eN bbox_screen -> DOM getBoundingClientRect error {mean_err:.3f}px > 1.0px (hits={hits})"
    )
    assert max_err <= 1.5, f"Max single-target coordinate error {max_err:.3f}px > 1.5px (hits={hits})"


def test_m2_zero_cdp_mode_atspi_ocr_and_humanized_click(
    ghostdesk_live: Any,
) -> None:
    probe_url = ghostdesk_live.fixtures.url("fingerprint_pointer_probe.html", probe_sync=True)
    open_res = ghostdesk_live.mcp_call_json(
        "browser_open",
        {"url": probe_url, "mode": "zero_cdp", "wait_until": "settled"},
    )
    assert open_res.get("ok") is True

    health = ghostdesk_live.daemon_get("/healthz").json()
    assert health["chrome_running"] is True
    assert health["browser_mode"] == "zero_cdp"

    st = ghostdesk_live.daemon_get("/state").json()
    chrome_pid = int(st["chrome_pid"])
    raw_cmd = Path(f"/proc/{chrome_pid}/cmdline").read_bytes().split(b"\x00")
    argv = [a.decode("utf-8", errors="replace") for a in raw_cmd if a]
    assert not any("--remote-debugging" in a for a in argv), f"Debugging flag present in zero_cdp argv: {argv}"
    assert st.get("cdp_sent_methods") == []

    target_el = None
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        raw_obs = ghostdesk_live.daemon_post("/observe", {"mode": "auto"}).json()
        for el in raw_obs.get("elements") or []:
            nm = str(el.get("name") or "")
            if "Hit Target" in nm or "点击采样靶标" in nm:
                target_el = el
                break
        if target_el is not None:
            break
        ocr_obs = ghostdesk_live.daemon_post("/observe", {"mode": "ocr"}).json()
        for el in ocr_obs.get("elements") or []:
            nm = str(el.get("name") or "")
            if "Hit Target" in nm or "点击采样靶标" in nm:
                target_el = el
                break
        if target_el is not None:
            break
        time.sleep(0.35)

    assert target_el is not None, "Zero-CDP perception failed to locate #hit-target via AT-SPI2 or RapidOCR"
    assert target_el["source"] in ("atspi", "ocr")

    ghostdesk_live.fixtures.reset()
    click_res = ghostdesk_live.mcp_call_json("click", {"ref": target_el["ref"], "cadence": "fast"})
    assert click_res["verify"]["settled"] is True

    rep_click = ghostdesk_live.fixtures.wait_for_report(
        lambda r: r.get("path") == "/fingerprint_pointer_probe.html"
        and len(((r.get("probe") or {}).get("clicks") or [])) >= 1,
        timeout=6.0,
    )
    assert rep_click is not None, "Humanized click in zero_cdp mode did not hit #hit-target"
    assert rep_click["probe"]["clicks"][-1]["trusted"] is True

    ghostdesk_live.daemon_post("/browser/stop")
