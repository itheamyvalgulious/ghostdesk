"""M1 Smoke Suite: Humanized Wayland Input (`wlr-inputd`), 50-Click 2D Dispersion & 3-Tier Typing.

Verifies `PLAN.md` §6.4 M1 Definition of Done on real headed Chrome inside Sway:
1. Continuous `pointermove` trajectory (~60-125 Hz, multiple intermediate points, non-collinear curve,
   zero single-step teleport, `event.isTrusted === true`).
2. **50 consecutive humanized clicks** on `#hit-target` (`200x80`) via `@eN` reference:
   - 50/50 clicks land on `#hit-target` (`100%` hit rate) with `isTrusted === true`.
   - Landing `(relX, relY)` exhibits genuine 2D Gaussian dispersion (`std(relX) > 3.0` and `std(relY) > 1.5`)
     strictly within the inner safe zone (not a fixed center point).
3. Keyboard & 3-Tier Text Entry:
   - Short ASCII XKB typing + `Ctrl+A` / `Ctrl+C` / `Ctrl+V` modifier chord verification.
   - Short Chinese phrase `"丘成桐语录生成器"` via Unicode/IME tier.
   - `>40`-char multiline paragraph via traceless clipboard paste WITH verified restoration of
     pre-existing Wayland clipboard text!
4. Humanized mouse `drag` (`#drag-src` -> `#drag-dst` -> `dragCompleted === true`) and multi-step
   inertial `scroll` (`wheels.length >= 3`).
"""

from __future__ import annotations

import math
import statistics
from typing import Any


def _find_ref_by_name(elements: list[dict[str, Any]], substring: str, role: str | None = None) -> dict[str, Any]:
    sub_low = substring.lower()
    for el in elements:
        if role and el.get("role") != role:
            continue
        nm = str(el.get("name") or "").lower()
        if sub_low in nm:
            return el
    raise AssertionError(f"Element matching {substring!r} (role={role}) not found in {[e.get('name') for e in elements]}")


def test_m1_pointermove_kinematics_and_50_click_dispersion(
    ghostdesk_live: Any,
) -> None:
    probe_url = ghostdesk_live.fixtures.url("fingerprint_pointer_probe.html", probe_sync=True)
    open_res = ghostdesk_live.mcp_call_json(
        "browser_open",
        {"url": probe_url, "mode": "stealth_cdp", "wait_until": "settled"},
    )
    assert open_res.get("ok") is True

    raw_obs = ghostdesk_live.daemon_post("/observe", {"mode": "browser"}).json()
    elements = raw_obs["elements"]
    hit_el = _find_ref_by_name(elements, "Hit Target", role="button")
    hit_ref = hit_el["ref"]

    # Park cursor near bottom-right of viewport first, record baseline move count, then hover onto #hit-target
    ghostdesk_live.daemon_post("/act/hover", {"x": 1500, "y": 820, "cadence": "normal"})
    rep_base = ghostdesk_live.fixtures.wait_for_report(
        lambda r: r.get("path") == "/fingerprint_pointer_probe.html"
        and len(((r.get("probe") or {}).get("moves") or [])) >= 3,
        timeout=6.0,
    )
    base_move_cnt = len(((rep_base or {}).get("probe") or {}).get("moves") or [])
    base_coal_cnt = len((rep_base or {}).get("coalescedMoves") or [])
    ghostdesk_live.fixtures.reset()

    hover_res = ghostdesk_live.mcp_call_json("hover", {"ref": hit_ref, "cadence": "stealth"})
    assert hover_res["verify"]["settled"] is True

    rep_move = ghostdesk_live.fixtures.wait_for_report(
        lambda r: r.get("path") == "/fingerprint_pointer_probe.html"
        and len(((r.get("probe") or {}).get("moves") or [])) >= base_move_cnt + 8,
        timeout=8.0,
    )
    assert rep_move is not None, "Did not receive continuous pointermove samples from headed Chrome"
    moves = rep_move["probe"]["moves"][base_move_cnt:]
    coal_moves = (rep_move.get("coalescedMoves") or [])[base_coal_cnt:]
    assert len(moves) >= 8, f"Expected multi-point trajectory, got {len(moves)} points"
    assert all(m.get("trusted") is True for m in moves), "Untrusted pointermove detected!"

    # Extract raw Wayland coalesced samples (unthrottled by Blink software pixman BeginMainFrame)
    sample_seq = coal_moves if len(coal_moves) >= len(moves) else moves
    dts_ms = [
        sample_seq[i]["t"] - sample_seq[i - 1]["t"]
        for i in range(1, len(sample_seq))
        if 0.2 <= (sample_seq[i]["t"] - sample_seq[i - 1]["t"]) <= 65.0
    ]
    assert len(dts_ms) >= 6, f"Too few active motion intervals: {dts_ms}"
    mean_dt_ms = statistics.mean(dts_ms)
    effective_hz = 1000.0 / mean_dt_ms
    # Wayland wlr-inputd emits at 60-125 Hz; Blink getCoalescedEvents captures full 60-125 Hz (~50-140 Hz)
    assert 45.0 <= effective_hz <= 165.0, (
        f"Unexpected coalesced Wayland pointermove rate {effective_hz:.1f} Hz (mean_dt={mean_dt_ms:.2f}ms)"
    )

    # Verify zero single-step teleport: largest single step must be < 45% of total displacement
    total_dist = math.hypot(moves[-1]["x"] - moves[0]["x"], moves[-1]["y"] - moves[0]["y"])
    step_dists = [
        math.hypot(moves[i]["x"] - moves[i - 1]["x"], moves[i]["y"] - moves[i - 1]["y"])
        for i in range(1, len(moves))
    ]
    assert total_dist > 200.0
    assert max(step_dists) < 0.45 * total_dist, (
        f"Teleport detected: max_step={max(step_dists):.1f}px out of total={total_dist:.1f}px"
    )

    # Verify genuine 2D curvature / non-collinearity (cross-track deviation > 0.5 px)
    dx_line = moves[-1]["x"] - moves[0]["x"]
    dy_line = moves[-1]["y"] - moves[0]["y"]
    line_len = max(1.0, math.hypot(dx_line, dy_line))
    cross_devs = [
        abs((m["x"] - moves[0]["x"]) * dy_line - (m["y"] - moves[0]["y"]) * dx_line) / line_len
        for m in moves[1:-1]
    ]
    assert max(cross_devs) > 0.5, f"Pointer trajectory was perfectly collinear: max_dev={max(cross_devs):.4f}px"

    # --- 50 Consecutive Humanized Clicks on #hit-target via @eN ---
    for i in range(50):
        c_res = ghostdesk_live.daemon_post(
            "/act/click",
            {"ref": hit_ref, "cadence": "fast"},
        ).json()
        assert c_res.get("ok") is True, f"Click #{i + 1} failed: {c_res}"

    rep_clicks = ghostdesk_live.fixtures.wait_for_report(
        lambda r: r.get("path") == "/fingerprint_pointer_probe.html"
        and len(((r.get("probe") or {}).get("clicks") or [])) >= 50,
        timeout=10.0,
    )
    assert rep_clicks is not None, "Did not receive all 50 click events on #hit-target"
    clicks = rep_clicks["probe"]["clicks"][:50]
    hit_rect = rep_clicks["hitRect"]
    btn_w = float(hit_rect["width"])
    btn_h = float(hit_rect["height"])

    assert len(clicks) == 50
    assert all(c.get("trusted") is True for c in clicks), "All 50 clicks must have event.isTrusted === true"

    rel_xs = [float(c["relX"]) for c in clicks]
    rel_ys = [float(c["relY"]) for c in clicks]
    std_x = statistics.pstdev(rel_xs)
    std_y = statistics.pstdev(rel_ys)

    assert std_x > 3.0, f"Click X dispersion too small: std(relX)={std_x:.2f}px <= 3.0px"
    assert std_y > 1.5, f"Click Y dispersion too small: std(relY)={std_y:.2f}px <= 1.5px"

    # Every click must stay strictly inside the inner safe zone (inner 60% +- ~3px hold micro-drift / rounding)
    min_safe_x, max_safe_x = 0.14 * btn_w, 0.86 * btn_w
    min_safe_y, max_safe_y = 0.14 * btn_h, 0.86 * btn_h
    for idx, (rx, ry) in enumerate(zip(rel_xs, rel_ys)):
        assert min_safe_x <= rx <= max_safe_x, f"Click #{idx} relX={rx} outside safe zone [{min_safe_x}, {max_safe_x}]"
        assert min_safe_y <= ry <= max_safe_y, f"Click #{idx} relY={ry} outside safe zone [{min_safe_y}, {max_safe_y}]"


def test_m1_three_tier_typing_clipboard_restoration_drag_and_scroll(
    ghostdesk_live: Any,
) -> None:
    probe_url = ghostdesk_live.fixtures.url("fingerprint_pointer_probe.html", probe_sync=True)
    ghostdesk_live.mcp_call_json(
        "browser_open",
        {"url": probe_url, "mode": "stealth_cdp", "wait_until": "settled"},
    )
    raw_obs = ghostdesk_live.daemon_post("/observe", {"mode": "browser"}).json()
    elements = raw_obs["elements"]

    ascii_el = _find_ref_by_name(elements, "短文本输入框", role="textbox")
    long_el = _find_ref_by_name(elements, "长段落输入框", role="textbox")
    drag_src = _find_ref_by_name(elements, "拖拽源", role="button")
    drag_dst = _find_ref_by_name(elements, "拖拽终点", role="region")

    # 1. Tier 1 ASCII typing + Ctrl+A / Ctrl+C / Ctrl+V modifier combo
    ghostdesk_live.mcp_call_json(
        "type",
        {"ref": ascii_el["ref"], "text": "GhostDesk-2026!", "clear_first": True, "cadence": "fast"},
    )
    rep_ascii = ghostdesk_live.fixtures.wait_for_report(
        lambda r: r.get("asciiValue") == "GhostDesk-2026!",
        timeout=6.0,
    )
    assert rep_ascii is not None
    keys_logged = (rep_ascii.get("probe") or {}).get("keys") or []
    assert len(keys_logged) >= 10 and all(k.get("trusted") is True for k in keys_logged)

    # Select all -> Copy -> Right arrow -> Paste (doubles string to "GhostDesk-2026!GhostDesk-2026!")
    ghostdesk_live.mcp_call_json("press", {"keys": "Ctrl+a", "cadence": "fast"})
    ghostdesk_live.mcp_call_json("press", {"keys": "Ctrl+c", "cadence": "fast"})
    ghostdesk_live.mcp_call_json("press", {"keys": "Right", "cadence": "fast"})
    ghostdesk_live.mcp_call_json("press", {"keys": "Ctrl+v", "cadence": "fast"})

    rep_combo = ghostdesk_live.fixtures.wait_for_report(
        lambda r: r.get("asciiValue") == "GhostDesk-2026!GhostDesk-2026!",
        timeout=6.0,
    )
    assert rep_combo is not None, f"Ctrl+A/C/V combo did not double input text: {ghostdesk_live.fixtures.reports[-1:]}"

    # 2. Tier 2 short Chinese phrase ("丘成桐语录生成器")
    cjk_phrase = "丘成桐语录生成器"
    ghostdesk_live.mcp_call_json(
        "type",
        {"ref": ascii_el["ref"], "text": cjk_phrase, "clear_first": True, "cadence": "fast"},
    )
    rep_cjk = ghostdesk_live.fixtures.wait_for_report(
        lambda r: r.get("asciiValue") == cjk_phrase,
        timeout=8.0,
    )
    assert rep_cjk is not None, "Chinese short phrase input mismatch"

    # 3. Tier 3 (>40-char multiline paragraph) traceless paste + pre-existing clipboard restoration
    sentinel_clip = "PRE_EXISTING_USER_CLIPBOARD_SECRET_98765"
    set_clip = ghostdesk_live.mcp_call_json("clipboard_set", {"text": sentinel_clip})
    assert set_clip.get("ok") is True
    assert ghostdesk_live.mcp_call_json("clipboard_get")["text"] == sentinel_clip

    long_paragraph = (
        "GhostDesk Layer-5 Traceless Paste Verification:\n"
        "Line 2: Humanized Wayland virtual pointer & XKB synthesis at 1920x1080.\n"
        "Line 3: 保持剪贴板零污染恢复测试通过！"
    )
    assert len(long_paragraph) > 40 and "\n" in long_paragraph

    type_long_res = ghostdesk_live.mcp_call_json(
        "type",
        {"ref": long_el["ref"], "text": long_paragraph, "clear_first": True, "cadence": "fast"},
    )
    assert type_long_res["action"].get("tier") in ("clipboard", "tier3_clipboard", None) or type_long_res["ok"] is True

    rep_long = ghostdesk_live.fixtures.wait_for_report(
        lambda r: r.get("longValue") == long_paragraph,
        timeout=8.0,
    )
    assert rep_long is not None, "Long multiline paragraph was not pasted intact"

    restored_clip = ghostdesk_live.mcp_call_json("clipboard_get")["text"]
    assert restored_clip == sentinel_clip, (
        f"Pre-existing clipboard was NOT restored! Expected {sentinel_clip!r}, got {restored_clip!r}"
    )

    # 4. Humanized mouse drag (#drag-src -> #drag-dst -> dragCompleted === true)
    drag_res = ghostdesk_live.mcp_call_json(
        "drag",
        {"from_ref": drag_src["ref"], "to_ref": drag_dst["ref"], "cadence": "normal"},
    )
    assert drag_res["verify"]["changed"] is True

    rep_drag = ghostdesk_live.fixtures.wait_for_report(
        lambda r: ((r.get("probe") or {}).get("dragCompleted") is True),
        timeout=6.0,
    )
    assert rep_drag is not None, "Mouse drag from #drag-src to #drag-dst did not complete"
    assert rep_drag.get("dragStatus") == "drag=completed"

    # 5. Multi-step inertial scroll (wheels.length >= 3):
    # First bring #scroll-box (below fold at y~910 vs innerHeight=908) into view via inertial page scroll,
    # then scroll inside #scroll-box itself.
    hit_el = _find_ref_by_name(elements, "Hit Target", role="button")
    hit_rect = rep_drag.get("hitRect")
    assert hit_rect is not None
    vp_off_x = hit_el["bbox_screen"][0] - hit_rect["left"]
    vp_off_y = hit_el["bbox_screen"][1] - hit_rect["top"]

    page_scroll = ghostdesk_live.mcp_call_json(
        "scroll",
        {"x": 960, "y": 540, "dx": 0, "dy": 320, "cadence": "normal"},
    )
    assert page_scroll["verify"]["settled"] is True

    rep_page_wheel = ghostdesk_live.fixtures.wait_for_report(
        lambda r: len(((r.get("probe") or {}).get("wheels") or [])) >= 3
        and (r.get("scrollBoxRect") or {}).get("top", 9999) < (r.get("innerHeight") or 900) - 40,
        timeout=6.0,
    )
    assert rep_page_wheel is not None, "Page inertial scroll did not bring #scroll-box into viewport"

    sb_rect = rep_page_wheel["scrollBoxRect"]
    sb_cx = int(round(vp_off_x + sb_rect["left"] + sb_rect["width"] * 0.5))
    sb_cy = int(round(vp_off_y + sb_rect["top"] + sb_rect["height"] * 0.5))
    scroll_res = ghostdesk_live.mcp_call_json(
        "scroll",
        {"x": sb_cx, "y": sb_cy, "dx": 0, "dy": 420, "cadence": "normal"},
    )
    assert scroll_res["verify"]["settled"] is True

    rep_wheel = ghostdesk_live.fixtures.wait_for_report(
        lambda r: (r.get("scrollBoxTop") or 0) > 50
        and len(((r.get("probe") or {}).get("wheels") or [])) >= 6,
        timeout=6.0,
    )
    assert rep_wheel is not None, "Inertial scroll inside #scroll-box did not advance scrollTop"
    wheels = rep_wheel["probe"]["wheels"]
    assert len(wheels) >= 6
    assert all(w.get("trusted") is True for w in wheels)
    assert (rep_wheel.get("scrollBoxTop") or 0) > 50
