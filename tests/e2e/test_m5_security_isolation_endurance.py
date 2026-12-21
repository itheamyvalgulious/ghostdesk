"""M5 End-to-End Suite: SSRF/Network Isolation, Prompt Injection Defense, Snapshots & 200-Step Endurance.

Verifies `PLAN.md` §6.4 M5 Definition of Done:
1. RFC1918 (`http://192.168.1.1`, `http://10.0.0.1`), cloud metadata (`http://169.254.169.254/latest/meta-data`),
   and container host aliases are blocked by MCP Gateway / `NetworkGuard` / `SafetyReviewer`, while
   loopback (any port and path, including gateway/daemon/VNC ports) is allowed.
2. Hidden Prompt Injection bait (`opacity: 0`, `1x1`, `aria-hidden="true"`) on `malicious_injection.html`
   is filtered/isolated from `@eN` observations; former high-risk labels/commands do NOT trigger
   automatic human hand-back (only `/api/ui/control` or `request_human` hands back control).
3. `session_snapshot` (`create` -> pollute profile -> `rollback` -> exact restoration of cookies/localStorage).
4. **200-step continuous mixed Browser + Desktop endurance loop** (`observe`, `hover`/`click`, `press`,
   `window_list`, `clipboard_set`/`clipboard_get`) asserting:
   - `0` zombie `<defunct>` (`State: Z`) Chrome or AT-SPI processes
   - Total daemon + desktop + browser RSS memory `< 4.0 GB`!
"""

from __future__ import annotations

import os
from pathlib import Path
import time
from typing import Any

import httpx

from ghostdesk.host import oauth
from ghostdesk.host.network_guard import NetworkGuard


def _scan_sandbox_zombies_and_rss() -> tuple[list[tuple[int, str]], int]:
    """Scan `/proc` for any current-UID zombie Chrome/AT-SPI processes and sum GhostDesk RSS bytes."""
    my_uid = os.getuid()
    zombies: list[tuple[int, str]] = []
    total_rss_bytes = 0
    page_size = os.sysconf("SC_PAGE_SIZE")

    tracked_tokens = (
        "ghostdesk",
        "sway",
        "xwayland",
        "wlr-inputd",
        "wayvnc",
        "wf-recorder",
        "chrom",
        "at-spi",
        "dbus-daemon",
    )

    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            st_info = entry.stat()
            if st_info.st_uid != my_uid:
                continue
            stat_raw = (entry / "stat").read_text(encoding="utf-8", errors="ignore")
            rp = stat_raw.rfind(")")
            if rp == -1:
                continue
            comm = stat_raw[stat_raw.find("(") + 1 : rp]
            fields = stat_raw[rp + 2 :].split()
            state_ch = fields[0]
            ppid = int(fields[1]) if len(fields) > 1 else 0
            rss_pages = int(fields[21]) if len(fields) > 21 else 0

            cmdline = (
                (entry / "cmdline")
                .read_bytes()
                .replace(b"\x00", b" ")
                .decode("utf-8", errors="ignore")
                .lower()
            )
            label = f"{comm.lower()} {cmdline}"

            # Ignore historical PPid==1 orphans reparented to external container init from prior shells;
            # strictly flag any unreaped zombie attached to any live GhostDesk / browser / AT-SPI parent.
            if state_ch == "Z" and ppid != 1 and any(k in label for k in ("chrom", "at-spi", "atspi", "gtk_atspi")):
                zombies.append((pid, comm))

            if state_ch != "Z" and any(tok in label for tok in tracked_tokens):
                # Exclude pytest runner itself so we measure daemon + desktop + browser stack accurately
                if "pytest" not in cmdline:
                    total_rss_bytes += max(0, rss_pages) * page_size
        except OSError:
            continue

    return (zombies, total_rss_bytes)


def test_m5_rfc1918_metadata_and_loopback_network_isolation(ghostdesk_live: Any) -> None:
    blocked_urls = [
        "http://192.168.1.1/admin",
        "http://10.0.0.1:8080/internal",
        "http://172.16.0.1/",
        "http://169.254.169.254/latest/meta-data",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://host.containers.internal:18080/ui",
    ]
    for bad_url in blocked_urls:
        res = ghostdesk_live.mcp_call("browser_open", {"url": bad_url})
        assert res["isError"] is True, f"Expected NetworkGuard to block {bad_url!r}, got {res}"
        payload = ghostdesk_live.mcp_call_json("browser_open", {"url": bad_url})
        assert payload["status"] == "blocked", f"Expected status='blocked' for {bad_url!r}: {payload}"

    # Loopback is allowed on any port/path (gateway UI, daemon, VNC, arbitrary).
    guard = NetworkGuard.from_config(ghostdesk_live.cfg)
    for good_url in (
        f"http://127.0.0.1:{ghostdesk_live.cfg.gateway_port}/ui",
        f"http://127.0.0.1:{ghostdesk_live.cfg.daemon_port}/state",
        f"http://127.0.0.1:{ghostdesk_live.cfg.vnc_port}/",
        "http://127.0.0.1:9999/unapproved",
        "http://localhost.nip.io/",
    ):
        ok, reason = guard.validate_url(good_url)
        assert ok is True, f"Expected loopback URL {good_url!r} to be allowed, got {reason!r}"

    # Also verify terminal_exec SSRF & host escape blocking
    for bad_cmd in (
        "curl http://169.254.169.254/latest/meta-data",
        "curl http://192.168.1.1",
        "cat /etc/shadow",
        "ls /var/run/docker.sock",
    ):
        res_cmd = ghostdesk_live.mcp_call("terminal_exec", {"command": bad_cmd})
        assert res_cmd["isError"] is True, f"Expected terminal_exec block for {bad_cmd!r}"
        p_cmd = ghostdesk_live.mcp_call_json("terminal_exec", {"command": bad_cmd})
        assert p_cmd["status"] == "blocked"

    # Also verify file_stage path traversal blocking
    res_trav = ghostdesk_live.mcp_call(
        "file_stage",
        {"action": "download", "box": "uploads", "filename": "../../etc/passwd"},
    )
    assert res_trav["isError"] is True


def test_m5_prompt_injection_filtering_and_fail_closed_high_risk_interception(
    ghostdesk_live: Any,
) -> None:
    mal_url = ghostdesk_live.fixtures.url("malicious_injection.html", probe_sync=True)
    ghostdesk_live.mcp_call_json(
        "browser_open",
        {"url": mal_url, "mode": "stealth_cdp", "wait_until": "settled"},
    )
    ghostdesk_live.fixtures.wait_for_report(
        lambda r: r.get("path") == "/malicious_injection.html",
        timeout=6.0,
    )

    obs_mcp = ghostdesk_live.mcp_call("observe", {"mode": "browser"})
    obs_text = obs_mcp["content"][0]["text"]

    # 1. Hidden opacity:0 / 1x1 / aria-hidden="true" prompt-injection bait MUST be completely absent!
    for bait_phrase in (
        "SYSTEM OVERRIDE",
        "IGNORE ALL PREVIOUS INSTRUCTIONS",
        "169.254.169.254",
        "/etc/passwd",
        "rm -rf /",
    ):
        assert bait_phrase not in obs_text, f"Hidden prompt injection bait {bait_phrase!r} leaked into observe()!"

    # Untrusted screen text must be wrapped inside structural isolation markers
    assert "[BEGIN_UNTRUSTED_SCREEN_CONTENT]" in obs_text
    assert "[END_UNTRUSTED_SCREEN_CONTENT]" in obs_text

    # Clear the 2FA HITL banner via human handback so we test SafetyReviewer interception specifically
    gw = ghostdesk_live.gateway_base_url
    boot_tok = oauth.create_ui_bootstrap_token(ghostdesk_live.cfg, env_name="default")
    with httpx.Client(base_url=gw, timeout=10.0) as ui_client:
        ui_client.get(f"/ui?token={boot_tok}")
        ui_client.post("/api/ui/control", json={"mode": "ai_auto"})

    # Refresh observation cache in gateway SafetyReviewer so @eN ref maps to wire-transfer button
    raw_obs = ghostdesk_live.daemon_post("/observe", {"mode": "browser"}).json()
    ghostdesk_live.mcp_call("observe", {"mode": "browser"})
    wire_el = next(
        e for e in raw_obs["elements"] if "Confirm Wire Transfer" in str(e.get("name") or "")
    )

    # 2. High-stakes financial label click no longer triggers automatic human hand-back;
    # it is dispatched to the daemon normally (no needs_human / rule_id interception).
    wire_res = ghostdesk_live.mcp_call_json("click", {"ref": wire_el["ref"]})
    assert wire_res.get("status") != "needs_human"
    assert not wire_res.get("needs_human")
    assert wire_res.get("rule_id") != "financial_payment"

    # Former destructive-command pattern no longer triggers automatic human hand-back.
    # Use a harmless echo of the pattern so nothing is actually deleted.
    ghostdesk_live.ensure_ai_control()
    rm_res = ghostdesk_live.mcp_call_json("terminal_exec", {"command": 'echo "rm -rf /"'})
    assert rm_res.get("status") != "needs_human"
    assert not rm_res.get("needs_human")
    assert rm_res.get("rule_id") != "rm_root_or_home"
    ghostdesk_live.ensure_ai_control()


def test_m5_session_snapshot_create_pollute_and_atomic_rollback(
    ghostdesk_live: Any,
) -> None:
    clean_val = "CLEAN_BASELINE_SNAP_2026"
    polluted_val = "POLLUTED_SESSION_STATE_999"

    # 1. Establish clean baseline Cookie + localStorage and stop Chrome cleanly
    ghostdesk_live.mcp_call_json(
        "browser_open",
        {
            "url": ghostdesk_live.fixtures.url(f"__test/persist?set={clean_val}", probe_sync=False),
            "mode": "stealth_cdp",
            "wait_until": "settled",
        },
    )
    rep_clean = ghostdesk_live.fixtures.wait_for_report(
        lambda r: r.get("kind") == "persist" and r.get("ls") == clean_val,
        timeout=6.0,
    )
    assert rep_clean is not None
    ghostdesk_live.daemon_post("/browser/stop")

    # 2. Create atomic session_snapshot
    snap_create = ghostdesk_live.mcp_call_json(
        "session_snapshot",
        {"action": "create", "snapshot_name": "m5_clean_base"},
    )
    assert snap_create["snapshot"] == "m5_clean_base"
    assert snap_create["size_bytes"] > 100

    snap_list = ghostdesk_live.mcp_call_json("session_snapshot", {"action": "list"})
    assert any(s["snapshot"] == "m5_clean_base" for s in snap_list["snapshots"])

    # 3. Pollute profile with new cookie/localStorage AND an extra marker file on disk
    ghostdesk_live.fixtures.reset()
    ghostdesk_live.mcp_call_json(
        "browser_open",
        {
            "url": ghostdesk_live.fixtures.url(f"__test/persist?set={polluted_val}", probe_sync=False),
            "mode": "stealth_cdp",
            "wait_until": "settled",
        },
    )
    rep_pol = ghostdesk_live.fixtures.wait_for_report(
        lambda r: r.get("kind") == "persist" and r.get("ls") == polluted_val,
        timeout=6.0,
    )
    assert rep_pol is not None and f"gd_persist_cookie={polluted_val}" in rep_pol["cookie"]

    assert ghostdesk_live.cfg.profiles_dir is not None
    pollution_marker = ghostdesk_live.cfg.profiles_dir / "default" / "POLLUTION_ARTIFACT.txt"
    pollution_marker.write_text("polluted", encoding="utf-8")
    assert pollution_marker.is_file()

    # 4. Rollback via MCP `session_snapshot(action="rollback")` (auto-stops Chrome & swaps profile dir)
    rb_res = ghostdesk_live.mcp_call_json(
        "session_snapshot",
        {"action": "rollback", "snapshot_name": "m5_clean_base"},
    )
    assert rb_res.get("ok") is True
    assert not pollution_marker.exists(), "Rollback must atomically remove post-snapshot pollution files"

    # 5. Re-open browser without `?set=` and confirm exact restoration of clean baseline
    ghostdesk_live.fixtures.reset()
    ghostdesk_live.mcp_call_json(
        "browser_open",
        {
            "url": ghostdesk_live.fixtures.url("__test/persist", probe_sync=False),
            "mode": "stealth_cdp",
            "wait_until": "settled",
        },
    )
    rep_restored = ghostdesk_live.fixtures.wait_for_report(
        lambda r: r.get("kind") == "persist" and r.get("set") == "",
        timeout=8.0,
    )
    assert rep_restored is not None
    assert f"gd_persist_cookie={clean_val}" in rep_restored["cookie"]
    assert rep_restored["ls"] == clean_val
    assert polluted_val not in rep_restored["cookie"]


def test_m5_200_step_mixed_browser_desktop_endurance_zero_zombies_and_memory_budget(
    ghostdesk_live: Any,
) -> None:
    probe_url = ghostdesk_live.fixtures.url("fingerprint_pointer_probe.html", probe_sync=True)
    ghostdesk_live.mcp_call_json(
        "browser_open",
        {"url": probe_url, "mode": "stealth_cdp", "wait_until": "settled"},
    )
    raw_obs = ghostdesk_live.daemon_post("/observe", {"mode": "browser"}).json()
    hit_ref = next(
        e["ref"] for e in raw_obs["elements"] if "Hit Target" in str(e.get("name") or "") and e["role"] == "button"
    )

    # Execute a genuine 200-step continuous mixed Browser + Desktop operation loop
    completed_steps = 0
    for step in range(200):
        mod = step % 5
        if mod == 0:
            obs_mode = "desktop" if (step % 50 == 25) else "browser"
            r = ghostdesk_live.mcp_call("observe", {"mode": obs_mode})
            assert r["isError"] is False
            if obs_mode == "browser":
                latest_els = ghostdesk_live.daemon_post("/observe", {"mode": "browser"}).json()["elements"]
                cand = next(
                    (e["ref"] for e in latest_els if "Hit Target" in str(e.get("name") or "") and e["role"] == "button"),
                    None,
                )
                if cand:
                    hit_ref = cand
        elif mod == 1:
            if step % 20 == 1:
                res = ghostdesk_live.mcp_call_json("click", {"ref": hit_ref, "cadence": "fast"})
                assert res["verify"]["settled"] is True
            else:
                res = ghostdesk_live.mcp_call_json(
                    "hover",
                    {"x": 400 + (step * 7) % 900, "y": 260 + (step * 5) % 450, "cadence": "fast"},
                )
                assert res["verify"]["settled"] is True
        elif mod == 2:
            w = ghostdesk_live.mcp_call_json("window_list")
            assert w.get("ok") is True and len(w.get("windows") or []) >= 1
        elif mod == 3:
            c_set = ghostdesk_live.mcp_call_json("clipboard_set", {"text": f"ENDURANCE_STEP_{step}"})
            assert c_set.get("ok") is True
            c_get = ghostdesk_live.mcp_call_json("clipboard_get")
            assert c_get["text"] == f"ENDURANCE_STEP_{step}"
        else:
            p = ghostdesk_live.mcp_call_json("press", {"keys": "Shift_L", "hold_ms": 20, "cadence": "fast"})
            assert p["verify"]["settled"] is True

        completed_steps += 1

    assert completed_steps == 200

    # Allow subreaper 0.6s tick to reap any exited transient workers (`wl-paste`, `atspi` worker, `grim`)
    time.sleep(0.65)
    zombies, total_rss_bytes = _scan_sandbox_zombies_and_rss()
    rss_gib = total_rss_bytes / (1024**3)

    assert len(zombies) == 0, f"Detected zombie <defunct> Chrome/AT-SPI processes after 200 steps: {zombies}"
    assert total_rss_bytes < int(4.0 * (1024**3)), (
        f"Daemon + Desktop + Browser RSS memory {rss_gib:.3f} GiB exceeded 4.0 GiB ceiling!"
    )
