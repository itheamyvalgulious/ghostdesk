"""M0 Smoke Suite: Headless Sway Base Stack, Chrome Stealth Flags, Profile Persistence & Web Console.

Verifies `PLAN.md` §6.4 M0 Definition of Done:
1. `/dev/shm >= 2.0 GiB`, compose files (`compose.yaml`, `compose.wsl2.yaml`, `compose.intel.yaml`,
   `compose.nvidia.yaml`), Quadlet (`ghostdesk.container`), and `chrome-seccomp.json` validity.
2. Real headed Chrome starts inside headless Sway (`1920x1080`) with UserNS sandbox enabled and ZERO
   `--no-sandbox`, `--test-type`, `--disable-dev-shm-usage`, `--disable-gpu`, `--headless`, or
   `--remote-debugging-port`; verifies `window.outerHeight > window.innerHeight` and `webdriver === false`.
3. Persistent Profile survival across full `/browser/stop` + `/browser/open` restart (both HTTP Cookie
   and `localStorage`).
4. Web Desktop Console `/ui` one-time bootstrap token -> `HttpOnly` session cookie, static `index.html`
   & `vendor/novnc/core/rfb.js` serving, live `/ws/vnc` `RFB 003.008` handshake waking `wayvnc` on demand,
   default `60s` idle threshold verification, and live `wayvnc` auto-exit after idle threshold (`2s` in test).
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import time
from typing import Any

import httpx
import websockets

from ghostdesk.host import oauth
from ghostdesk.host.container import ComposeDriver, PodmanQuadletDriver
from ghostdesk.sandbox.daemon import WayvncManager
from ghostdesk.sandbox.desktop.sway import SwayController

FORBIDDEN_CHROME_FLAGS = (
    "--no-sandbox",
    "--test-type",
    "--disable-dev-shm-usage",
    "--disable-gpu",
    "--headless",
    "--remote-debugging-port",
)


def test_m0_shm_compose_and_seccomp_manifests(ghostdesk_live: Any) -> None:
    # 1. Verify /dev/shm >= 2.0 GiB
    st = os.statvfs("/dev/shm")
    shm_bytes = st.f_frsize * st.f_blocks
    assert shm_bytes >= 2_000_000_000, f"Expected /dev/shm >= 2.0G, got {shm_bytes} bytes"

    doc = ghostdesk_live.driver.doctor("default")
    assert doc["ok"] is True
    assert doc["shm"]["meets_2g_requirement"] is True
    assert doc["userns_sandbox"]["ok"] is True
    assert doc["novnc_rfb_present"] is True

    # 2. Verify deploy/compose*.yaml, ghostdesk.container, and chrome-seccomp.json
    deploy_dir = ghostdesk_live.repo_root / "deploy"
    compose_names = (
        "compose.yaml",
        "compose.wsl2.yaml",
        "compose.intel.yaml",
        "compose.nvidia.yaml",
    )
    for cname in compose_names:
        cpath = deploy_dir / cname
        assert cpath.is_file(), f"Missing {cpath}"
        content = cpath.read_text(encoding="utf-8")
        non_comment = "\n".join(
            ln for ln in content.splitlines() if not ln.lstrip().startswith("#")
        )
        assert "services:" in non_comment
        for forbidden_mount in ("docker.sock", "podman.sock", "/dev/uinput", "/etc/shadow"):
            assert forbidden_mount not in non_comment, f"Forbidden mount {forbidden_mount} in {cname}"

    base_compose = (deploy_dir / "compose.yaml").read_text(encoding="utf-8")
    assert "2g" in base_compose.lower(), "compose.yaml must configure shm_size: 2g/2gb"
    assert "no-new-privileges" in base_compose

    wsl2_compose = (deploy_dir / "compose.wsl2.yaml").read_text(encoding="utf-8")
    assert "/dev/dxg" in wsl2_compose and "/usr/lib/wsl/lib" in wsl2_compose

    intel_compose = (deploy_dir / "compose.intel.yaml").read_text(encoding="utf-8")
    assert "/dev/dri" in intel_compose

    nvidia_compose = (deploy_dir / "compose.nvidia.yaml").read_text(encoding="utf-8")
    assert "nvidia" in nvidia_compose.lower()

    # Verify ComposeDriver & PodmanQuadletDriver command/unit generation across all GPU overlays
    cdrv = ComposeDriver(ghostdesk_live.cfg)
    for mode in ("cpu", "intel", "nvidia", "wsl2"):
        files = cdrv.compose_files(mode)
        assert all(f.is_file() for f in files), f"Missing compose overlay for {mode}: {files}"
        cmd, cenv = cdrv.render_compose_command(["config"], gpu_mode=mode)
        assert len(cmd) >= 5 and cenv["GPU_MODE"] == mode

    qdrv = PodmanQuadletDriver(ghostdesk_live.cfg)
    quadlet_text = qdrv.render_quadlet("default")
    assert "ShmSize=2g" in quadlet_text
    assert "NoNewPrivileges=true" in quadlet_text
    assert "docker.sock" not in quadlet_text and "/dev/uinput" not in quadlet_text

    # 3. Verify chrome-seccomp.json is valid JSON allowing UserNS sandbox syscalls
    seccomp_path = deploy_dir / "chrome-seccomp.json"
    assert seccomp_path.is_file()
    seccomp = json.loads(seccomp_path.read_text(encoding="utf-8"))
    assert "defaultAction" in seccomp and "syscalls" in seccomp
    allowed_syscalls: set[str] = set()
    for rule in seccomp["syscalls"]:
        if "ALLOW" in str(rule.get("action", "")):
            allowed_syscalls.update(rule.get("names") or [])
    for required_sc in ("clone", "clone3", "unshare", "setns"):
        assert required_sc in allowed_syscalls, f"chrome-seccomp.json must allow {required_sc} for Chrome UserNS"


def test_m0_headed_chrome_zero_forbidden_flags_and_window_chrome(
    ghostdesk_live: Any,
) -> None:
    probe_url = ghostdesk_live.fixtures.url("fingerprint_pointer_probe.html", probe_sync=True)
    open_res = ghostdesk_live.mcp_call_json(
        "browser_open",
        {"url": probe_url, "mode": "stealth_cdp", "wait_until": "settled"},
    )
    assert open_res.get("ok") is True, f"browser_open failed: {open_res}"

    st = ghostdesk_live.daemon_get("/state").json()
    assert st["chrome_running"] is True
    assert st["screen_size"] == [1920, 1080]
    chrome_pid = int(st["chrome_pid"])
    assert chrome_pid > 1

    # Inspect actual live /proc/<chrome_pid>/cmdline in the Linux kernel
    raw_cmd = Path(f"/proc/{chrome_pid}/cmdline").read_bytes().split(b"\x00")
    argv = [arg.decode("utf-8", errors="replace") for arg in raw_cmd if arg]
    joined_cmd = " ".join(argv)
    for bad_flag in FORBIDDEN_CHROME_FLAGS:
        assert not any(a == bad_flag or a.startswith(f"{bad_flag}=") for a in argv), (
            f"Forbidden flag {bad_flag!r} found in live Chrome argv: {joined_cmd}"
        )

    # Confirm real headed window geometry & fingerprint from page telemetry (zero Runtime.enable!)
    rep = ghostdesk_live.fixtures.wait_for_report(
        lambda r: r.get("path") == "/fingerprint_pointer_probe.html"
        and isinstance((r.get("probe") or {}).get("fingerprint"), dict),
        timeout=8.0,
    )
    assert rep is not None, "Did not receive fingerprint report from headed Chrome"
    fp = rep["probe"]["fingerprint"]
    assert fp["webdriver"] is False, f"navigator.webdriver leaked: {fp}"
    assert fp["outerHeight"] > fp["innerHeight"], (
        f"Expected headed window chrome outerHeight > innerHeight, got {fp['outerHeight']} vs {fp['innerHeight']}"
    )
    assert fp["hasWindowChrome"] is True


def test_m0_profile_cookie_and_localstorage_persistence(
    ghostdesk_live: Any,
) -> None:
    token_val = f"PERSIST_OK_{int(time.time())}"
    set_url = ghostdesk_live.fixtures.url(f"__test/persist?set={token_val}", probe_sync=False)

    res1 = ghostdesk_live.mcp_call_json(
        "browser_open",
        {"url": set_url, "mode": "stealth_cdp", "wait_until": "settled"},
    )
    assert res1.get("ok") is True

    rep1 = ghostdesk_live.fixtures.wait_for_report(
        lambda r: r.get("kind") == "persist" and r.get("ls") == token_val,
        timeout=6.0,
    )
    assert rep1 is not None
    assert f"gd_persist_cookie={token_val}" in rep1["cookie"]

    # Cleanly shut down Chrome so SQLite Cookies & LevelDB LocalStorage flush to profile dir
    stop_res = ghostdesk_live.daemon_post("/browser/stop").json()
    assert stop_res.get("ok") is True
    st_stopped = ghostdesk_live.daemon_get("/healthz").json()
    assert st_stopped["chrome_running"] is False

    ghostdesk_live.fixtures.reset()

    # Re-open Chrome without `?set=` and verify both Cookie and localStorage survived intact
    check_url = ghostdesk_live.fixtures.url("__test/persist", probe_sync=False)
    res2 = ghostdesk_live.mcp_call_json(
        "browser_open",
        {"url": check_url, "mode": "stealth_cdp", "wait_until": "settled"},
    )
    assert res2.get("ok") is True

    rep2 = ghostdesk_live.fixtures.wait_for_report(
        lambda r: r.get("kind") == "persist" and r.get("set") == "",
        timeout=8.0,
    )
    assert rep2 is not None, "Did not receive post-restart persistence report"
    assert f"gd_persist_cookie={token_val}" in rep2["cookie"], f"Cookie lost after restart: {rep2}"
    assert rep2["ls"] == token_val, f"localStorage lost after restart: {rep2}"

    # Also verify via zero-JS observe() Accessibility Tree readout
    obs_res = ghostdesk_live.mcp_call("observe", {"mode": "browser"})
    obs_text = obs_res["content"][0]["text"]
    assert token_val in obs_text


def test_m0_webui_bootstrap_cookie_novnc_rfb_and_wayvnc_ondemand_idle(
    ghostdesk_live: Any,
) -> None:
    # Verify default WayvncManager idle threshold is 60s when env override is absent
    saved_env = os.environ.pop("GHOSTDESK_WAYVNC_IDLE_SEC", None)
    try:
        default_ctrl = WayvncManager(SwayController())
        assert default_ctrl.idle_sec == 60.0, f"Expected default 60s wayvnc idle, got {default_ctrl.idle_sec}"
    finally:
        if saved_env is not None:
            os.environ["GHOSTDESK_WAYVNC_IDLE_SEC"] = saved_env

    # Verify live daemon configured test idle_sec == 2.0
    st0 = ghostdesk_live.daemon_get("/state").json()
    assert st0["wayvnc_idle_sec"] == 2.0

    gw = ghostdesk_live.gateway_base_url

    # 1. Unauthenticated /ui returns 401 login card
    r_unauth = httpx.get(f"{gw}/ui", timeout=5.0)
    assert r_unauth.status_code == 401

    # 2. Bootstrap token -> 200 HTML + HttpOnly session cookie; single-use token replay rejected
    boot_tok = oauth.create_ui_bootstrap_token(ghostdesk_live.cfg, env_name="default")
    with httpx.Client(base_url=gw, timeout=10.0) as ui_client:
        r_boot = ui_client.get(f"/ui?token={boot_tok}")
        assert r_boot.status_code == 200
        assert "GhostDesk" in r_boot.text
        set_cookie_hdr = r_boot.headers.get("set-cookie", "")
        assert "ghostdesk_ui_session=" in set_cookie_hdr
        assert "httponly" in set_cookie_hdr.lower()
        assert "samesite=strict" in set_cookie_hdr.lower()
        session_cookie = ui_client.cookies.get("ghostdesk_ui_session")
        assert session_cookie

        # Subsequent /ui access with session cookie works without query token
        r_cookie_ok = ui_client.get("/ui")
        assert r_cookie_ok.status_code == 200

        # Static assets: app.js and vendored noVNC core/rfb.js
        r_app_js = ui_client.get("/ui/static/app.js")
        assert r_app_js.status_code == 200 and len(r_app_js.content) > 1000

        r_rfb_js = ui_client.get("/ui/static/vendor/novnc/core/rfb.js")
        assert r_rfb_js.status_code == 200
        assert "export default class RFB" in r_rfb_js.text or "RFB" in r_rfb_js.text

    # Replaying consumed one-time bootstrap token without cookie must return 401
    r_replay = httpx.get(f"{gw}/ui?token={boot_tok}", timeout=5.0)
    assert r_replay.status_code == 401

    # 3. Live /ws/vnc WebSocket RFB 003.008 handshake waking wayvnc on demand, then auto-exiting after 2s idle
    ws_url = gw.replace("http://", "ws://") + "/ws/vnc"

    async def _exercise_vnc_ws() -> bytes:
        hdrs = {"Cookie": f"ghostdesk_ui_session={session_cookie}"}
        try:
            cm = websockets.connect(ws_url, additional_headers=hdrs, subprotocols=["binary"])
        except TypeError:
            cm = websockets.connect(ws_url, extra_headers=hdrs, subprotocols=["binary"])

        async with cm as ws:
            banner = await asyncio.wait_for(ws.recv(), timeout=6.0)
            if isinstance(banner, str):
                banner = banner.encode("latin-1")
            live_st = ghostdesk_live.daemon_get("/state").json()
            assert live_st["wayvnc_running"] is True
            assert live_st["wayvnc_clients"] >= 1
            await ws.send(b"RFB 003.008\n")
            sec_types = await asyncio.wait_for(ws.recv(), timeout=4.0)
            assert len(sec_types) >= 1
            return banner

    rfb_banner = asyncio.run(_exercise_vnc_ws())
    assert rfb_banner.startswith(b"RFB 003.008"), f"Unexpected RFB handshake banner: {rfb_banner!r}"

    # After WebSocket closes, wayvnc must auto-exit once the 2s idle timer elapses
    exited = False
    deadline = time.monotonic() + 5.5
    while time.monotonic() < deadline:
        st_after = ghostdesk_live.daemon_get("/state").json()
        if not st_after["wayvnc_running"]:
            exited = True
            break
        time.sleep(0.25)
    assert exited, f"wayvnc did not auto-exit after GHOSTDESK_WAYVNC_IDLE_SEC=2: {st_after}"


def test_gateway_multi_env_ws_vnc_preserves_env_port(tmp_path: Path, monkeypatch) -> None:
    from fastapi.testclient import TestClient
    from ghostdesk.host import gateway as gw_mod
    from ghostdesk.host.config import GhostDeskConfig, SandboxEnvConfig

    cfg = GhostDeskConfig(
        state_dir=tmp_path / "state",
        workspace_dir=tmp_path / "ws",
        profiles_dir=tmp_path / "profiles",
        envs={
            "default": SandboxEnvConfig(
                name="default",
                daemon_host="127.0.0.1",
                daemon_port=18100,
                daemon_token="tok-a",
                vnc_host="127.0.0.1",
                vnc_port=5900,
                workspace_dir=tmp_path / "ws_a",
            ),
            "env2": SandboxEnvConfig(
                name="env2",
                daemon_host="127.0.0.1",
                daemon_port=18101,
                daemon_token="tok-b",
                vnc_host="127.0.0.1",
                vnc_port=5907,
                workspace_dir=tmp_path / "ws_b",
            ),
        },
        default_env="env2",
    )
    cfg.ensure_dirs()
    cfg.save()

    daemon_calls: list[tuple[str, str, str, Any]] = []
    connect_targets: list[tuple[str, int]] = []

    async def _fake_daemon(env, method, path, json_body=None, timeout=65.0, client=None):
        daemon_calls.append((env.name, method, path, json_body))
        if path == "/wayvnc/acquire":
            # Simulate container-internal 0.0.0.0:5900 returned by sandbox daemon
            return {"ok": True, "host": "0.0.0.0", "port": 5900}
        return {"ok": True}

    class _FakeReader:
        def __init__(self) -> None:
            self._sent = False

        async def read(self, _n: int) -> bytes:
            if not self._sent:
                self._sent = True
                return b"RFB 003.008\n"
            await asyncio.sleep(0.05)
            return b""

    class _FakeWriter:
        def __init__(self) -> None:
            self.written: list[bytes] = []

        def write(self, data: bytes) -> None:
            self.written.append(data)

        async def drain(self) -> None:
            pass

        def close(self) -> None:
            pass

        async def wait_closed(self) -> None:
            pass

    async def _fake_open_connection(host: str, port: int):
        connect_targets.append((host, port))
        return _FakeReader(), _FakeWriter()

    monkeypatch.setattr(gw_mod, "_daemon_request", _fake_daemon)
    monkeypatch.setattr(asyncio, "open_connection", _fake_open_connection)

    app = gw_mod.create_gateway_app(cfg)
    boot = oauth.create_ui_bootstrap_token(cfg, env_name="env2")
    with TestClient(app) as client:
        assert app.state.daemon_client is not None
        assert client.get(f"/ui?token={boot}").status_code == 200
        with client.websocket_connect("/ws/vnc", subprotocols=["binary"]) as ws:
            banner = ws.receive_bytes()
            assert banner == b"RFB 003.008\n"
            ws.send_bytes(b"RFB 003.008\n")

    assert connect_targets == [("127.0.0.1", 5907)]
    assert any(c[:3] == ("env2", "POST", "/wayvnc/acquire") for c in daemon_calls)
    assert any(c[:3] == ("env2", "POST", "/wayvnc/release") for c in daemon_calls)


def test_gateway_takeover_ui_routes_and_ok_false_propagation(tmp_path: Path, monkeypatch) -> None:
    from fastapi.testclient import TestClient
    from ghostdesk.host import gateway as gw_mod
    from ghostdesk.host.config import GhostDeskConfig, SandboxEnvConfig

    cfg = GhostDeskConfig(
        state_dir=tmp_path / "state",
        workspace_dir=tmp_path / "ws",
        profiles_dir=tmp_path / "profiles",
        envs={
            "default": SandboxEnvConfig(
                name="default",
                daemon_host="127.0.0.1",
                daemon_port=18100,
                daemon_token="tok-secret-1",
                workspace_dir=tmp_path / "ws",
            )
        },
        default_env="default",
    )
    cfg.ensure_dirs()
    cfg.save()

    calls: list[tuple[str, str, Any]] = []
    state: dict[str, Any] = {"ok": True}

    async def _fake_daemon(env, method, path, json_body=None, timeout=65.0, client=None):
        calls.append((method, path, json_body))
        if path == "/healthz":
            return {"chrome_running": False}
        if not state["ok"]:
            return {"ok": False, "error_code": "rejected", "error": "boom"}
        return {"ok": True, "traces": [], "recordings": []}

    monkeypatch.setattr(gw_mod, "_daemon_request", _fake_daemon)
    app = gw_mod.create_gateway_app(cfg)
    boot = oauth.create_ui_bootstrap_token(cfg, env_name="default")

    with TestClient(app) as client:
        assert client.get(f"/ui?token={boot}").status_code == 200
        assert client.post("/api/ui/chinese_input", json={"text": "你好"}).status_code == 200
        assert client.post("/api/ui/clipboard", json={"text": "clip"}).status_code == 200
        assert client.post("/api/ui/resolution", json={"resolution": "1280x720"}).status_code == 200
        assert client.post("/api/ui/chrome", json={"action": "toggle"}).status_code == 200
        assert client.post("/api/ui/terminal", json={}).status_code == 200
        assert client.get("/api/ui/traces").status_code == 200

        state["ok"] = False
        for method, path, body in (
            ("POST", "/api/ui/control", {"mode": "ai_auto"}),
            ("POST", "/api/ui/clipboard", {"text": "x"}),
            ("POST", "/api/ui/chrome", {"action": "start"}),
            ("POST", "/api/ui/terminal", {}),
        ):
            r = client.request(method, path, json=body)
            assert r.status_code >= 400, (path, r.text)
            assert r.json()["ok"] is False

    assert ("POST", "/ui/type", {"text": "你好", "cadence": "fast", "submit": False, "clear_first": False, "strategy": "auto"}) in calls
    assert ("POST", "/ui/clipboard", {"text": "clip"}) in calls
    assert ("POST", "/ui/resolution", {"width": 1280, "height": 720}) in calls
    assert ("POST", "/ui/chrome", {"action": "start", "url": "about:blank"}) in calls
    assert ("POST", "/ui/terminal", {}) in calls
    assert ("GET", "/traces?include_thumbs=false", None) in calls


def test_gateway_reload_evicts_deleted_reviewer_and_refreshes_guard(tmp_path: Path, monkeypatch) -> None:
    from ghostdesk.host import gateway as gw_mod
    from ghostdesk.host.config import GhostDeskConfig, SandboxEnvConfig, load_config

    cfg = GhostDeskConfig(
        state_dir=tmp_path / "state",
        workspace_dir=tmp_path / "ws",
        profiles_dir=tmp_path / "profiles",
        envs={
            "env1": SandboxEnvConfig(name="env1", daemon_port=18100, daemon_token="t1"),
            "env2": SandboxEnvConfig(name="env2", daemon_port=18101, daemon_token="t2"),
        },
        default_env="env1",
    )
    cfg.ensure_dirs()
    config_path = cfg.save()

    app = gw_mod.create_gateway_app(cfg)
    r1 = gw_mod._get_reviewer(app, "env1")
    _r2 = gw_mod._get_reviewer(app, "env2")

    refreshed: list[bool] = []
    monkeypatch.setattr(r1, "refresh_network_guard", lambda _cfg: refreshed.append(True))

    cfg2 = load_config(config_path)
    cfg2.envs.pop("env2")
    cfg2.save()

    assert asyncio.run(gw_mod._reload_cfg_or_false(app)) is True
    assert "env2" not in app.state.reviewers
    assert "env1" in app.state.reviewers
    assert refreshed == [True]


def test_webui_app_js_takeover_and_ws_fixes() -> None:
    app_js = (Path(__file__).resolve().parents[2] / "src/ghostdesk/host/static/app.js").read_text(
        encoding="utf-8"
    )
    assert "data && data.ok === false" in app_js
    assert "tr.op" in app_js and "tr.status" in app_js and "tr.resolved_target" in app_js
    assert "ev.code === 4401" in app_js
    assert "rfb.addEventListener('connect'" in app_js
    connect_block = app_js.split("rfb.addEventListener('connect'", 1)[1].split("});", 1)[0]
    assert "observeCanvasGeometry()" in connect_block

