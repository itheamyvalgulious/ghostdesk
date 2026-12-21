"""Unit tests for atomic pointer/key primitives (`mouse_down`, `mouse_move`, `mouse_up`, `press state=down|up`)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
import pytest

from ghostdesk.host import container as container_mod, mcp_tools, oauth
from ghostdesk.host.config import GhostDeskConfig, SandboxEnvConfig
from ghostdesk.host.gateway import create_gateway_app
from ghostdesk.sandbox.coords import CoordinateMapper
from ghostdesk.sandbox.daemon import ActionLock, GhostDeskDaemon
from ghostdesk.sandbox.daemon_routes import create_app
from ghostdesk.sandbox.input_client import HumanizedInputClient


class _RecordingSway:
    default_output = "HEADLESS-1"

    async def get_screen_size(self) -> tuple[int, int]:
        return (1920, 1080)

    async def list_windows(self) -> list[dict[str, Any]]:
        return [{"id": 1, "app_id": "chromium", "title": "Canvas", "focused": True, "rect": {"x": 0, "y": 0, "width": 1920, "height": 1080}}]

    async def get_active_window(self) -> dict[str, Any]:
        return (await self.list_windows())[0]

    async def capture_screenshot(self, region: Any = None, allow_placeholder: bool = True) -> tuple[bytes, tuple[int, int]]:
        from PIL import Image
        import io

        buf = io.BytesIO()
        Image.new("RGB", (64, 64), color=(20, 40, 80)).save(buf, format="PNG")
        return (buf.getvalue(), (1920, 1080))


class _RecordingBrowser:
    is_running = False
    mode = "stealth_cdp"

    async def get_browser_state(self) -> dict[str, Any]:
        return {"running": False, "mode": "stealth_cdp", "url": None, "title": None}

    def sent_cdp_methods(self) -> list[str]:
        return []


class _RecordingTraces:
    def record_step(self, **_kwargs: Any) -> dict[str, Any]:
        return {"ok": True}

    async def seal_failure_recording(self, prefix: str = "failure") -> None:
        return None

    async def start_ring_recorder(self, _output: str) -> None:
        return None

    async def stop_ring_recorder(self) -> None:
        return None


class _NoopAsyncCloser:
    is_running = False
    active_viewer_count = 0
    idle_sec = 0.0

    async def close(self) -> None:
        return None

    async def stop_now(self) -> None:
        return None

    async def cleanup_all(self) -> None:
        return None


class _DummyVerify:
    async def capture_pre_state(self, **_kwargs: Any) -> Any:
        from types import SimpleNamespace

        return SimpleNamespace(
            url=None,
            url_known=False,
            title=None,
            active_window="Canvas",
            active_window_id=1,
            focused="",
            raw_png=b"",
        )

    async def verify_post_action(self, pre_state: Any, post_context_fn: Any = None, expect_change: bool = True) -> tuple[Any, bytes | None]:
        from ghostdesk.models import VerifyResult

        if callable(post_context_fn):
            await post_context_fn()
        return (
            VerifyResult(settled=True, changed=bool(expect_change), url_before=None, url_after=None),
            None,
        )


def _make_recording_daemon(tmp_path: Path) -> tuple[GhostDeskDaemon, list[dict[str, Any]]]:
    rpc_log: list[dict[str, Any]] = []
    client = HumanizedInputClient(screen_size=(1920, 1080), rng_seed=7)

    async def _fake_rpc(payload: dict[str, Any], timeout: float = 4.0) -> dict[str, Any]:
        rpc_log.append(dict(payload))
        op = payload.get("op")
        if op == "get_pos":
            return {"ok": True, "x": client._cur_x, "y": client._cur_y}
        if op == "path":
            pts = payload.get("points") or []
            if pts:
                return {"ok": True, "x": pts[-1][0], "y": pts[-1][1]}
        return {"ok": True}

    client._rpc = _fake_rpc  # type: ignore[method-assign]

    d = GhostDeskDaemon.__new__(GhostDeskDaemon)
    d.workspace_dir = tmp_path
    d.daemon_token = "tok-test"
    d.allow_no_auth = False
    d.action_lock = ActionLock(initial_mode="ai_auto")
    d.sway = _RecordingSway()  # type: ignore[assignment]
    d.coords = CoordinateMapper()
    d.input_client = client
    d.browser = _RecordingBrowser()  # type: ignore[assignment]
    d.chrome_launcher = type(
        "L", (), {"cdp": None, "pid": None, "profile_dir": "/tmp/p", "is_running": False}
    )()  # type: ignore[assignment]
    d.ocr = type("O", (), {"last_meta": {}})()  # type: ignore[assignment]
    d.verify_engine = _DummyVerify()  # type: ignore[assignment]
    d.traces = _RecordingTraces()  # type: ignore[assignment]
    d.atspi = _NoopAsyncCloser()  # type: ignore[assignment]
    d.wayvnc = _NoopAsyncCloser()  # type: ignore[assignment]
    d.app_launcher = _NoopAsyncCloser()  # type: ignore[assignment]
    d._snapshots = {}  # type: ignore[assignment]
    d.latest_snapshot = None
    d._snapshot_invalidated = False
    d._snapshot_stale_generation = 0
    d.last_screenshot_bytes = None
    d.last_screenshot_scale_size = None
    d._ws_subscribers = set()
    d._human_cleared_url = ""
    d._reaper_task = None
    d._bg_jobs = {}
    d._bg_jobs_done = {}
    return d, rpc_log


# ---------------------------------------------------------------------------
# 1. HumanizedInputClient staged drag (no release mid-drag, overshoot disabled)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_staged_drag_holds_button_across_moves_and_disables_overshoot(tmp_path: Path) -> None:
    d, rpc_log = _make_recording_daemon(tmp_path)
    ic = d.input_client

    down_res = await ic.mouse_down(x=100, y=200, button="left", exact=True)
    assert down_res["state"] == "down"
    assert down_res["held_buttons"] == ["left"]
    assert ic._cur_x == 100.0 and ic._cur_y == 200.0

    # Long move while holding left button: overshoot MUST be False, NO button up emitted
    mv1 = await ic.mouse_move(dx=600, dy=50)
    assert mv1["overshoot"] is False
    assert mv1["held_buttons"] == ["left"]
    assert mv1["x"] == 700.0 and mv1["y"] == 250.0
    assert not any(r.get("op") == "button" and r.get("state") == "up" for r in rpc_log)

    # Continue dragging further to absolute target
    mv2 = await ic.mouse_move(x=850, y=300)
    assert mv2["held_buttons"] == ["left"]
    assert mv2["x"] == 850.0 and mv2["y"] == 300.0
    assert not any(r.get("op") == "button" and r.get("state") == "up" for r in rpc_log)

    # Finally release
    up_res = await ic.mouse_up(button="left")
    assert up_res["state"] == "up"
    assert up_res["held_buttons"] == []
    assert any(r.get("op") == "button" and r.get("button") == "left" and r.get("state") == "up" for r in rpc_log)


@pytest.mark.asyncio
async def test_key_down_up_and_release_all_held(tmp_path: Path) -> None:
    d, rpc_log = _make_recording_daemon(tmp_path)
    ic = d.input_client

    await ic.mouse_down(x=50, y=50, button="left", exact=True)
    await ic.mouse_down(button="right")
    kd = await ic.key_down("Ctrl+Shift")
    assert kd["held_buttons"] == ["left", "right"]
    assert "Control_L" in kd["held_keys"] and "Shift_L" in kd["held_keys"]

    rel = await ic.release_all_held()
    assert sorted(rel["released_buttons"]) == ["left", "right"]
    assert ic.held_buttons == []
    assert ic.held_keys == []
    # LIFO key release: Shift_L released before Control_L
    up_keys = [r["key"] for r in rpc_log if r.get("op") == "key" and r.get("state") == "up"]
    assert up_keys.index("Shift_L") < up_keys.index("Control_L")


# ---------------------------------------------------------------------------
# 2. Daemon HTTP Routes: /act/mouse_*, /act/press state, /act/batch, /control release
# ---------------------------------------------------------------------------


def test_daemon_routes_staged_drag_batch_and_human_takeover_release(tmp_path: Path) -> None:
    d, rpc_log = _make_recording_daemon(tmp_path)
    app = create_app(daemon=d, daemon_token="tok-test")
    hdrs = {"X-GhostDesk-Token": "tok-test"}

    with TestClient(app) as client:
        # 1. mouse_down -> mouse_move (norm1000 delta) -> /state check -> mouse_up
        r1 = client.post("/act/mouse_down", headers=hdrs, json={"x": 200, "y": 300, "exact": True})
        assert r1.status_code == 200 and r1.json()["action"]["held_buttons"] == ["left"]

        # Simulate observation / state inspection mid-drag without releasing
        st = client.get("/state", headers=hdrs).json()
        assert st["held_buttons"] == ["left"]

        r2 = client.post(
            "/act/mouse_move",
            headers=hdrs,
            json={"dx": 100, "dy": 0, "coord_space": "norm1000"},
        )
        assert r2.status_code == 200
        mv_act = r2.json()["action"]
        assert mv_act["held_buttons"] == ["left"]
        assert mv_act["x"] == pytest.approx(200.0 + 192.0, abs=1.0)

        r3 = client.post("/act/mouse_up", headers=hdrs, json={"button": "all"})
        assert r3.status_code == 200 and r3.json()["action"]["held_buttons"] == []

        # 2. press state=down/up & batch_actions with atomic steps
        rp_down = client.post("/act/press", headers=hdrs, json={"keys": "Shift", "state": "down"})
        assert rp_down.status_code == 200 and "Shift_L" in rp_down.json()["action"]["held_keys"]
        rp_up = client.post("/act/press", headers=hdrs, json={"keys": "all", "state": "up"})
        assert rp_up.status_code == 200 and rp_up.json()["action"]["held_keys"] == []

        rb = client.post(
            "/act/batch",
            headers=hdrs,
            json={
                "verify": "none",
                "steps": [
                    {"action": "key_down", "keys": "Shift"},
                    {"action": "mouse_down", "x": 100, "y": 100, "exact": True},
                    {"action": "mouse_move", "dx": 50, "dy": 20},
                    {"action": "mouse_up"},
                    {"action": "key_up", "keys": "all"},
                ],
            },
        )
        assert rb.status_code == 200 and rb.json()["ok"] is True
        assert rb.json()["executed"] == 5

        # 3. Holding mouse button during human_takeover auto-releases to prevent stuck pointer
        client.post("/act/mouse_down", headers=hdrs, json={"x": 400, "y": 400, "exact": True})
        assert d.input_client.held_buttons == ["left"]
        rc = client.post("/control", headers=hdrs, json={"mode": "human_takeover", "reason": "manual"})
        assert rc.status_code == 200
        assert d.input_client.held_buttons == []
        assert any(r.get("op") == "button" and r.get("state") == "up" for r in rpc_log)


# ---------------------------------------------------------------------------
# 3. Host MCP Routing + SafetyReviewer on mouse_down / mouse_up
# ---------------------------------------------------------------------------


def test_mcp_atomic_pointer_routing_and_safety_reviewer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = GhostDeskConfig(
        state_dir=tmp_path / "state",
        workspace_dir=tmp_path / "ws",
        profiles_dir=tmp_path / "profiles",
        daemon_token="tok-daemon",
        default_env="default",
    )
    cfg.ensure_dirs()
    # `default` is an ordinary sandbox env now (no longer auto-fabricated), so
    # create it explicitly and keep it as this test's configured default env.
    cfg.ensure_env("default")
    cfg.default_env = "default"
    cfg.save()
    cid, _ = oauth.create_client(cfg, label="agent", allowed_envs=["*"])
    bearer, _ = oauth.issue_token(cfg, {"client_id": cid, "env": "default"}, ttl=3600)

    seen: list[tuple[str, dict[str, Any] | None]] = []

    async def _fake_daemon(
        env: SandboxEnvConfig,
        method: str,
        path: str,
        json_body: Any = None,
        timeout: float = 65.0,
        client: Any = None,
    ) -> dict[str, Any]:
        seen.append((path, json_body))
        return {"ok": True, "status": "ok", "verify": {"settled": True, "changed": True}}

    monkeypatch.setattr(mcp_tools, "_daemon_request", _fake_daemon)
    monkeypatch.setattr(
        container_mod,
        "_probe_daemon_health",
        lambda env, timeout=1.5: {"ok": True, "control_mode": "ai_auto", "screen_size": [1920, 1080]},
    )

    app = create_gateway_app(cfg)
    with TestClient(app) as client:
        sel = client.post(
            "/mcp",
            headers={"Authorization": f"Bearer {bearer}"},
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "env_select", "arguments": {"env": "default", "agent_name": "a", "purpose": "drag"}},
            },
        ).json()["result"]
        tok = json.loads(sel["content"][0]["text"])["lock_token"]

        for tool_name, targs, expected_route in (
            ("mouse_down", {"lock_token": tok, "x": 10, "y": 20}, "/act/mouse_down"),
            ("mouse_move", {"lock_token": tok, "dx": 50, "dy": 0}, "/act/mouse_move"),
            ("mouse_up", {"lock_token": tok, "button": "left"}, "/act/mouse_up"),
        ):
            resp = client.post(
                "/mcp",
                headers={"Authorization": f"Bearer {bearer}"},
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": tool_name, "arguments": targs},
                },
            )
            assert resp.status_code == 200
            assert resp.json()["result"].get("isError") is False
            assert seen[-1][0] == expected_route

        # High-stakes label on mouse_down no longer triggers automatic hand-back:
        # it is dispatched to the daemon like any other mouse_down.
        hs = client.post(
            "/mcp",
            headers={"Authorization": f"Bearer {bearer}"},
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "mouse_down",
                    "arguments": {"lock_token": tok, "text": "Confirm Payment"},
                },
            },
        ).json()["result"]
        assert hs.get("isError") is False
        hs_payload = json.loads(hs["content"][0]["text"])
        assert "needs_human" not in hs_payload
        assert hs_payload["status"] == "ok"
        assert seen[-1][0] == "/act/mouse_down"
