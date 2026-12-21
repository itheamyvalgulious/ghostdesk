"""Unit tests for Web UI per-tab environment visibility, multi-tab isolation, and `/api/ui/envs`."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
import pytest

from ghostdesk.host import gateway as gw_mod
from ghostdesk.host import oauth
from ghostdesk.host.config import GhostDeskConfig, SandboxEnvConfig
from ghostdesk.host.gateway import create_gateway_app


def _make_cfg(tmp_path: Path) -> GhostDeskConfig:
    cfg = GhostDeskConfig(
        state_dir=tmp_path / "state",
        workspace_dir=tmp_path / "ws",
        profiles_dir=tmp_path / "profiles",
        daemon_token="tok-secret",
        envs={
            "default": SandboxEnvConfig(
                name="default",
                profile="default",
                daemon_host="127.0.0.1",
                daemon_port=44780,
                daemon_token="tok-secret",
                vnc_host="127.0.0.1",
                vnc_port=5900,
                gpu_mode="intel",
                resolution="1920x1080",
                workspace_dir=tmp_path / "ws_default",
            ),
            "interiorpost": SandboxEnvConfig(
                name="interiorpost",
                profile="interiorpost",
                daemon_host="127.0.0.1",
                daemon_port=44790,
                daemon_token="tok-secret",
                vnc_host="127.0.0.1",
                vnc_port=5910,
                gpu_mode="intel",
                resolution="1440x900",
                workspace_dir=tmp_path / "ws_interiorpost",
            ),
        },
        default_env="default",
    )
    cfg.ensure_dirs()
    cfg.save()
    return cfg


def test_ui_entry_injects_meta_env_and_supports_per_tab_env_without_cookie_clobber(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_cfg(tmp_path)
    boot_tok = oauth.create_ui_bootstrap_token(cfg, env_name="default")

    async def _fake_daemon(env: SandboxEnvConfig, method: str, path: str, json_body: Any = None, timeout: float = 65.0, client: Any = None) -> dict[str, Any]:
        if path == "/healthz":
            return {
                "ok": True,
                "control_mode": "standalone" if env.name == "default" else "ai_auto",
                "screen_size": [1920, 1080] if env.name == "default" else [1440, 900],
                "chrome_running": env.name == "interiorpost",
                "gpu": {"gpu_mode": env.gpu_mode, "hardware_gpu": True, "verified": True, "gl_renderer": "Mesa Intel(R) UHD Graphics 630"},
            }
        if path == "/state":
            return {
                "ok": True,
                "control_mode": "standalone" if env.name == "default" else "ai_auto",
                "screen_size": [1920, 1080] if env.name == "default" else [1440, 900],
                "gpu": {"gpu_mode": env.gpu_mode, "hardware_gpu": True, "verified": True},
            }
        return {"ok": True}

    monkeypatch.setattr(gw_mod, "_daemon_request", _fake_daemon)

    app = create_gateway_app(cfg)
    with TestClient(app) as client:
        # 1. Redeem bootstrap token for default -> HTML contains <meta name="ghostdesk-env" content="default">
        r_boot = client.get("/ui", params={"token": boot_tok})
        assert r_boot.status_code == 200
        assert '<meta name="ghostdesk-env" content="default">' in r_boot.text
        assert r_boot.headers.get("X-GhostDesk-Env") == "default"
        assert 'id="select-env"' in r_boot.text
        assert 'id="gpu-badge"' in r_boot.text

        # 2. Tab 2 loads /ui?env=interiorpost using the SAME cookie -> gets interiorpost meta without clobbering Tab 1
        r_tab2 = client.get("/ui", params={"env": "interiorpost"})
        assert r_tab2.status_code == 200
        assert '<meta name="ghostdesk-env" content="interiorpost">' in r_tab2.text
        assert r_tab2.headers.get("X-GhostDesk-Env") == "interiorpost"

        # 3. Tab 1 queries /api/ui/state?env=default and Tab 2 queries /api/ui/state?env=interiorpost concurrently
        s1 = client.get("/api/ui/state", params={"env": "default"})
        s2 = client.get("/api/ui/state", params={"env": "interiorpost"})
        assert s1.status_code == 200 and s2.status_code == 200
        d1, d2 = s1.json(), s2.json()
        assert d1["env"] == "default" and d1["daemon_port"] == 44780 and d1["vnc_port"] == 5900
        assert d2["env"] == "interiorpost" and d2["daemon_port"] == 44790 and d2["vnc_port"] == 5910
        assert d1["available_envs"] == ["default", "interiorpost"]

        # 4. Header X-GhostDesk-Env works just like query param
        s2_hdr = client.get("/api/ui/state", headers={"X-GhostDesk-Env": "interiorpost"})
        assert s2_hdr.status_code == 200 and s2_hdr.json()["env"] == "interiorpost"

        # 5. /api/ui/envs returns all configured environments with live probe info
        envs_resp = client.get("/api/ui/envs", params={"env": "interiorpost"})
        assert envs_resp.status_code == 200
        envs_data = envs_resp.json()
        assert envs_data["ok"] is True
        assert envs_data["active_env"] == "interiorpost"
        names = [e["name"] for e in envs_data["environments"]]
        # `default_env` is listed first; no environment name is hardcoded.
        assert names == ["default", "interiorpost"]
        assert envs_data["environments"][1]["chrome_running"] is True
        assert envs_data["environments"][0]["gpu"]["verified"] is True

        # 6. Unknown env on API returns 404 and never auto-creates
        bad = client.get("/api/ui/state", params={"env": "nonexistent"})
        assert bad.status_code == 404
        assert bad.json()["error"] == "unknown_env"
        assert cfg.get_env("nonexistent") is None


def test_ws_vnc_respects_per_tab_env_query_param(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_cfg(tmp_path)
    sess_tok, _ = oauth.create_ui_session(cfg, env_name="default")

    daemon_calls: list[tuple[str, str]] = []
    connect_targets: list[tuple[str, int]] = []

    async def _fake_daemon(env: SandboxEnvConfig, method: str, path: str, json_body: Any = None, timeout: float = 65.0, client: Any = None) -> dict[str, Any]:
        daemon_calls.append((env.name, path))
        return {"ok": True, "host": "0.0.0.0", "port": 5900}

    class _FakeReader:
        def __init__(self) -> None:
            self._sent = False

        async def read(self, _n: int) -> bytes:
            if not self._sent:
                self._sent = True
                return b"RFB 003.008\n"
            await asyncio.sleep(0.02)
            return b""

    class _FakeWriter:
        def write(self, _data: bytes) -> None:
            return None

        async def drain(self) -> None:
            return None

        def close(self) -> None:
            return None

        async def wait_closed(self) -> None:
            return None

    async def _fake_open_connection(host: str, port: int):
        connect_targets.append((host, port))
        return _FakeReader(), _FakeWriter()

    monkeypatch.setattr(gw_mod, "_daemon_request", _fake_daemon)
    monkeypatch.setattr(asyncio, "open_connection", _fake_open_connection)

    app = create_gateway_app(cfg)
    with TestClient(app) as client:
        client.cookies.set(gw_mod.UI_SESSION_COOKIE, sess_tok)
        with client.websocket_connect("/ws/vnc?env=interiorpost", subprotocols=["binary"]) as ws:
            banner = ws.receive_bytes()
            assert banner == b"RFB 003.008\n"

    assert ("interiorpost", "/wayvnc/acquire") in daemon_calls
    assert ("interiorpost", "/wayvnc/release") in daemon_calls
    assert connect_targets == [("127.0.0.1", 5910)]


def test_ws_vnc_closes_cleanly_when_acquire_reports_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_cfg(tmp_path)
    sess_tok, _ = oauth.create_ui_session(cfg, env_name="default")

    async def _fake_daemon(env: SandboxEnvConfig, method: str, path: str, json_body: Any = None, timeout: float = 65.0, client: Any = None) -> dict[str, Any]:
        if path == "/wayvnc/acquire":
            return {"ok": False, "error": "wayvnc_missing", "detail": "wayvnc binary not found"}
        return {"ok": True}

    connect_called: list[Any] = []

    async def _fake_open_connection(*args: Any, **kwargs: Any):
        connect_called.append((args, kwargs))
        raise AssertionError("must not connect when acquire fails")

    monkeypatch.setattr(gw_mod, "_daemon_request", _fake_daemon)
    monkeypatch.setattr(asyncio, "open_connection", _fake_open_connection)

    app = create_gateway_app(cfg)
    with TestClient(app) as client:
        client.cookies.set(gw_mod.UI_SESSION_COOKIE, sess_tok)
        with pytest.raises(Exception):
            with client.websocket_connect("/ws/vnc?env=default", subprotocols=["binary"]) as ws:
                ws.receive_bytes()

    assert connect_called == []
