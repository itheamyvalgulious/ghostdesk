"""Tests for generalized X11/Wayland VNC manager, host_wayland desktops, and root ghostdesk.toml."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from ghostdesk.host import cli as cli_mod
from ghostdesk.host import container
from ghostdesk.host.config import (
    GhostDeskConfig,
    SandboxEnvConfig,
    load_config,
    resolve_config_path,
)
from ghostdesk.host.container import HostWaylandDriver, resolve_driver
from ghostdesk.sandbox import wayvnc as wayvnc_mod
from ghostdesk.sandbox.wayvnc import WayvncManager


class _FakeProc:
    pid = 61234

    def __init__(self) -> None:
        self.returncode: int | None = None
        self.terminated = False
        self.killed = False

    def terminate(self) -> None:
        self.terminated = True
        self.returncode = 0

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9

    async def wait(self) -> int:
        return int(self.returncode or 0)


def _fake_sway() -> Any:
    return SimpleNamespace(resolve_wayland_display=lambda: None)


def _patch_spawn(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    async def _fake_exec(*argv: Any, **kwargs: Any):
        calls.append({"argv": list(argv), "env": dict(kwargs.get("env") or {}), "kwargs": kwargs})
        return _FakeProc()

    monkeypatch.setattr(wayvnc_mod.asyncio, "create_subprocess_exec", _fake_exec)

    async def _ready(self: WayvncManager, timeout: float = 3.0) -> bool:
        return True

    monkeypatch.setattr(WayvncManager, "_wait_tcp_ready", _ready)
    return calls


def _clean_vnc_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for key in (
        "GHOSTDESK_BACKEND",
        "GHOSTDESK_VNC_BACKEND",
        "GHOSTDESK_VNC_COMMAND",
        "GHOSTDESK_VNC_HOST",
        "GHOSTDESK_VNC_PORT",
        "GHOSTDESK_WAYVNC_HOST",
        "GHOSTDESK_WAYVNC_PORT",
        "GHOSTDESK_WAYVNC_IDLE_SEC",
        "WAYLAND_DISPLAY",
        "XDG_RUNTIME_DIR",
        "DISPLAY",
        "XAUTHORITY",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("GHOSTDESK_LOG_DIR", str(tmp_path / "logs"))


def test_x11_vnc_prefers_x11vnc_with_forever_shared_nopw(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_vnc_env(monkeypatch, tmp_path)
    monkeypatch.setenv("GHOSTDESK_BACKEND", "x11")
    monkeypatch.setenv("DISPLAY", ":10")
    monkeypatch.setenv("XAUTHORITY", "/tmp/fake-Xauthority")
    monkeypatch.setenv("GHOSTDESK_VNC_HOST", "127.0.0.1")
    monkeypatch.setenv("GHOSTDESK_VNC_PORT", "5920")
    monkeypatch.setattr(
        wayvnc_mod.shutil,
        "which",
        lambda name: "/usr/bin/x11vnc" if name == "x11vnc" else None,
    )
    calls = _patch_spawn(monkeypatch)

    mgr = WayvncManager(_fake_sway())
    res = asyncio.run(mgr.acquire("viewer-1"))
    assert res["ok"] is True
    assert res["running"] is True
    assert res["started"] is True
    assert res["host"] == "127.0.0.1"
    assert res["port"] == 5920
    assert res["vnc_backend"] == "x11vnc"
    assert len(calls) == 1
    argv = calls[0]["argv"]
    assert argv[0] == "/usr/bin/x11vnc"
    for expected in ("-display", ":10", "-rfbport", "5920", "-forever", "-shared", "-nopw"):
        assert expected in argv
    assert argv[argv.index("-listen") + 1] == "127.0.0.1"
    env = calls[0]["env"]
    assert env["DISPLAY"] == ":10"
    assert env["XAUTHORITY"] == "/tmp/fake-Xauthority"
    assert env["GHOSTDESK_VNC_PORT"] == "5920"


def test_x11_vnc_falls_back_to_x0vncserver(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_vnc_env(monkeypatch, tmp_path)
    monkeypatch.setenv("GHOSTDESK_BACKEND", "x11")
    monkeypatch.setenv("DISPLAY", ":10")
    monkeypatch.setenv("GHOSTDESK_VNC_PORT", "5920")
    monkeypatch.setattr(
        wayvnc_mod.shutil,
        "which",
        lambda name: "/usr/bin/x0vncserver" if name == "x0vncserver" else None,
    )
    calls = _patch_spawn(monkeypatch)

    mgr = WayvncManager(_fake_sway())
    res = asyncio.run(mgr.acquire("viewer-1"))
    assert res["ok"] is True
    assert res["vnc_backend"] == "x0vncserver"
    argv = calls[0]["argv"]
    assert argv[0] == "/usr/bin/x0vncserver"
    assert "-display=:10" in argv
    assert "-rfbport=5920" in argv
    assert "-SecurityTypes=None" in argv
    assert "-localhost" in argv


def test_x11_vnc_custom_command_placeholders_and_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_vnc_env(monkeypatch, tmp_path)
    monkeypatch.setenv("GHOSTDESK_BACKEND", "x11")
    monkeypatch.setenv("DISPLAY", ":10")
    monkeypatch.setenv("GHOSTDESK_VNC_PORT", "5921")
    monkeypatch.setenv(
        "GHOSTDESK_VNC_COMMAND",
        "myvnc --bind {host} --port {port} --display {display}",
    )
    calls = _patch_spawn(monkeypatch)

    mgr = WayvncManager(_fake_sway())
    res = asyncio.run(mgr.acquire("viewer-1"))
    assert res["ok"] is True
    assert res["vnc_backend"] == "custom"
    assert calls[0]["argv"] == [
        "myvnc",
        "--bind",
        "127.0.0.1",
        "--port",
        "5921",
        "--display",
        ":10",
    ]
    assert calls[0]["env"]["GHOSTDESK_VNC_PORT"] == "5921"
    assert calls[0]["env"]["VNC_PORT"] == "5921"
    assert calls[0]["env"]["DISPLAY"] == ":10"


def test_x11_vnc_missing_binary_logs_warning_and_returns_ok_false(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    _clean_vnc_env(monkeypatch, tmp_path)
    monkeypatch.setenv("GHOSTDESK_BACKEND", "x11")
    monkeypatch.setenv("DISPLAY", ":10")
    monkeypatch.setattr(wayvnc_mod.shutil, "which", lambda name: None)

    mgr = WayvncManager(_fake_sway())
    with caplog.at_level(logging.WARNING):
        res = asyncio.run(mgr.acquire("viewer-1"))
    assert res["ok"] is False
    assert res["running"] is False
    assert "x11vnc" in res["error"]
    assert "x11vnc" in res["detail"]
    assert res["active_clients"] == 0
    assert any("VNC server unavailable" in r.message for r in caplog.records)


def test_x11_vnc_missing_display_logs_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    _clean_vnc_env(monkeypatch, tmp_path)
    monkeypatch.setenv("GHOSTDESK_BACKEND", "x11")
    monkeypatch.setattr(
        wayvnc_mod.shutil, "which", lambda name: "/usr/bin/x11vnc" if name == "x11vnc" else None
    )
    mgr = WayvncManager(_fake_sway())
    with caplog.at_level(logging.WARNING):
        res = asyncio.run(mgr.acquire("viewer-1"))
    assert res["ok"] is False
    assert "DISPLAY" in res["error"]
    assert any("VNC server unavailable" in r.message for r in caplog.records)


def test_wayland_vnc_uses_wayvnc_with_wayland_display_and_runtime_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_vnc_env(monkeypatch, tmp_path)
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/1000")
    monkeypatch.setenv("GHOSTDESK_VNC_PORT", "5900")
    monkeypatch.setattr(
        wayvnc_mod.shutil,
        "which",
        lambda name: "/usr/bin/wayvnc" if name == "wayvnc" else None,
    )
    calls = _patch_spawn(monkeypatch)
    sway = SimpleNamespace(resolve_wayland_display=lambda: "wayland-1")

    mgr = WayvncManager(sway)
    res = asyncio.run(mgr.acquire("viewer-2"))
    assert res["ok"] is True
    assert res["vnc_backend"] == "wayvnc"
    assert calls[0]["argv"] == ["/usr/bin/wayvnc", "127.0.0.1", "5900"]
    env = calls[0]["env"]
    assert env["WAYLAND_DISPLAY"] == "wayland-1"
    assert env["XDG_RUNTIME_DIR"] == "/run/user/1000"
    assert env["GHOSTDESK_VNC_PORT"] == "5900"


# ---------------------------------------------------------------------------
# host_wayland config / driver
# ---------------------------------------------------------------------------


def test_host_wayland_config_roundtrip_no_desktop10_and_protected_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for key in ("GHOSTDESK_CONFIG", "GHOSTDESK_STATE_DIR", "GHOSTDESK_PROJECT_ROOT"):
        monkeypatch.delenv(key, raising=False)
    cfg_path = tmp_path / "ghostdesk.toml"
    cfg_path.write_text(
        "\n".join(
            [
                f'state_dir = "{tmp_path / "state"}"',
                'default_env = "cosmic"',
                "",
                "[envs.cosmic]",
                "enabled = true",
                'profile = "cosmic"',
                'backend = "host_wayland"',
                'wayland_display = "wayland-1"',
                'xdg_runtime_dir = "/run/user/1000"',
                'display = ":0"',
                'xauthority = "/home/ithea/.Xauthority"',
                'vnc_backend = "wayvnc"',
                'vnc_command = "custom-vnc --port {port}"',
                "protected = true",
                f'workspace_dir = "{tmp_path / "cosmic-ws"}"',
                'daemon_host = "127.0.0.1"',
                "daemon_port = 44820",
                'vnc_host = "127.0.0.1"',
                "vnc_port = 5940",
                'gpu_mode = "cpu"',
                "",
            ]
        ),
        encoding="utf-8",
    )
    cfg = load_config(cfg_path)
    assert "desktop10" not in cfg.envs
    assert cfg.default_env == "cosmic"
    env = cfg.envs["cosmic"]
    assert env.backend == "host_wayland"
    assert env.wayland_display == "wayland-1"
    assert env.xdg_runtime_dir == "/run/user/1000"
    assert env.display == ":0"
    assert env.xauthority == "/home/ithea/.Xauthority"
    assert env.vnc_backend == "wayvnc"
    assert env.vnc_command == "custom-vnc --port {port}"
    assert env.protected is True

    # Persisted serialization includes all new host-desktop fields.
    cfg2 = load_config(cfg_path)
    saved = cfg2.save()
    text = saved.read_text(encoding="utf-8")
    assert 'backend = "host_wayland"' in text
    assert 'wayland_display = "wayland-1"' in text
    assert 'xdg_runtime_dir = "/run/user/1000"' in text
    assert 'vnc_backend = "wayvnc"' in text
    assert 'vnc_command = "custom-vnc --port {port}"' in text
    assert "protected = true" in text
    reloaded = load_config(saved)
    assert reloaded.envs["cosmic"].wayland_display == "wayland-1"

    # Protected is driven by env.protected, not the environment name.
    with pytest.raises(ValueError, match="protected"):
        cfg.delete_env("cosmic")
    env.protected = False
    assert cfg.delete_env("cosmic") is True
    assert "cosmic" not in cfg.envs


def test_host_wayland_driver_up_spawns_only_daemon_with_wayland_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for key in ("GHOSTDESK_BACKEND", "GHOSTDESK_VNC_BACKEND", "GHOSTDESK_VNC_COMMAND"):
        monkeypatch.delenv(key, raising=False)
    run_user = tmp_path / "run-user"
    run_user.mkdir()
    (run_user / "wayland-1").write_text("", encoding="utf-8")
    ws = tmp_path / "cosmic-ws"
    ws.mkdir()
    cfg = GhostDeskConfig(
        state_dir=tmp_path / "state",
        workspace_dir=tmp_path / "workspace",
        profiles_dir=tmp_path / "profiles",
        daemon_token="test-token",
        envs={
            "cosmic": SandboxEnvConfig(
                name="cosmic",
                profile="cosmic",
                backend="host_wayland",
                wayland_display="wayland-1",
                xdg_runtime_dir=str(run_user),
                vnc_backend="wayvnc",
                vnc_command="custom-vnc {port}",
                vnc_host="127.0.0.1",
                vnc_port=5940,
                daemon_port=44820,
                workspace_dir=ws,
                daemon_token="test-token",
            )
        },
        default_env="cosmic",
    )
    cfg.ensure_dirs()
    assert "desktop10" not in cfg.envs
    drv = resolve_driver(cfg, env_name="cosmic")
    assert isinstance(drv, HostWaylandDriver)
    assert drv.driver_name == "host_wayland"

    spawned: list[dict[str, Any]] = []

    class _FakeProc:
        pid = 55555
        returncode = None

        def poll(self) -> int | None:
            return self.returncode

    def _fake_popen(argv, env=None, **kwargs):
        spawned.append({"argv": list(argv), "env": dict(env or {}), "kwargs": kwargs})
        return _FakeProc()

    monkeypatch.setattr(container.subprocess, "Popen", _fake_popen)
    monkeypatch.setattr(container, "_probe_daemon_health", lambda env, timeout=1.5: {"ok": True})

    res = drv.up("cosmic")
    try:
        assert res["ok"] is True
        assert res["driver"] == "host_wayland"
        assert res["wayland_display"] == "wayland-1"
        assert len(spawned) == 1
        call = spawned[0]
        assert call["argv"] == [container.sys.executable, "-m", "ghostdesk.sandbox.daemon"]
        env = call["env"]
        assert env["WAYLAND_DISPLAY"] == "wayland-1"
        assert env["XDG_RUNTIME_DIR"] == str(run_user)
        assert env["GHOSTDESK_BACKEND"] == "wayland"
        assert env["GHOSTDESK_HOST_NATIVE"] == "1"
        assert env["GHOSTDESK_VNC_HOST"] == "127.0.0.1"
        assert env["GHOSTDESK_VNC_PORT"] == "5940"
        assert env["GHOSTDESK_VNC_BACKEND"] == "wayvnc"
        assert env["GHOSTDESK_VNC_COMMAND"] == "custom-vnc {port}"
        assert drv.pid_file("cosmic").read_text(encoding="utf-8").strip() == "55555"
    finally:
        HostWaylandDriver._live_popens.pop(55555, None)


def test_host_wayland_refuses_unreachable_compositor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = GhostDeskConfig(
        state_dir=tmp_path / "state",
        daemon_token="test-token",
        envs={
            "cosmic": SandboxEnvConfig(
                name="cosmic",
                backend="host_wayland",
                wayland_display="wayland-1",
                xdg_runtime_dir=str(tmp_path / "missing-runtime"),
                workspace_dir=tmp_path / "ws",
            )
        },
        default_env="cosmic",
    )
    drv = HostWaylandDriver(cfg)
    res = drv.up("cosmic")
    assert res["ok"] is False
    assert res["error"] == "display_unreachable"
    assert "wayland-1" in res["detail"]


def test_host_x11_env_passes_vnc_host_and_port_to_daemon(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for key in ("GHOSTDESK_BACKEND", "GHOSTDESK_VNC_BACKEND", "GHOSTDESK_VNC_COMMAND"):
        monkeypatch.delenv(key, raising=False)
    cfg = GhostDeskConfig(
        state_dir=tmp_path / "state",
        daemon_token="test-token",
        envs={
            "realx": SandboxEnvConfig(
                name="realx",
                backend="host_x11",
                display=":42",
                xauthority="/tmp/xa",
                vnc_host="127.0.0.1",
                vnc_port=5920,
                vnc_backend="x11vnc",
                vnc_command="",
                daemon_port=44800,
                workspace_dir=tmp_path / "ws",
                daemon_token="test-token",
            )
        },
        default_env="realx",
    )
    cfg.ensure_dirs()
    drv = container.HostX11Driver(cfg)
    spawned: list[dict[str, Any]] = []

    class _FakeProc:
        pid = 54322
        returncode = None

        def poll(self) -> int | None:
            return self.returncode

    def _fake_popen(argv, env=None, **kwargs):
        spawned.append({"argv": list(argv), "env": dict(env or {}), "kwargs": kwargs})
        return _FakeProc()

    monkeypatch.setattr(container, "_x11_display_reachable", lambda display, extra_env=None: True)
    monkeypatch.setattr(
        container,
        "_discover_x11_session_env",
        lambda display: {"XAUTHORITY": "/tmp/xa", "XDG_RUNTIME_DIR": "/run/user/1000"},
    )
    monkeypatch.setattr(container, "_probe_daemon_health", lambda env, timeout=1.5: {"ok": True})
    monkeypatch.setattr(container.subprocess, "Popen", _fake_popen)

    res = drv.up("realx")
    try:
        assert res["ok"] is True
        env = spawned[0]["env"]
        assert env["DISPLAY"] == ":42"
        assert env["XAUTHORITY"] == "/tmp/xa"
        assert env["GHOSTDESK_VNC_HOST"] == "127.0.0.1"
        assert env["GHOSTDESK_VNC_PORT"] == "5920"
        assert env["GHOSTDESK_VNC_BACKEND"] == "x11vnc"
    finally:
        container.HostX11Driver._live_popens.pop(54322, None)


# ---------------------------------------------------------------------------
# Unified root `ghostdesk.toml` config resolution + CLI `env add` / `config`
# ---------------------------------------------------------------------------


def test_config_resolution_precedence_root_over_legacy_and_default_save(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "proj"
    state = tmp_path / "state"
    project.mkdir()
    state.mkdir()
    for key in ("GHOSTDESK_CONFIG", "GHOSTDESK_PROJECT_ROOT", "GHOSTDESK_STATE_DIR"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("GHOSTDESK_PROJECT_ROOT", str(project))
    monkeypatch.setenv("GHOSTDESK_STATE_DIR", str(state))

    root_toml = project / "ghostdesk.toml"
    legacy_toml = state / "config.toml"
    root_toml.write_text('gateway_port = 18181\ntunnel_mode = "tailscale"\n', encoding="utf-8")
    legacy_toml.write_text('gateway_port = 18282\ntunnel_mode = "cloudflare"\n', encoding="utf-8")

    # Root ghostdesk.toml wins over the legacy state config.
    assert resolve_config_path() == root_toml
    cfg = load_config()
    assert cfg.gateway_port == 18181
    assert cfg.tunnel_mode == "tailscale"
    cfg.gateway_port = 18182
    assert cfg.save() == root_toml
    assert "18182" in root_toml.read_text(encoding="utf-8")

    # GHOSTDESK_CONFIG wins over root ghostdesk.toml.
    explicit = tmp_path / "explicit.toml"
    explicit.write_text("gateway_port = 18383\n", encoding="utf-8")
    monkeypatch.setenv("GHOSTDESK_CONFIG", str(explicit))
    assert resolve_config_path() == explicit
    assert load_config().gateway_port == 18383
    monkeypatch.delenv("GHOSTDESK_CONFIG")
    # Explicit --config argument wins over env/root too.
    assert resolve_config_path(root_toml) == root_toml
    assert resolve_config_path(explicit) == explicit

    # Without root file, legacy state config is the fallback.
    root_toml.unlink()
    assert resolve_config_path() == legacy_toml
    cfg_legacy = load_config()
    assert cfg_legacy.gateway_port == 18282
    assert cfg_legacy._config_target() == legacy_toml

    # With neither present, the default save target is <project_root>/ghostdesk.toml.
    legacy_toml.unlink()
    assert resolve_config_path() == root_toml
    cfg_new = load_config()
    assert cfg_new._config_target() == root_toml
    cfg_new.gateway_port = 18484
    assert cfg_new.save() == root_toml
    assert root_toml.is_file()
    assert "18484" in root_toml.read_text(encoding="utf-8")


def test_cli_config_path_and_env_add_host_wayland(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    project = tmp_path / "proj"
    state = tmp_path / "state"
    project.mkdir()
    state.mkdir()
    for key in (
        "GHOSTDESK_CONFIG",
        "GHOSTDESK_PROJECT_ROOT",
        "GHOSTDESK_STATE_DIR",
        "GHOSTDESK_DAEMON_TOKEN",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("GHOSTDESK_PROJECT_ROOT", str(project))
    monkeypatch.setenv("GHOSTDESK_STATE_DIR", str(state))
    root_toml = project / "ghostdesk.toml"

    # `config path` points at the canonical root file before it exists.
    assert cli_mod.main(["config", "path"]) == 0
    assert capsys.readouterr().out.strip() == str(root_toml)

    ws = tmp_path / "cosmic-ws"
    rc = cli_mod.main(
        [
            "env",
            "add",
            "cosmic",
            "--backend",
            "host_wayland",
            "--wayland-display",
            "wayland-1",
            "--xdg-runtime-dir",
            "/run/user/1000",
            "--vnc-backend",
            "wayvnc",
            "--vnc-command",
            "custom-vnc {port}",
            "--workspace",
            str(ws),
            "--protected",
            "--default",
            "--daemon-port",
            "44820",
            "--vnc-port",
            "5940",
        ]
    )
    out = json.loads(capsys.readouterr().out)
    assert rc == 0, out
    assert out["ok"] is True and out["created"] is True
    assert out["env"]["name"] == "cosmic"
    assert out["env"]["backend"] == "host_wayland"
    assert out["env"]["protected"] is True
    assert out["default_env"] == "cosmic"
    assert out["config_path"] == str(root_toml)
    assert root_toml.is_file()
    assert "daemon_token" not in root_toml.read_text(encoding="utf-8")

    loaded = load_config(root_toml)
    env = loaded.envs["cosmic"]
    assert env.backend == "host_wayland"
    assert env.wayland_display == "wayland-1"
    assert env.xdg_runtime_dir == "/run/user/1000"
    assert env.vnc_backend == "wayvnc"
    assert env.vnc_command == "custom-vnc {port}"
    assert env.workspace_dir == ws
    assert env.protected is True
    assert loaded.default_env == "cosmic"

    # `config show` reports the root path and never leaks daemon_token.
    assert cli_mod.main(["config", "show"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["config_path"] == str(root_toml)
    assert shown["envs"]["cosmic"]["backend"] == "host_wayland"
    assert "daemon_token" not in shown["envs"]["cosmic"]
