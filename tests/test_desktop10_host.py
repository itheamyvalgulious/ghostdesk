"""Tests for the built-in protected `desktop10` host env & removal of `default` specialness.

Covers:
- `GhostDeskConfig`: `desktop10` built-in (backend="host_x11", display=":10",
  protected=True), no fabricated `default` env, an existing `default` env is
  preserved as an ordinary deletable sandbox env, deleting it repoints
  `default_env`, protected envs refuse deletion, fields persist round-trip.
- `HostX11Driver`: non-destructive (spawns ONLY `ghostdesk-daemon`, stops only
  the recorded pid, never deletes host workspace), refuses unreachable display,
  env-aware `resolve_driver`.
- MCP `env_list` / `env_delete` / `env_create` and the CLI `env list` /
  `env delete` / driver resolution: `default` deletable, protected refused,
  backend/display/protected/runtime_driver surfaced.
- Web UI: `desktop10` ordered first, `/api/ui/envs` exposes backend/display/
  protected.
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from typing import Any

import pytest
from fastapi.testclient import TestClient

from ghostdesk.host import cli as cli_mod
from ghostdesk.host import container, oauth
from ghostdesk.host import mcp_env_tools
from ghostdesk.host.config import GhostDeskConfig, SandboxEnvConfig, load_config
from ghostdesk.host.container import (
    HostX11Driver,
    _discover_x11_session_env,
    resolve_driver,
)
from ghostdesk.host.gateway import create_gateway_app
from ghostdesk.host.routes_ui_api import _ordered_env_names


def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "GHOSTDESK_CONFIG",
        "GHOSTDESK_STATE_DIR",
        "GHOSTDESK_WORKSPACE_DIR",
        "GHOSTDESK_PROFILES_DIR",
        "GHOSTDESK_DAEMON_TOKEN",
        "GHOSTDESK_DESKTOP10_WORKSPACE",
    ):
        monkeypatch.delenv(key, raising=False)


def _cfg(tmp_path: Path) -> GhostDeskConfig:
    cfg = GhostDeskConfig(
        state_dir=tmp_path / "state",
        workspace_dir=tmp_path / "state" / "workspace",
        profiles_dir=tmp_path / "state" / "profiles",
        daemon_token="test-token",
        reviewer_enabled=False,
        block_private_networks=True,
    )
    cfg.ensure_dirs()
    return cfg


def _mcp_payload(result: dict[str, Any]) -> dict[str, Any]:
    blocks = result.get("content") or []
    assert blocks and blocks[0].get("type") == "text", f"unexpected MCP result: {result}"
    return json.loads(blocks[0]["text"])


# ---------------------------------------------------------------------------
# Config: built-in desktop10, no default specialness
# ---------------------------------------------------------------------------


def test_fresh_config_has_builtin_desktop10_and_no_fabricated_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_env(monkeypatch)
    cfg = _cfg(tmp_path)
    assert "desktop10" in cfg.envs
    assert "default" not in cfg.envs
    assert cfg.default_env == "desktop10"
    assert cfg.get_env("default") is None
    assert cfg.get_env(None) is cfg.envs["desktop10"]

    env = cfg.envs["desktop10"]
    assert env.backend == "host_x11"
    assert env.display == ":10"
    assert env.protected is True
    assert env.gpu_mode == "cpu"
    assert env.profile == "desktop10"
    assert env.workspace_dir == Path.home()
    # Non-colliding ports (not the global single-host pair).
    assert env.daemon_port not in (0, cfg.daemon_port)
    assert env.vnc_port not in (0, cfg.vnc_port)


def test_desktop10_workspace_env_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_env(monkeypatch)
    override = tmp_path / "custom-desktop10"
    monkeypatch.setenv("GHOSTDESK_DESKTOP10_WORKSPACE", str(override))
    cfg = _cfg(tmp_path)
    assert cfg.envs["desktop10"].workspace_dir == override


def test_config_persists_backend_display_protected_roundtrip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_env(monkeypatch)
    cfg = _cfg(tmp_path)
    saved = cfg.save()
    text = saved.read_text(encoding="utf-8")
    assert 'backend = "host_x11"' in text
    assert 'display = ":10"' in text
    assert "protected = true" in text

    loaded = load_config(saved)
    assert loaded.default_env == "desktop10"
    env = loaded.envs["desktop10"]
    assert env.backend == "host_x11"
    assert env.display == ":10"
    assert env.protected is True
    assert env.daemon_port == cfg.envs["desktop10"].daemon_port
    assert env.vnc_port == cfg.envs["desktop10"].vnc_port


def test_existing_default_env_is_preserved_as_normal_deletable_sandbox(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_env(monkeypatch)
    cfg = _cfg(tmp_path)
    cfg.envs["default"] = SandboxEnvConfig(
        name="default",
        profile="default",
        workspace_dir=cfg.state_dir / "envs" / "default" / "workspace",
        daemon_token="test-token",
    )
    cfg.default_env = "default"
    saved = cfg.save()

    loaded = load_config(saved)
    assert loaded.default_env == "default"
    default_env = loaded.envs["default"]
    assert default_env.backend == "sandbox"
    assert default_env.protected is False

    assert loaded.delete_env("default") is True
    assert "default" not in loaded.envs
    assert loaded.default_env == "desktop10"
    reloaded = load_config(saved)
    assert "default" not in reloaded.envs
    assert reloaded.default_env == "desktop10"


def test_delete_protected_env_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _clean_env(monkeypatch)
    cfg = _cfg(tmp_path)
    with pytest.raises(ValueError, match="protected"):
        cfg.delete_env("desktop10")
    assert "desktop10" in cfg.envs


def test_ensure_env_named_default_is_ordinary_and_deletable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_env(monkeypatch)
    cfg = _cfg(tmp_path)
    env = cfg.ensure_env("default")
    assert env.backend == "sandbox"
    assert env.protected is False
    assert cfg.delete_env("default") is True
    assert cfg.get_env("default") is None


def test_create_env_always_sandbox_and_unprotected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_env(monkeypatch)
    cfg = _cfg(tmp_path)
    env, created = cfg.create_env("sandbox-a")
    assert created is True
    assert env.backend == "sandbox"
    assert env.protected is False
    assert env.display == ""
    assert cfg.delete_env("sandbox-a") is True


def test_legacy_config_with_explicit_envs_does_not_reinject_desktop10(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_env(monkeypatch)
    state = tmp_path / "legacy"
    state.mkdir(parents=True)
    ws = state / "envs" / "default" / "workspace"
    ws.mkdir(parents=True)
    (state / "config.toml").write_text(
        "\n".join(
            [
                f'state_dir = "{state}"',
                f'workspace_dir = "{state / "workspace"}"',
                f'profiles_dir = "{state / "profiles"}"',
                'default_env = "default"',
                "",
                "[envs.default]",
                "enabled = true",
                'profile = "default"',
                f'workspace_dir = "{ws}"',
                'daemon_host = "127.0.0.1"',
                "daemon_port = 44780",
                'vnc_host = "127.0.0.1"',
                "vnc_port = 5900",
                'gpu_mode = "intel"',
                'resolution = "1920x1080"',
                'lang = "zh_CN.UTF-8"',
                'tz = "Asia/Shanghai"',
                "",
            ]
        ),
        encoding="utf-8",
    )
    legacy = load_config(state / "config.toml")
    assert legacy.default_env == "default"
    assert legacy.get_env("default") is not None
    assert legacy.envs["default"].protected is False
    # Explicit configured envs are authoritative: the hardcoded `desktop10`
    # fallback is never re-injected into a config that defines its own envs.
    assert "desktop10" not in legacy.envs


# ---------------------------------------------------------------------------
# HostX11Driver: non-destructive host desktop driver
# ---------------------------------------------------------------------------


def test_resolve_driver_is_env_aware(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_env(monkeypatch)
    cfg = _cfg(tmp_path)
    cfg.runtime_driver = "local"
    cfg.create_env("sandbox-a")

    host_drv = resolve_driver(cfg, env_name="desktop10")
    assert isinstance(host_drv, HostX11Driver)
    assert host_drv.driver_name == "host_x11"
    # Explicit container override must not hijack the host_x11 env.
    assert isinstance(
        resolve_driver(cfg, override="podman_quadlet", env_name="desktop10"),
        HostX11Driver,
    )

    sandbox_drv = resolve_driver(cfg, env_name="sandbox-a")
    assert not isinstance(sandbox_drv, HostX11Driver)
    assert sandbox_drv.driver_name == "local"


def test_host_x11_up_spawns_only_ghostdesk_daemon(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_env(monkeypatch)
    cfg = _cfg(tmp_path)
    drv = HostX11Driver(cfg)
    spawned: list[dict[str, Any]] = []

    class _FakeProc:
        def __init__(self) -> None:
            self.pid = 54321
            self.returncode = None

        def poll(self) -> int | None:
            return self.returncode

    def _fake_popen(argv, env=None, **kwargs):
        spawned.append({"argv": list(argv), "env": dict(env or {}), "kwargs": kwargs})
        return _FakeProc()

    monkeypatch.setattr(
        container, "_x11_display_reachable", lambda display, extra_env=None: True
    )
    monkeypatch.setattr(
        container,
        "_discover_x11_session_env",
        lambda display: {
            "XAUTHORITY": "/home/ithea/.Xauthority",
            "XDG_RUNTIME_DIR": "/run/user/1000",
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
            "AT_SPI_BUS_ADDRESS": "unix:path=/run/user/1000/xfce-rdp/at-spi/bus_10.0",
        },
    )
    monkeypatch.setattr(
        container, "_probe_daemon_health", lambda env, timeout=1.5: {"ok": True}
    )
    # The `xdpyinfo` authority probe is not a desktop process spawn; stub it so
    # `spawned` only tracks the daemon launch this test is about.
    monkeypatch.setattr(container, "_xdpyinfo_ok", lambda *a, **k: True)
    monkeypatch.setattr(container.subprocess, "Popen", _fake_popen)

    res = drv.up("desktop10")
    try:
        assert res["ok"] is True
        assert len(spawned) == 1
        call = spawned[0]
        assert call["argv"] == [sys.executable, "-m", "ghostdesk.sandbox.daemon"]
        # Never starts compositors / X / audio / input daemons.
        joined = " ".join(call["argv"]).lower()
        for forbidden in ("sway", "xorg", "pipewire", "dbus-daemon", "wlr-inputd", "xrdp"):
            assert forbidden not in joined
        env = call["env"]
        assert env["DISPLAY"] == ":10"
        assert env["GHOSTDESK_BACKEND"] == "x11"
        assert env["GHOSTDESK_HOST_NATIVE"] == "1"
        assert env["GHOSTDESK_DAEMON_HOST"] == "127.0.0.1"
        assert env["GHOSTDESK_DAEMON_PORT"] == str(cfg.envs["desktop10"].daemon_port)
        assert env["GHOSTDESK_DAEMON_TOKEN"]
        assert env["GHOSTDESK_WORKSPACE_DIR"] == str(Path.home())
        assert env["XAUTHORITY"] == "/home/ithea/.Xauthority"
        assert env["DBUS_SESSION_BUS_ADDRESS"] == "unix:path=/run/user/1000/bus"
        assert env["AT_SPI_BUS_ADDRESS"].endswith("bus_10.0")
        assert env["XDG_RUNTIME_DIR"] == "/run/user/1000"

        pid_file = drv.pid_file("desktop10")
        assert pid_file.is_file()
        assert pid_file.read_text(encoding="utf-8").strip() == "54321"
    finally:
        HostX11Driver._live_popens.pop(54321, None)


def test_host_x11_up_refuses_unreachable_display(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_env(monkeypatch)
    cfg = _cfg(tmp_path)
    drv = HostX11Driver(cfg)
    spawned: list[Any] = []
    monkeypatch.setattr(
        container, "_x11_display_reachable", lambda display, extra_env=None: False
    )
    monkeypatch.setattr(container.subprocess, "Popen", lambda *a, **k: spawned.append(a))

    res = drv.up("desktop10")
    assert res["ok"] is False
    assert res["error"] == "display_unreachable"
    assert spawned == []


def test_host_x11_down_stops_only_recorded_pid_and_removes_pidfile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_env(monkeypatch)
    cfg = _cfg(tmp_path)
    drv = HostX11Driver(cfg)
    pid = 43210
    drv.pid_file("desktop10").write_text(f"{pid}\n", encoding="utf-8")

    kill_calls: list[tuple[int, int]] = []

    def _fake_kill(target_pid: int, sig: int) -> None:
        kill_calls.append((int(target_pid), int(sig)))

    def _no_killpg(*args, **kwargs):  # pragma: no cover - must never run
        raise AssertionError("host_x11 driver must never kill process groups")

    # PID is reported exited right after SIGTERM.
    monkeypatch.setattr(container.os, "kill", _fake_kill)
    monkeypatch.setattr(container.os, "killpg", _no_killpg, raising=False)
    monkeypatch.setattr(container, "_local_pid_exited", lambda p: bool(kill_calls))

    res = drv.down("desktop10")
    assert res["ok"] is True
    assert res["stopped_pids"] == [pid]
    assert kill_calls == [(pid, signal.SIGTERM)]
    assert not drv.pid_file("desktop10").exists()


def test_host_x11_remove_never_deletes_host_workspace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_env(monkeypatch)
    ws = tmp_path / "host-workspace"
    ws.mkdir()
    keep = ws / "keep.txt"
    keep.write_text("host-data", encoding="utf-8")
    monkeypatch.setenv("GHOSTDESK_DESKTOP10_WORKSPACE", str(ws))
    cfg = _cfg(tmp_path)
    drv = HostX11Driver(cfg)
    assert cfg.envs["desktop10"].workspace_dir == ws

    res = drv.remove("desktop10")
    assert res["ok"] is True
    assert res["removed"] is False
    assert keep.read_text(encoding="utf-8") == "host-data"


def test_host_x11_status_and_doctor_shape(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_env(monkeypatch)
    cfg = _cfg(tmp_path)
    drv = HostX11Driver(cfg)
    monkeypatch.setattr(
        container, "_x11_display_reachable", lambda display, extra_env=None: True
    )
    monkeypatch.setattr(
        container,
        "_discover_x11_session_env",
        lambda display: {"XAUTHORITY": str(tmp_path / "xauth")},
    )

    st = drv.status("desktop10")
    assert st["driver"] == "host_x11"
    assert st["backend"] == "host_x11"
    assert st["protected"] is True
    assert st["display"] == ":10"
    assert st["daemon_alive"] is False
    assert st["daemon_reachable"] is False

    doc = drv.doctor("desktop10")
    assert doc["driver"] == "host_x11"
    assert doc["non_destructive"] is True
    for key in ("xdpyinfo", "xdotool", "xprop", "xrandr"):
        assert key in doc["checks"]
    assert "clipboard_tool" in doc["checks"]
    assert "xauth_present" in doc["checks"]
    assert "display_reachable" in doc["checks"]
    # No xauth file was created in tmp_path -> reported missing.
    assert doc["xauth_present"] is False


def test_x11_display_reachable_forwards_xauthority(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, Any] = {}

    class _Result:
        returncode = 0

    def _fake_run(argv, **kwargs):
        seen["argv"] = list(argv)
        seen["env"] = dict(kwargs.get("env") or {})
        return _Result()

    monkeypatch.setattr(
        container.shutil,
        "which",
        lambda name: "/usr/bin/xdpyinfo" if name == "xdpyinfo" else None,
    )
    monkeypatch.setattr(container.subprocess, "run", _fake_run)
    assert container._x11_display_reachable(":10", {"XAUTHORITY": "/tmp/xa"}) is True
    assert seen["argv"] == ["/usr/bin/xdpyinfo", "-display", ":10"]
    assert seen["env"]["XAUTHORITY"] == "/tmp/xa"


def test_discover_x11_session_env_returns_allowed_keys(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("XAUTHORITY", "/tmp/fake-xauth")
    found = _discover_x11_session_env(":10")
    allowed = {
        "XAUTHORITY",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "AT_SPI_BUS_ADDRESS",
    }
    assert set(found) <= allowed
    assert all(isinstance(v, str) and v for v in found.values())
    # No matching `/proc` session process in a clean test environment: the
    # fallback to os.environ supplies XAUTHORITY.
    if found:
        assert "XAUTHORITY" in found


def test_x11_display_reachable_retries_without_stray_xauthority(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stray `XAUTHORITY` must not make a reachable display look unreachable.

    Regression: `desktop10`'s host_x11 driver discovered
    `XAUTHORITY=/run/flatpak/Xauthority` from an unrelated Flatpak process that
    merely shared `DISPLAY=:10`; the `xdpyinfo` probe then failed with
    "Authorization required" and refused to start the env.
    """
    calls: list[dict[str, str]] = []

    class _Result:
        def __init__(self, rc: int) -> None:
            self.returncode = rc

    def _fake_run(argv, **kwargs):
        env = dict(kwargs.get("env") or {})
        calls.append(env)
        # Only the default authority (~/.Xauthority) authorizes the display.
        return _Result(1 if env.get("XAUTHORITY") else 0)

    monkeypatch.setattr(
        container.shutil,
        "which",
        lambda name: "/usr/bin/xdpyinfo" if name == "xdpyinfo" else None,
    )
    monkeypatch.setattr(container.subprocess, "run", _fake_run)
    assert (
        container._x11_display_reachable(":10", {"XAUTHORITY": "/run/flatpak/Xauthority"})
        is True
    )
    assert len(calls) == 2
    assert calls[0]["XAUTHORITY"] == "/run/flatpak/Xauthority"
    assert "XAUTHORITY" not in calls[1]


def test_prefer_working_xauthority_replaces_stray_auth_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A discovered-but-useless `XAUTHORITY` is replaced by the per-user one.

    Regression: `desktop10`'s host_x11 driver discovered
    `XAUTHORITY=/run/flatpak/Xauthority` from an unrelated Flatpak process that
    merely shared `DISPLAY=:10`, so the spawned daemon could not open the
    display ("Authorization required, but no authorization protocol specified").
    """
    home = tmp_path / "home"
    home.mkdir()
    default_auth = home / ".Xauthority"
    default_auth.write_bytes(b"\x00")
    stray = str(tmp_path / "flatpak-Xauthority")
    monkeypatch.setattr(container.Path, "home", classmethod(lambda cls: home))
    monkeypatch.setattr(
        container,
        "_xdpyinfo_ok",
        lambda display, extra_env=None, **kw: (extra_env or {}).get("XAUTHORITY")
        == str(default_auth),
    )
    picked = container._prefer_working_xauthority(":10", {"XAUTHORITY": stray})
    assert picked["XAUTHORITY"] == str(default_auth)

    # An authority that does work is kept as-is.
    ok = container._prefer_working_xauthority(":10", {"XAUTHORITY": str(default_auth)})
    assert ok["XAUTHORITY"] == str(default_auth)


# ---------------------------------------------------------------------------
# MCP handlers
# ---------------------------------------------------------------------------


def test_mcp_env_list_exposes_backend_protected_and_runtime_driver(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_env(monkeypatch)
    cfg = _cfg(tmp_path)
    cfg.runtime_driver = "local"
    cfg.create_env("sandbox-a")

    payload = _mcp_payload(asyncio.run(mcp_env_tools.handle_env_list(cfg, env_name="desktop10")))
    by_name = {e["name"]: e for e in payload["environments"]}
    host = by_name["desktop10"]
    assert host["backend"] == "host_x11"
    assert host["display"] == ":10"
    assert host["protected"] is True
    assert host["runtime_driver"] == "host_x11"

    sandbox = by_name["sandbox-a"]
    assert sandbox["backend"] == "sandbox"
    assert sandbox["display"] == ""
    assert sandbox["protected"] is False
    assert sandbox["runtime_driver"] != "host_x11"
    assert payload["runtime_driver"] == "host_x11"


def test_mcp_env_delete_refuses_protected_but_allows_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_env(monkeypatch)
    cfg = _cfg(tmp_path)
    cfg.create_env("default")
    # Make `default` the configured default env to prove it still deletes.
    cfg.default_env = "default"

    refused = _mcp_payload(
        asyncio.run(
            mcp_env_tools.handle_env_delete(
                cfg, {"env": "desktop10", "confirm": "desktop10"}
            )
        )
    )
    assert refused["error"] == "cannot_delete_protected_env"
    assert "desktop10" in cfg.envs

    purge_calls: list[str] = []

    async def _fake_purge(c: Any, target: Any) -> dict[str, Any]:
        purge_calls.append(target.name)
        return {"down_ok": True, "remove_ok": True, "down": {"ok": True}}

    def _fake_remove_ws(c: Any, target: Any) -> dict[str, Any]:
        return {"workspace_removed": True}

    deleted = _mcp_payload(
        asyncio.run(
            mcp_env_tools.handle_env_delete(
                cfg,
                {"env": "default", "confirm": "default"},
                purge_runtime=_fake_purge,
                remove_workspace=_fake_remove_ws,
            )
        )
    )
    assert deleted["ok"] is True and deleted["deleted"] is True
    assert purge_calls == ["default"]
    assert "default" not in cfg.envs
    assert cfg.default_env == "desktop10"


def test_mcp_env_create_stays_sandbox_and_unprotected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_env(monkeypatch)
    cfg = _cfg(tmp_path)
    out = _mcp_payload(
        asyncio.run(
            mcp_env_tools.handle_env_create(cfg, {"name": "fresh", "start": False})
        )
    )
    assert out["ok"] is True and out["created"] is True
    env = cfg.envs["fresh"]
    assert env.backend == "sandbox"
    assert env.protected is False


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def test_cli_env_list_includes_backend_display_protected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    _clean_env(monkeypatch)
    cfg = _cfg(tmp_path)
    saved = cfg.save()
    monkeypatch.setenv("GHOSTDESK_CONFIG", str(saved))
    assert cli_mod.main(["--config", str(saved), "env", "list"]) == 0
    out = json.loads(capsys.readouterr().out)
    envs = {e["name"]: e for e in out["environments"]}
    host = envs["desktop10"]
    assert host["backend"] == "host_x11"
    assert host["display"] == ":10"
    assert host["protected"] is True


def test_cli_env_delete_refuses_protected_and_allows_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    _clean_env(monkeypatch)
    cfg = _cfg(tmp_path)
    cfg.create_env("default")
    saved = cfg.save()

    monkeypatch.setattr(cli_mod, "load_config", lambda _p=None: cfg)

    rc = cli_mod.main(
        ["--config", str(saved), "env", "delete", "desktop10", "--confirm", "desktop10"]
    )
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and out["ok"] is False
    assert out["error"] == "cannot_delete_protected_env"
    assert "desktop10" in cfg.envs

    class _FakeDriver:
        driver_name = "fake"

        def down(self, env_name: str = "") -> dict[str, Any]:
            return {"ok": True}

        def remove(self, env_name: str = "") -> dict[str, Any]:
            return {"ok": True, "removed": False}

    monkeypatch.setattr(cli_mod, "resolve_driver", lambda c, override=None: _FakeDriver())
    rc2 = cli_mod.main(
        [
            "--config",
            str(saved),
            "env",
            "delete",
            "default",
            "--confirm",
            "default",
            "--driver",
            "local",
        ]
    )
    out2 = json.loads(capsys.readouterr().out)
    assert rc2 == 0, out2
    assert out2["ok"] is True and out2["deleted"] is True
    assert "default" not in cfg.envs


def test_cli_up_passes_env_name_to_resolve_driver(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    _clean_env(monkeypatch)
    cfg = _cfg(tmp_path)
    saved = cfg.save()
    captured: dict[str, Any] = {}

    class _FakeDriver:
        driver_name = "host_x11"

        def up(self, env_name: str = "") -> dict[str, Any]:
            captured["up_env"] = env_name
            return {"ok": True}

    def _fake_resolve(c: Any, override: str | None = None, env_name: str | None = None):
        captured["resolve_env"] = env_name
        return _FakeDriver()

    monkeypatch.setattr(cli_mod, "load_config", lambda _p=None: cfg)
    monkeypatch.setattr(cli_mod, "resolve_driver", _fake_resolve)
    rc = cli_mod.main(["--config", str(saved), "up", "--env", "desktop10"])
    capsys.readouterr()
    assert rc == 0
    assert captured == {"resolve_env": "desktop10", "up_env": "desktop10"}


# ---------------------------------------------------------------------------
# Web UI ordering / metadata
# ---------------------------------------------------------------------------


def test_ordered_env_names_puts_desktop10_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_env(monkeypatch)
    cfg = _cfg(tmp_path)
    cfg.create_env("alpha")
    cfg.create_env("default")
    assert _ordered_env_names(cfg)[0] == "desktop10"
    assert _ordered_env_names(cfg) == ["desktop10", "alpha", "default"]


def test_api_ui_envs_exposes_backend_display_protected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_env(monkeypatch)
    cfg = _cfg(tmp_path)
    app = create_gateway_app(cfg)
    boot = oauth.create_ui_bootstrap_token(cfg, env_name="desktop10")
    with TestClient(app) as client:
        resp = client.get(f"/ui?token={boot}")
        assert resp.status_code == 200
        listing = client.get("/api/ui/envs")
        assert listing.status_code == 200, listing.text
        data = listing.json()
    assert data["ok"] is True
    assert data["active_env"] == "desktop10"
    names = [e["name"] for e in data["environments"]]
    assert names[0] == "desktop10"
    host = data["environments"][0]
    assert host["backend"] == "host_x11"
    assert host["display"] == ":10"
    assert host["protected"] is True
