"""R21 host regression tests: LocalProcessDriver sway launch fixes.

Live in-container evidence: LocalProcessDriver.up started sway without
WLR_BACKENDS and without --unsupported-gpu, so sway exited outright
("Proprietary Nvidia drivers are NOT supported") on GPU-less /
proprietary-Nvidia hosts, leaving wayland_display empty and every
browser call downstream failing. The Quadlet/Compose drivers already
carry WLR_BACKENDS=headless via build_gpu_env(); the local driver now:

- puts WLR_BACKENDS into proc_env (default headless, explicit caller
  env wins) after build_gpu_env() so the override is not clobbered;
- launches sway as ["sway", "--unsupported-gpu", "-c", ...] (flag
  before -c; hidden-but-accepted in sway 1.9, verified in the image);
- reports sway_running=False in the up() result (and pids.json record)
  when sway never exposes a Wayland socket in the 6s wait window,
  instead of silently looking healthy via ok=True alone.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from ghostdesk.host import container
from ghostdesk.host.config import GhostDeskConfig
from ghostdesk.host.container import LocalProcessDriver


def _cfg(tmp_path: Path, name: str = "state") -> GhostDeskConfig:
    cfg = GhostDeskConfig(
        state_dir=tmp_path / name,
        workspace_dir=tmp_path / name / "workspace",
        profiles_dir=tmp_path / name / "profiles",
        daemon_token="test-token",
    )
    cfg.chrome_restore_on_startup = False
    return cfg


def _run_up(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    wlr_backends: str | None,
    sway_creates_sock: bool,
    name: str = "state",
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Run LocalProcessDriver.up() with _spawn captured (no real processes)."""
    for key in list(os.environ):
        if key.startswith("GHOSTDESK_") or key == "GPU_MODE":
            monkeypatch.delenv(key, raising=False)
    monkeypatch.delenv("WLR_BACKENDS", raising=False)
    if wlr_backends is not None:
        monkeypatch.setenv("WLR_BACKENDS", wlr_backends)

    # Daemon probe: the already-running fast path must not trigger
    # (first call None); the post-spawn health poll then succeeds.
    probe_calls = {"n": 0}

    def _fake_probe(env: Any, timeout: float = 1.5) -> dict[str, Any] | None:
        probe_calls["n"] += 1
        return None if probe_calls["n"] == 1 else {"ok": True}

    monkeypatch.setattr(container, "_probe_daemon_health", _fake_probe)

    # Only sway "exists" on this fake host; dbus/at-spi/pipewire are
    # skipped and no wlr-inputd binary is found.
    def _fake_which(cmd: str, *args: Any, **kwargs: Any) -> str | None:
        return "/usr/bin/sway" if cmd == "sway" else None

    monkeypatch.setattr(container.shutil, "which", _fake_which)

    captured: list[dict[str, Any]] = []

    def _fake_spawn(
        self: LocalProcessDriver,
        proc_name: str,
        argv: list[str],
        env: dict[str, str],
        log_dir: Path,
    ) -> dict[str, Any]:
        captured.append(
            {"name": proc_name, "argv": list(argv), "env": dict(env), "log_dir": log_dir}
        )
        if proc_name == "sway" and sway_creates_sock:
            xdg_dir = log_dir.parent
            (xdg_dir / "wayland-1").touch()
            (xdg_dir / "sway-ipc.test.sock").touch()
        return {
            "name": proc_name,
            "pid": 999000 + len(captured),
            "argv": list(argv),
            "log": str(log_dir / f"{proc_name}.log"),
        }

    monkeypatch.setattr(LocalProcessDriver, "_spawn", _fake_spawn)

    result = LocalProcessDriver(_cfg(tmp_path, name=name)).up("default")
    return result, captured


def _sway_spawn(captured: list[dict[str, Any]]) -> dict[str, Any]:
    sways = [c for c in captured if c["name"] == "sway"]
    assert len(sways) == 1
    return sways[0]


def test_local_up_proc_env_wlr_backends_defaults_headless(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result, captured = _run_up(tmp_path, monkeypatch, wlr_backends=None, sway_creates_sock=True)

    sway = _sway_spawn(captured)
    assert sway["env"]["WLR_BACKENDS"] == "headless"
    assert result["sway_running"] is True
    assert result["wayland_display"] == "wayland-1"


def test_local_up_proc_env_wlr_backends_env_override_wins(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _result, captured = _run_up(
        tmp_path, monkeypatch, wlr_backends="custom-backend", sway_creates_sock=True, name="state-env"
    )

    sway = _sway_spawn(captured)
    assert sway["env"]["WLR_BACKENDS"] == "custom-backend"


def test_local_up_sway_argv_has_unsupported_gpu_before_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _result, captured = _run_up(tmp_path, monkeypatch, wlr_backends=None, sway_creates_sock=True)

    argv = _sway_spawn(captured)["argv"]
    assert argv[0] == "sway"
    assert "--unsupported-gpu" in argv
    assert argv.index("--unsupported-gpu") < argv.index("-c")


def test_local_up_sway_running_false_when_no_wayland_sock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Fake sway never creates its socket: up() must say so honestly.
    result, captured = _run_up(tmp_path, monkeypatch, wlr_backends=None, sway_creates_sock=False)

    _sway_spawn(captured)
    assert result["wayland_display"] == ""
    assert result["sway_running"] is False

    record = json.loads((Path(result["xdg_runtime_dir"]) / "pids.json").read_text(encoding="utf-8"))
    assert record["sway_running"] is False
    assert record["wayland_display"] == ""
