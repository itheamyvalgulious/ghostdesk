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


def test_quadlet_keep_groups_ring_recorder_default_and_skip_unchanged_reload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for key in list(os.environ):
        if key.startswith("GHOSTDESK_") or key == "GPU_MODE":
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setattr(container, "_probe_daemon_health", lambda env, timeout=1.5: None)

    calls: list[list[str]] = []

    def _fake_run(argv: list[str], **_kwargs: Any) -> Any:
        calls.append(list(argv))
        return type("Res", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    monkeypatch.setattr(container.subprocess, "run", _fake_run)
    cfg = _cfg(tmp_path, name="quadlet-opt")
    drv = container.PodmanQuadletDriver(cfg)

    rendered = drv.render_quadlet("default")
    assert "--group-add=keep-groups" in rendered
    assert "Environment=GHOSTDESK_RING_RECORDER=0" in rendered

    res1 = drv.up("default")
    assert res1["ok"] is True
    assert res1["daemon_reloaded"] is True
    assert sum(1 for c in calls if "daemon-reload" in c) == 1

    calls.clear()
    res2 = drv.up("default")
    assert res2["ok"] is True
    assert res2["daemon_reloaded"] is False
    assert not any("daemon-reload" in c for c in calls)
    assert any(c[-2:] == ["start", "ghostdesk-default.service"] for c in calls)


def test_compose_driver_vnc_port_separation_and_ring_recorder_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for key in list(os.environ):
        if key.startswith("GHOSTDESK_") or key == "GPU_MODE":
            monkeypatch.delenv(key, raising=False)
    cfg = _cfg(tmp_path, name="compose-vnc")
    cfg.ensure_env("default").vnc_port = 15907

    _cmd, cenv = container.ComposeDriver(cfg).render_compose_command(["config"], "default")
    assert cenv["GHOSTDESK_VNC_PORT"] == "5900"
    assert cenv["GHOSTDESK_HOST_VNC_PORT"] == "15907"
    assert cenv["GHOSTDESK_RING_RECORDER"] == "0"


def test_local_up_gvfs_env_and_ring_recorder_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _result, captured = _run_up(tmp_path, monkeypatch, wlr_backends=None, sway_creates_sock=True)
    sway = _sway_spawn(captured)
    assert sway["env"]["GIO_USE_VFS"] == "local"
    assert sway["env"]["GVFS_DISABLE_FUSE"] == "1"
    assert sway["env"]["GHOSTDESK_RING_RECORDER"] == "0"


def test_local_spawn_rotates_oversized_log_and_down_uses_zombie_poll(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Log rotation in LocalProcessDriver._spawn
    cfg = _cfg(tmp_path, name="log-rot")
    drv = LocalProcessDriver(cfg)
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    log_file = log_dir / "sway.log"
    log_file.write_bytes(b"x" * 256)
    monkeypatch.setattr(container, "_MAX_LOCAL_LOG_BYTES", 128)
    spawned = drv._spawn("sway", [container.sys.executable, "-c", "pass"], dict(os.environ), log_dir)
    proc = LocalProcessDriver._live_popens.pop(spawned["pid"], None)
    if proc is not None:
        proc.wait(timeout=5)
    assert (log_dir / "sway.log.1").is_file()
    assert log_file.stat().st_size < 128

    # Cross-process down uses _local_pid_exited and _cleanup_stale_gvfs_mount
    pfile = drv.pids_file("default")
    pfile.write_text(
        json.dumps({"processes": [{"name": "sway", "pid": 424242}], "swaysock": ""}),
        encoding="utf-8",
    )
    exited_checked: list[int] = []
    unmount_checked: list[Path] = []
    monkeypatch.setattr(container.os, "killpg", lambda *_a: (_ for _ in ()).throw(OSError("nope")))
    monkeypatch.setattr(container.os, "kill", lambda *_a: (_ for _ in ()).throw(OSError("gone")))
    monkeypatch.setattr(
        container, "_local_pid_exited", lambda pid: (exited_checked.append(pid), True)[1]
    )
    monkeypatch.setattr(
        container, "_cleanup_stale_gvfs_mount", lambda rdir: unmount_checked.append(rdir)
    )
    down_res = drv.down("default")
    assert down_res["ok"] is True
    assert 424242 in exited_checked
    assert unmount_checked == [cfg.state_dir / "run" / "default"]

    drv.remove("default")
    assert unmount_checked == [cfg.state_dir / "run" / "default", cfg.state_dir / "run" / "default"]


def test_cli_env_list_omits_deprecated_allow_js_eval_and_uses_direct_imports(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from ghostdesk.host import cli, mcp_env_tools, mcp_format

    assert cli.purge_env_runtime is mcp_env_tools.purge_env_runtime
    assert cli.remove_env_workspace is mcp_env_tools.remove_env_workspace
    assert cli._scrub_token_text is mcp_format._scrub_token_text

    cfg_path = tmp_path / "config.toml"
    cfg = _cfg(tmp_path, name="cli-env-list")
    cfg.config_path = cfg_path
    cfg.save()
    rc = cli.main(["--config", str(cfg_path), "env", "list"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] >= 1
    assert "allow_js_eval" not in payload["environments"][0]
