"""Unit tests for strict default GPU rendering (no fallback), gpu_probe, seccomp kcmp, and subprocess logs."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

from ghostdesk.host import container
from ghostdesk.host.config import GhostDeskConfig
from ghostdesk.host.container import LocalProcessDriver
from ghostdesk.sandbox import gpu_probe, subproc_log

REPO_ROOT = Path(__file__).resolve().parents[2]
ENTRYPOINT = REPO_ROOT / "image" / "entrypoint.sh"
SECCOMP_JSON = REPO_ROOT / "deploy" / "chrome-seccomp.json"
COMPOSE_YAML = REPO_ROOT / "deploy" / "compose.yaml"


def _extract_gpu_section() -> str:
    script = ENTRYPOINT.read_text(encoding="utf-8")
    start = script.index("# 2. Configure GPU_MODE")
    end = script.index("CHILD_PIDS=()")
    return script[start:end]


def test_is_software_renderer_classification() -> None:
    assert gpu_probe.is_software_renderer("llvmpipe (LLVM 20.1.2, 256 bits)") is True
    assert gpu_probe.is_software_renderer("SwiftShader Device (Subzero)") is True
    assert gpu_probe.is_software_renderer("softpipe") is True
    assert gpu_probe.is_software_renderer("pixman") is True
    assert gpu_probe.is_software_renderer("Mesa Intel(R) UHD Graphics 630 (CFL GT2)", "Intel") is False


def test_entrypoint_gpu_mode_refuses_software_fallback_when_device_missing(tmp_path: Path) -> None:
    bash = shutil.which("bash")
    assert bash is not None
    snippet = _extract_gpu_section()
    runner = tmp_path / "gpu_check.sh"
    runner.write_text(f"#!/usr/bin/env bash\nset -euo pipefail\n{snippet}\n", encoding="utf-8")
    env = {
        "PATH": os.environ.get("PATH", ""),
        "XDG_RUNTIME_DIR": str(tmp_path / "xdg"),
        "GPU_MODE": "intel",
        "WLR_RENDER_DRM_DEVICE": str(tmp_path / "missing_renderD128"),
        "GHOSTDESK_SKIP_GPU_PROBE": "1",
    }
    res = subprocess.run([bash, str(runner)], env=env, capture_output=True, text=True, timeout=10)
    assert res.returncode != 0
    assert "FATAL" in res.stderr
    assert "refusing software fallback" in res.stderr


def test_entrypoint_gpu_mode_cpu_explicit_works(tmp_path: Path) -> None:
    bash = shutil.which("bash")
    assert bash is not None
    snippet = _extract_gpu_section()
    runner = tmp_path / "gpu_cpu.sh"
    runner.write_text(
        f'#!/usr/bin/env bash\nset -euo pipefail\n{snippet}\necho "$WLR_RENDERER|$LIBGL_ALWAYS_SOFTWARE"\n',
        encoding="utf-8",
    )
    env = {
        "PATH": os.environ.get("PATH", ""),
        "XDG_RUNTIME_DIR": str(tmp_path / "xdg"),
        "GPU_MODE": "cpu",
    }
    res = subprocess.run([bash, str(runner)], env=env, capture_output=True, text=True, timeout=10)
    assert res.returncode == 0, res.stderr
    assert res.stdout.strip() == "pixman|1"


def test_entrypoint_does_not_claim_rendering_before_sway_starts() -> None:
    script = ENTRYPOINT.read_text(encoding="utf-8")
    assert "rendering on ${WLR_RENDER_DRM_DEVICE" not in script
    assert "ghostdesk.sandbox.gpu_probe" in script


def test_compose_defaults_to_intel_gpu_mode() -> None:
    text = COMPOSE_YAML.read_text(encoding="utf-8")
    assert 'GPU_MODE: "${GPU_MODE:-intel}"' in text


def test_chrome_seccomp_allows_kcmp_file_only() -> None:
    data = json.loads(SECCOMP_JSON.read_text(encoding="utf-8"))
    unconditional_deny: set[str] = set()
    conditional_allow: list[dict] = []
    for rule in data["syscalls"]:
        names = rule.get("names") or []
        if rule.get("action") == "SCMP_ACT_ERRNO" and not rule.get("args"):
            unconditional_deny.update(names)
        if rule.get("action") == "SCMP_ACT_ALLOW" and "kcmp" in names:
            conditional_allow.append(rule)

    assert "kcmp" not in unconditional_deny
    assert len(conditional_allow) == 1
    args = conditional_allow[0].get("args") or []
    assert args == [{"index": 2, "value": 0, "op": "SCMP_CMP_EQ"}]


def test_local_driver_refuses_silent_cpu_fallback_when_dri_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = GhostDeskConfig(
        state_dir=tmp_path / "state",
        workspace_dir=tmp_path / "ws",
        profiles_dir=tmp_path / "profiles",
        daemon_token="tok-test",
        gpu_mode="intel",
    )
    monkeypatch.setattr(container, "_probe_daemon_health", lambda _env, timeout=1.5: None)
    orig_exists = Path.exists

    def _fake_exists(self: Path) -> bool:
        if str(self) == "/dev/dri/renderD128":
            return False
        return orig_exists(self)

    monkeypatch.setattr(Path, "exists", _fake_exists)
    res = LocalProcessDriver(cfg).up("default")
    assert res["ok"] is False
    assert res["error"] == "gpu_device_missing"
    assert "refusing silent fallback" in res["detail"]


def test_subproc_log_rotates_and_tails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GHOSTDESK_LOG_DIR", str(tmp_path / "logs"))
    fp1, log_path = subproc_log.open_subprocess_log("wayvnc", max_bytes=64)
    assert log_path is not None and not isinstance(fp1, int)
    fp1.write(b"line one error detail\n" * 6)
    fp1.close()

    fp2, log_path2 = subproc_log.open_subprocess_log("wayvnc", max_bytes=64)
    assert log_path2 == log_path and not isinstance(fp2, int)
    fp2.write(b"fresh stderr line\n")
    fp2.close()

    assert (tmp_path / "logs" / "wayvnc.log.1").is_file()
    tail = subproc_log.tail_subprocess_log("wayvnc", max_bytes=256)
    assert "fresh stderr line" in tail
