"""Dual-GPU (Intel render + NVIDIA CDI offload) unit tests.

Covers the out-of-the-box dual-GPU contract:

- dynamic DRM render-node discovery (`discover_drm_nodes`) and NVIDIA CDI
  detection (`has_nvidia_cdi`) instead of hardcoded renderD128/renderD129;
- `build_gpu_env` keeping the primary renderer on Intel (Mesa/iHD) while
  attaching NVIDIA CDI (and pinning glvnd back to Mesa so NVIDIA's
  higher-priority `10_nvidia.json` cannot hijack Sway/Chrome);
- the Podman Quadlet / Compose drivers attaching BOTH Intel and
  `nvidia.com/gpu=all` on hybrid hosts, plus the shipped deploy manifests;
- the container entrypoint's render-node discovery / hybrid mode / Vulkan
  ICD ordering and the conditional `sway --unsupported-gpu`;
- `gpu_probe` reporting `nvidia_offload` in `gpu-status.json` without ever
  failing the primary Intel verification when NVIDIA is absent.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import types

import pytest

from ghostdesk.host import container
from ghostdesk.host.config import GhostDeskConfig
from ghostdesk.host.container import (
    ComposeDriver,
    LocalProcessDriver,
    PodmanQuadletDriver,
    build_gpu_env,
    discover_drm_nodes,
    has_nvidia_cdi,
    nvidia_offload_attached,
)
from ghostdesk.sandbox import gpu_probe

REPO_ROOT = Path(__file__).resolve().parents[1]
IMAGE_DIR = REPO_ROOT / "image"
DEPLOY_DIR = REPO_ROOT / "deploy"
ENTRYPOINT = IMAGE_DIR / "entrypoint.sh"
CONTAINERFILE_BASE = IMAGE_DIR / "Containerfile.base"
STATIC_CONTAINER = DEPLOY_DIR / "ghostdesk.container"

FAKE_NODES = {
    "intel": {"render": "/dev/dri/renderD130", "card": "/dev/dri/card2"},
    "nvidia": {"render": "/dev/dri/renderD131", "card": "/dev/dri/card3"},
}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _make_drm_sysfs(root: Path, nodes: dict[str, str]) -> None:
    """Create a fake /sys/class/drm tree: {"renderD128": "i915", ...}."""
    for name, driver in nodes.items():
        dev = root / name / "device"
        dev.mkdir(parents=True)
        (dev / "uevent").write_text(f"DRIVER={driver}\n", encoding="utf-8")


def _cfg(tmp_path: Path, gpu_mode: str = "intel") -> GhostDeskConfig:
    return GhostDeskConfig(
        state_dir=tmp_path / "state",
        workspace_dir=tmp_path / "ws",
        profiles_dir=tmp_path / "profiles",
        daemon_token="tok-dual-gpu",
        gpu_mode=gpu_mode,
    )


def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in list(os.environ):
        if key.startswith("GHOSTDESK_") or key == "GPU_MODE":
            monkeypatch.delenv(key, raising=False)


def _gpu_section() -> str:
    script = ENTRYPOINT.read_text(encoding="utf-8")
    start = script.index("# 2. Configure GPU_MODE")
    end = script.index("CHILD_PIDS=()")
    return script[start:end]


def _find_render_helper_source() -> str:
    script = ENTRYPOINT.read_text(encoding="utf-8")
    start = script.index("_ghostdesk_find_drm_render() {")
    end = script.index("\n}\n", start) + 3
    return script[start:end]


def _yaml_non_comment(path: Path) -> str:
    return "\n".join(
        ln for ln in path.read_text(encoding="utf-8").splitlines() if not ln.lstrip().startswith("#")
    )


requires_bash = pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")


# ---------------------------------------------------------------------------
# 1. DRM node discovery + NVIDIA CDI detection
# ---------------------------------------------------------------------------


def test_discover_drm_nodes_maps_drivers_from_sysfs(tmp_path: Path) -> None:
    root = tmp_path / "drm"
    _make_drm_sysfs(
        root,
        {
            "renderD130": "i915",
            "renderD131": "nvidia",
            "card2": "i915",
            "card3": "nvidia",
            "card2-DP-1": "i915",
        },
    )
    nodes = discover_drm_nodes(root)
    assert nodes["intel"] == {"render": "/dev/dri/renderD130", "card": "/dev/dri/card2"}
    assert nodes["nvidia"] == {"render": "/dev/dri/renderD131", "card": "/dev/dri/card3"}


def test_discover_drm_nodes_understands_xe_driver(tmp_path: Path) -> None:
    root = tmp_path / "drm"
    _make_drm_sysfs(root, {"renderD128": "xe"})
    assert discover_drm_nodes(root)["intel"]["render"] == "/dev/dri/renderD128"


def test_discover_drm_nodes_falls_back_to_conventional_nodes(tmp_path: Path) -> None:
    root = tmp_path / "drm"
    root.mkdir()
    nodes = discover_drm_nodes(root)
    assert nodes["intel"]["render"] == "/dev/dri/renderD128"
    assert nodes["nvidia"]["render"] == "/dev/dri/renderD129"
    # Missing sysfs root (e.g. masked sysfs) must not raise either.
    assert discover_drm_nodes(tmp_path / "does-not-exist")["intel"]["render"] == "/dev/dri/renderD128"


def test_has_nvidia_cdi_detects_explicit_and_renamed_specs(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    assert has_nvidia_cdi([empty]) is False

    other = tmp_path / "other"
    other.mkdir()
    (other / "vendor.yaml").write_text("kind: somebody.else/device\n", encoding="utf-8")
    assert has_nvidia_cdi([other]) is False

    (other / "vendor.yaml").write_text(
        "kind: nvidia.com/gpu\ndevices:\n  - name: '0'\n", encoding="utf-8"
    )
    assert has_nvidia_cdi([other]) is True

    explicit = tmp_path / "explicit"
    explicit.mkdir()
    (explicit / "nvidia.yaml").write_text("cdiVersion: 0.5.0\n", encoding="utf-8")
    assert has_nvidia_cdi([explicit]) is True


def test_nvidia_offload_attached_respects_disable_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    _clean_env(monkeypatch)
    monkeypatch.setattr(container, "has_nvidia_cdi", lambda *a, **k: True)
    assert nvidia_offload_attached("intel") is True
    assert nvidia_offload_attached("hybrid") is True
    assert nvidia_offload_attached("nvidia") is False
    assert nvidia_offload_attached("cpu") is False
    monkeypatch.setenv("GHOSTDESK_DISABLE_NVIDIA_OFFLOAD", "1")
    assert nvidia_offload_attached("intel") is False


# ---------------------------------------------------------------------------
# 2. build_gpu_env: Intel primary + NVIDIA offload
# ---------------------------------------------------------------------------


def test_build_gpu_env_intel_pins_intel_render_and_mesa_gl(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clean_env(monkeypatch)
    monkeypatch.setattr(container, "discover_drm_nodes", lambda *a, **k: FAKE_NODES)
    env = build_gpu_env("intel", attach_nvidia=True)
    assert env["GPU_MODE"] == "intel"
    assert env["WLR_RENDERER"] == "gles2"
    assert env["WLR_RENDER_DRM_DEVICE"] == "/dev/dri/renderD130"
    assert env["LIBVA_DRIVER_NAME"] == "iHD"
    assert env["NVIDIA_VISIBLE_DEVICES"] == "all"
    assert env["NVIDIA_DRIVER_CAPABILITIES"] == "all"
    # Mesa must win over CDI's higher-priority 10_nvidia.json.
    assert env["__EGL_VENDOR_LIBRARY_FILENAMES"] == "/usr/share/glvnd/egl_vendor.d/50_mesa.json"
    assert env["__GLX_VENDOR_LIBRARY_NAME"] == "mesa"


def test_build_gpu_env_intel_without_nvidia_stays_minimal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clean_env(monkeypatch)
    monkeypatch.setattr(container, "discover_drm_nodes", lambda *a, **k: FAKE_NODES)
    env = build_gpu_env("intel", attach_nvidia=False)
    assert env["WLR_RENDER_DRM_DEVICE"] == "/dev/dri/renderD130"
    for key in ("NVIDIA_VISIBLE_DEVICES", "__EGL_VENDOR_LIBRARY_FILENAMES", "__GLX_VENDOR_LIBRARY_NAME"):
        assert key not in env


def test_build_gpu_env_intel_auto_attaches_when_cdi_present(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clean_env(monkeypatch)
    monkeypatch.setattr(container, "discover_drm_nodes", lambda *a, **k: FAKE_NODES)
    monkeypatch.setattr(container, "has_nvidia_cdi", lambda *a, **k: True)
    assert build_gpu_env("intel")["NVIDIA_VISIBLE_DEVICES"] == "all"

    monkeypatch.setenv("GHOSTDESK_DISABLE_NVIDIA_OFFLOAD", "1")
    assert "NVIDIA_VISIBLE_DEVICES" not in build_gpu_env("intel")


def test_build_gpu_env_hybrid_renders_on_intel(monkeypatch: pytest.MonkeyPatch) -> None:
    _clean_env(monkeypatch)
    monkeypatch.setattr(container, "discover_drm_nodes", lambda *a, **k: FAKE_NODES)
    env = build_gpu_env("hybrid")
    assert env["GPU_MODE"] == "hybrid"
    assert env["WLR_RENDER_DRM_DEVICE"] == "/dev/dri/renderD130"
    assert env["LIBVA_DRIVER_NAME"] == "iHD"
    assert env["NVIDIA_VISIBLE_DEVICES"] == "all"
    assert env["__GLX_VENDOR_LIBRARY_NAME"] == "mesa"


def test_build_gpu_env_nvidia_mode_uses_discovered_nvidia_node(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clean_env(monkeypatch)
    monkeypatch.setattr(container, "discover_drm_nodes", lambda *a, **k: FAKE_NODES)
    env = build_gpu_env("nvidia")
    assert env["GPU_MODE"] == "nvidia"
    assert env["WLR_RENDER_DRM_DEVICE"] == "/dev/dri/renderD131"


# ---------------------------------------------------------------------------
# 3. Drivers: Quadlet + Compose dual-GPU attachment
# ---------------------------------------------------------------------------


def test_quadlet_dual_gpu_emits_intel_and_nvidia_cdi(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_env(monkeypatch)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setattr(container, "discover_drm_nodes", lambda *a, **k: FAKE_NODES)
    monkeypatch.setattr(container, "has_nvidia_cdi", lambda *a, **k: True)
    drv = PodmanQuadletDriver(_cfg(tmp_path))
    unit = drv.render_quadlet("default")
    lines = [ln for ln in unit.splitlines()]
    assert "AddDevice=/dev/dri/renderD130" in lines
    assert "AddDevice=nvidia.com/gpu=all" in lines
    assert "Environment=GPU_MODE=intel" in lines
    assert "Environment=WLR_RENDER_DRM_DEVICE=/dev/dri/renderD130" in lines
    assert "Environment=LIBVA_DRIVER_NAME=iHD" in lines
    assert "Environment=NVIDIA_VISIBLE_DEVICES=all" in lines
    assert (
        "Environment=__EGL_VENDOR_LIBRARY_FILENAMES=/usr/share/glvnd/egl_vendor.d/50_mesa.json"
        in lines
    )
    assert "Environment=__GLX_VENDOR_LIBRARY_NAME=mesa" in lines


def test_quadlet_intel_only_has_no_nvidia_device(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_env(monkeypatch)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setattr(container, "discover_drm_nodes", lambda *a, **k: FAKE_NODES)
    monkeypatch.setattr(container, "has_nvidia_cdi", lambda *a, **k: False)
    unit = PodmanQuadletDriver(_cfg(tmp_path)).render_quadlet("default")
    assert "AddDevice=/dev/dri/renderD130" in unit
    assert "nvidia.com/gpu" not in unit
    assert "NVIDIA_VISIBLE_DEVICES" not in unit


def test_quadlet_up_applies_nvidia_cdi_fix_for_intel_dual_gpu(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_env(monkeypatch)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setattr(container, "discover_drm_nodes", lambda *a, **k: FAKE_NODES)
    monkeypatch.setattr(container, "has_nvidia_cdi", lambda *a, **k: True)
    monkeypatch.setattr(container, "_probe_daemon_health", lambda env, timeout=1.5: None)
    monkeypatch.setattr(
        container.subprocess,
        "run",
        lambda argv, **kw: types.SimpleNamespace(returncode=0, stdout="", stderr=""),
    )
    drv = PodmanQuadletDriver(_cfg(tmp_path))
    calls: list[bool] = []
    monkeypatch.setattr(drv, "apply_nvidia_cdi_fix", lambda: calls.append(True) or {"applied": True})
    res = drv.up("default")
    assert res["ok"] is True
    # Both render_quadlet() and up() apply the Podman < 5 CDI downgrade fix.
    assert calls and all(calls)


def test_quadlet_hybrid_mode_renders_on_intel_with_nvidia_attached(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghostdesk.host.config import VALID_GPU_MODES

    if "hybrid" not in VALID_GPU_MODES:  # pragma: no cover - config owned elsewhere
        pytest.skip("gpu_mode=hybrid not enabled in VALID_GPU_MODES yet")
    _clean_env(monkeypatch)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setattr(container, "discover_drm_nodes", lambda *a, **k: FAKE_NODES)
    monkeypatch.setattr(container, "has_nvidia_cdi", lambda *a, **k: False)
    unit = PodmanQuadletDriver(_cfg(tmp_path, gpu_mode="hybrid")).render_quadlet("default")
    assert "Environment=GPU_MODE=hybrid" in unit
    assert "Environment=WLR_RENDER_DRM_DEVICE=/dev/dri/renderD130" in unit
    # hybrid is an explicit dual-GPU request: CDI is attached even when the
    # host CDI spec is not detected by has_nvidia_cdi().
    assert "AddDevice=nvidia.com/gpu=all" in unit


def test_compose_files_selects_dual_gpu_overlay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_env(monkeypatch)
    cfg = _cfg(tmp_path)
    drv = ComposeDriver(cfg)

    monkeypatch.setattr(container, "has_nvidia_cdi", lambda *a, **k: True)
    assert drv.compose_files("intel")[-1].name == "compose.intel-nvidia.yaml"
    assert drv.compose_files("hybrid")[-1].name == "compose.intel-nvidia.yaml"

    monkeypatch.setattr(container, "has_nvidia_cdi", lambda *a, **k: False)
    intel_files = drv.compose_files("intel")
    assert intel_files[-1].name == "compose.intel.yaml"
    # hybrid is an explicit dual-GPU request: the overlay is always used.
    assert drv.compose_files("hybrid")[-1].name == "compose.intel-nvidia.yaml"
    assert drv.compose_files("nvidia")[-1].name == "compose.nvidia.yaml"

    monkeypatch.setattr(container, "has_nvidia_cdi", lambda *a, **k: True)
    monkeypatch.setenv("GHOSTDESK_DISABLE_NVIDIA_OFFLOAD", "1")
    assert drv.compose_files("intel")[-1].name == "compose.intel.yaml"


def test_local_driver_preflight_uses_discovered_intel_node(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_env(monkeypatch)
    monkeypatch.setattr(container, "discover_drm_nodes", lambda *a, **k: FAKE_NODES)
    monkeypatch.setattr(container, "_probe_daemon_health", lambda env, timeout=1.5: None)
    res = LocalProcessDriver(_cfg(tmp_path)).up("default")
    assert res["ok"] is False
    assert res["error"] == "gpu_device_missing"
    # Discovered Intel node (renderD130) is reported, not the hardcoded renderD128.
    assert FAKE_NODES["intel"]["render"] in res["detail"]


# ---------------------------------------------------------------------------
# 4. Shipped deploy manifests
# ---------------------------------------------------------------------------


def test_compose_nvidia_overlay_uses_cdi_not_legacy_device_reservations() -> None:
    path = DEPLOY_DIR / "compose.nvidia.yaml"
    body = _yaml_non_comment(path)
    assert "nvidia.com/gpu=all" in body
    assert "/dev/dri/renderD129:/dev/dri/renderD129" in body
    assert "driver: nvidia" not in body
    assert "reservations" not in body
    yaml = pytest.importorskip("yaml")
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    devices = data["services"]["ghostdesk"]["devices"]
    assert "nvidia.com/gpu=all" in devices
    assert "deploy" not in data["services"]["ghostdesk"]


def test_compose_intel_nvidia_overlay_contract() -> None:
    path = DEPLOY_DIR / "compose.intel-nvidia.yaml"
    assert path.is_file()
    body = _yaml_non_comment(path)
    for needle in (
        "nvidia.com/gpu=all",
        "/dev/dri/renderD128:/dev/dri/renderD128",
        'GPU_MODE: "hybrid"',
        'WLR_RENDER_DRM_DEVICE: "/dev/dri/renderD128"',
        'LIBVA_DRIVER_NAME: "iHD"',
        'NVIDIA_VISIBLE_DEVICES: "all"',
        'NVIDIA_DRIVER_CAPABILITIES: "all"',
        "/usr/share/glvnd/egl_vendor.d/50_mesa.json",
        '__GLX_VENDOR_LIBRARY_NAME: "mesa"',
        '"video"',
        '"render"',
    ):
        assert needle in body, needle
    yaml = pytest.importorskip("yaml")
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    svc = data["services"]["ghostdesk"]
    assert "nvidia.com/gpu=all" in svc["devices"]
    assert "/dev/dri/renderD128:/dev/dri/renderD128" in svc["devices"]
    assert svc["group_add"] == ["video", "render"]
    env = svc["environment"]
    assert env["GPU_MODE"] == "hybrid"
    assert env["WLR_RENDER_DRM_DEVICE"] == "/dev/dri/renderD128"
    assert env["__EGL_VENDOR_LIBRARY_FILENAMES"].endswith("50_mesa.json")
    assert env["__GLX_VENDOR_LIBRARY_NAME"] == "mesa"


def test_static_quadlet_documents_and_configures_dual_gpu() -> None:
    text = STATIC_CONTAINER.read_text(encoding="utf-8")
    add_devices = [ln.strip() for ln in text.splitlines() if ln.strip().startswith("AddDevice=")]
    assert add_devices == ["AddDevice=/dev/dri/renderD128", "AddDevice=nvidia.com/gpu=all"]
    for needle in (
        "Environment=GPU_MODE=intel",
        "Environment=WLR_RENDER_DRM_DEVICE=/dev/dri/renderD128",
        "Environment=LIBVA_DRIVER_NAME=iHD",
        "Environment=__EGL_VENDOR_LIBRARY_FILENAMES=/usr/share/glvnd/egl_vendor.d/50_mesa.json",
        "Environment=__GLX_VENDOR_LIBRARY_NAME=mesa",
        "Environment=NVIDIA_VISIBLE_DEVICES=all",
        "Environment=NVIDIA_DRIVER_CAPABILITIES=all",
        "nvidia-offload",
        "nvidia-ctk cdi generate",
    ):
        assert needle in text, needle


def test_containerfile_installs_intel_vaapi_and_offload_helper() -> None:
    text = CONTAINERFILE_BASE.read_text(encoding="utf-8")
    apt_block = text[text.index("apt-get install -y --no-install-recommends") : text.index("rm -rf /var/lib/apt/lists/*")]
    for pkg in (
        "libva2",
        "libva-drm2",
        "mesa-va-drivers",
        "vainfo",
        "vulkan-tools",
        "mesa-utils",
        "intel-media-va-driver",
    ):
        assert pkg in apt_block, pkg
    # No host-version-specific driver packages (CDI injects NVIDIA user space).
    assert "nvidia-driver" not in apt_block
    assert "intel-media-va-driver-non-free" not in apt_block

    for line in (
        "export __NV_PRIME_RENDER_OFFLOAD=1",
        "export __NV_PRIME_RENDER_OFFLOAD_PROVIDER=NVIDIA-G0",
        "export __GLX_VENDOR_LIBRARY_NAME=nvidia",
        "export __EGL_VENDOR_LIBRARY_FILENAMES=/usr/share/glvnd/egl_vendor.d/10_nvidia.json",
        "export VK_ICD_FILENAMES=/usr/share/vulkan/icd.d/nvidia_icd.json",
        "export VK_DRIVER_FILES=/usr/share/vulkan/icd.d/nvidia_icd.json",
        'exec "$@"',
    ):
        assert f"'{line}'" in text, line
    assert "> /usr/local/bin/nvidia-offload" in text
    assert "chmod 0755 /usr/local/bin/nvidia-offload" in text


# ---------------------------------------------------------------------------
# 5. Entrypoint: dynamic render node, hybrid mode, Vulkan ordering
# ---------------------------------------------------------------------------


@requires_bash
def test_entrypoint_helper_discovers_render_nodes_by_driver(tmp_path: Path) -> None:
    root = tmp_path / "drm"
    _make_drm_sysfs(root, {"renderD130": "i915", "renderD131": "nvidia", "renderD132": "xe"})
    helper = _find_render_helper_source().replace("/sys/class/drm", str(root))
    runner = tmp_path / "helper.sh"
    runner.write_text(
        "#!/usr/bin/env bash\nset -euo pipefail\n"
        f"{helper}\n"
        "_ghostdesk_find_drm_render 'i915|xe' /dev/dri/renderD128\n"
        "_ghostdesk_find_drm_render 'nvidia' /dev/dri/renderD129\n",
        encoding="utf-8",
    )
    res = subprocess.run(["bash", str(runner)], capture_output=True, text=True, timeout=10)
    assert res.returncode == 0, res.stderr
    assert res.stdout.split() == ["/dev/dri/renderD130", "/dev/dri/renderD131"]


@requires_bash
def test_entrypoint_helper_falls_back_without_sysfs(tmp_path: Path) -> None:
    empty = tmp_path / "drm"
    empty.mkdir()
    helper = _find_render_helper_source().replace("/sys/class/drm", str(empty))
    runner = tmp_path / "helper.sh"
    runner.write_text(
        "#!/usr/bin/env bash\nset -euo pipefail\n"
        f"{helper}\n"
        "_ghostdesk_find_drm_render 'i915|xe' /dev/dri/renderD128\n"
        "_ghostdesk_find_drm_render 'nvidia' /dev/dri/renderD129\n",
        encoding="utf-8",
    )
    res = subprocess.run(["bash", str(runner)], capture_output=True, text=True, timeout=10)
    assert res.returncode == 0, res.stderr
    assert res.stdout.split() == ["/dev/dri/renderD128", "/dev/dri/renderD129"]


@requires_bash
def test_entrypoint_hybrid_mode_renders_on_intel(tmp_path: Path) -> None:
    snippet = _gpu_section()
    runner = tmp_path / "gpu_hybrid.sh"
    runner.write_text(
        "#!/usr/bin/env bash\nset -euo pipefail\n"
        f"{snippet}\n"
        'echo "$GPU_MODE|$WLR_RENDERER|$WLR_RENDER_DRM_DEVICE|${LIBVA_DRIVER_NAME:-}"\n',
        encoding="utf-8",
    )
    env = {
        "PATH": os.environ.get("PATH", ""),
        "XDG_RUNTIME_DIR": str(tmp_path / "xdg"),
        "GPU_MODE": "hybrid",
        # An explicit (already accessible) render device must be respected,
        # so this test does not depend on host DRM nodes.
        "WLR_RENDER_DRM_DEVICE": "/dev/null",
        "GHOSTDESK_SKIP_GPU_PROBE": "1",
    }
    res = subprocess.run(["bash", str(runner)], env=env, capture_output=True, text=True, timeout=10)
    assert res.returncode == 0, res.stderr
    assert res.stdout.strip() == "hybrid|gles2|/dev/null|iHD"


def test_entrypoint_intel_branch_orders_intel_vulkan_icds_first() -> None:
    section = _gpu_section()
    branch = section[section.index("  intel|hybrid)") : section.index("  nvidia)")]
    intel_icd = branch.index("/usr/share/vulkan/icd.d/intel_icd.*.json")
    nvidia_icd = branch.index("/usr/share/vulkan/icd.d/nvidia_icd*.json")
    assert intel_icd < nvidia_icd
    assert "_ghostdesk_find_drm_render 'i915|xe' /dev/dri/renderD128" in branch
    assert "LIBVA_DRIVER_NAME" in branch
    assert "_ghostdesk_pin_mesa_gl" in branch


def test_entrypoint_passes_unsupported_gpu_when_nvidia_visible() -> None:
    text = ENTRYPOINT.read_text(encoding="utf-8")
    gate = text[text.index("SWAY_EXTRA_ARGS=()") : text.index('sway -c "${SWAY_CONF}"')]
    assert "/dev/nvidiactl" in gate
    assert "grep -qE '^nvidia ' /proc/modules" in gate
    assert '"${GPU_MODE}" != "nvidia"' in gate


def test_entrypoint_bash_syntax() -> None:
    bash = shutil.which("bash")
    assert bash is not None
    res = subprocess.run([bash, "-n", str(ENTRYPOINT)], capture_output=True, text=True, timeout=10)
    assert res.returncode == 0, res.stderr


# ---------------------------------------------------------------------------
# 6. gpu_probe: nvidia_offload reporting never breaks primary verification
# ---------------------------------------------------------------------------


def _fake_intel_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        gpu_probe,
        "probe_wayland_egl",
        lambda *a, **k: {
            "ok": True,
            "hardware_gpu": True,
            "software_renderer": False,
            "egl_vendor": "Mesa Project",
            "gl_vendor": "Intel",
            "gl_renderer": "Mesa Intel(R) UHD Graphics 630 (CFL GT2)",
            "gl_version": "OpenGL ES 3.2 Mesa 24.0",
            "error": "",
        },
    )
    monkeypatch.setattr(
        gpu_probe,
        "inspect_process_dri_fds",
        lambda *a, **k: {
            "pid": 1,
            "dri_fd_count": 2,
            "dri_devices": ["/dev/dri/renderD128"],
            "drm_drivers": ["i915"],
            "drm_pdevs": [],
            "matches_expected": True,
        },
    )


def test_probe_nvidia_offload_shape_is_self_consistent() -> None:
    out = gpu_probe.probe_nvidia_offload()
    for key in ("available", "nvidia_smi", "libcuda", "render_node", "gpu_name"):
        assert key in out
    assert out["available"] == bool(
        out.get("nvidiactl") or out["nvidia_smi"] or out["libcuda"] or out["render_node"]
    )


def test_probe_nvidia_offload_absent_is_reported_not_raised(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gpu_probe, "Path", lambda p: types.SimpleNamespace(exists=lambda: False))
    monkeypatch.setattr(gpu_probe, "find_nvidia_render_node", lambda: "")
    monkeypatch.setattr(gpu_probe, "_libcuda_available", lambda: False)
    monkeypatch.setattr(gpu_probe.shutil, "which", lambda name: None)
    out = gpu_probe.probe_nvidia_offload()
    assert out == {
        "available": False,
        "nvidiactl": False,
        "nvidia_smi": False,
        "libcuda": False,
        "render_node": "",
        "gpu_name": "",
    }


def test_verify_status_includes_nvidia_offload_without_failing_primary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_env(monkeypatch)
    _fake_intel_probe(monkeypatch)
    monkeypatch.setattr(
        gpu_probe,
        "probe_nvidia_offload",
        lambda: {
            "available": False,
            "nvidiactl": False,
            "nvidia_smi": False,
            "libcuda": False,
            "render_node": "",
            "gpu_name": "",
        },
    )
    status_file = tmp_path / "gpu-status.json"
    ok, status = gpu_probe.run_verify(
        "intel", "/dev/dri/renderD128", 4242, status_file=status_file
    )
    assert ok is True, status
    assert status["verified"] is True
    assert status["gl_renderer"].startswith("Mesa Intel")
    assert status["nvidia_offload"]["available"] is False
    written = json.loads(status_file.read_text(encoding="utf-8"))
    assert written["nvidia_offload"]["available"] is False
    assert written["verified"] is True


def test_verify_hybrid_mode_verifies_intel_primary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_env(monkeypatch)
    _fake_intel_probe(monkeypatch)
    monkeypatch.setattr(
        gpu_probe,
        "probe_nvidia_offload",
        lambda: {
            "available": True,
            "nvidiactl": True,
            "nvidia_smi": True,
            "libcuda": True,
            "render_node": "/dev/dri/renderD129",
            "gpu_name": "NVIDIA GeForce GTX 1650",
        },
    )
    status_file = tmp_path / "gpu-status.json"
    ok, status = gpu_probe.run_verify(
        "hybrid", "/dev/dri/renderD128", 4243, status_file=status_file
    )
    assert ok is True, status
    assert status["gpu_mode"] == "hybrid"
    assert status["drm_device"] == "/dev/dri/renderD128"
    assert status["nvidia_offload"]["gpu_name"] == "NVIDIA GeForce GTX 1650"


def test_verify_cpu_mode_still_reports_nvidia_offload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_env(monkeypatch)
    monkeypatch.setattr(gpu_probe, "probe_nvidia_offload", lambda: {"available": False})
    ok, status = gpu_probe.run_verify("cpu", "", None, status_file=tmp_path / "gpu-status.json")
    assert ok is True
    assert status["nvidia_offload"] == {"available": False}


def test_preflight_accepts_hybrid_mode() -> None:
    ok, payload = gpu_probe.run_preflight("hybrid", "/dev/dri/renderD128")
    # On a GPU-less CI host this is a clean hardware verdict, never a crash.
    assert payload["gpu_mode"] == "hybrid"
    assert isinstance(ok, bool)
