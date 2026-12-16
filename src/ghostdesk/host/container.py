"""RuntimeDriver hierarchy (`PodmanQuadletDriver`, `ComposeDriver`, `LocalProcessDriver`) & `doctor`."""

from __future__ import annotations

from abc import ABC, abstractmethod
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import time
from typing import Any

import httpx

from ..text_sanitize import SWAY_SOCK_PID_RE
from .config import GhostDeskConfig, SandboxEnvConfig
from .profiles import ProfileManager

# Deployment-side container stop timeout (seconds). The in-container
# entrypoint's total shutdown grace defaults to 16s
# (GHOSTDESK_SHUTDOWN_GRACE_S; phase 1 alone may use ~15s to cover the
# daemon's worst browser.stop() path), so every container-manager stop
# timeout must be at least that total plus margin -- otherwise the
# manager SIGKILLs the container (Docker default: 10s) before the
# entrypoint's graceful cleanup finishes. Keep this value in sync with
# `stop_grace_period: 25s` in deploy/compose.yaml and
# `TimeoutStopSec=25` in deploy/ghostdesk.container.
CONTAINER_STOP_TIMEOUT_S = 25


def _local_daemon_stop_wait_timeout_s() -> float:
    """Grace budget for `LocalProcessDriver.down`'s in-process daemon wait.

    Read from `CONTAINER_STOP_TIMEOUT_S` at call time (never above it):
    the daemon's worst shutdown path is `browser.stop()` inside its
    lifespan (~13-15s, inside the entrypoint's 16s default total grace),
    so 20s -- the 16s grace plus margin, capped by the 25s deployment
    stop timeout -- lets a slow-but-clean daemon flush finish instead of
    the old 4s budget timing out and falling through to killpg.
    """
    return min(float(CONTAINER_STOP_TIMEOUT_S), 20.0)


def _local_pid_exited(pid: int) -> bool:
    """True when `pid` no longer runs: `/proc/<pid>` gone or a zombie (Z).

    Cross-process `LocalProcessDriver.down` (R20) polls this for the
    daemon recorded in `pids.json`: a daemon that exited but whose
    parent (the `up`-ing process) has not reaped it yet stays visible
    in /proc as a zombie — that counts as exited, since its shutdown
    flush is already finished. Falls back to a signal-0 probe where
    /proc is unavailable.
    """
    proc_stat = Path(f"/proc/{int(pid)}/stat")
    if proc_stat.is_file():
        try:
            # Field 2 (comm) is parenthesised and may itself contain
            # spaces/parens; state is the first field after the last ')'.
            tail = proc_stat.read_text(encoding="utf-8", errors="ignore").rsplit(")", 1)[-1]
            fields = tail.split()
            return not fields or fields[0] == "Z"
        except OSError:
            return True
    if Path("/proc").is_dir():
        return True
    try:
        os.kill(int(pid), 0)
    except OSError:
        return True
    return False


def build_gpu_env(gpu_mode: str) -> dict[str, str]:
    """Return wlroots/Mesa GPU environment variables per `PLAN.md` §3.1.2."""
    mode = (gpu_mode or "intel").strip().lower()
    if mode == "intel":
        return {
            "GPU_MODE": "intel",
            "WLR_BACKENDS": "headless",
            "WLR_LIBINPUT_NO_DEVICES": "1",
            "WLR_RENDERER": "gles2",
            "WLR_RENDER_DRM_DEVICE": "/dev/dri/renderD128",
        }
    if mode == "nvidia":
        return {
            "GPU_MODE": "nvidia",
            "WLR_BACKENDS": "headless",
            "WLR_LIBINPUT_NO_DEVICES": "1",
            "WLR_RENDERER": "gles2",
            "WLR_RENDER_DRM_DEVICE": "/dev/dri/renderD129",
        }
    if mode == "wsl2":
        return {
            "GPU_MODE": "wsl2",
            "LD_LIBRARY_PATH": "/usr/lib/wsl/lib",
            "GALLIUM_DRIVER": "d3d12",
            "WLR_BACKENDS": "headless",
            "WLR_LIBINPUT_NO_DEVICES": "1",
            "WLR_RENDERER": "gles2",
        }
    return {
        "GPU_MODE": "cpu",
        "WLR_BACKENDS": "headless",
        "WLR_LIBINPUT_NO_DEVICES": "1",
        "WLR_RENDERER": "pixman",
        "LIBGL_ALWAYS_SOFTWARE": "1",
        "WLR_NO_HARDWARE_CURSORS": "1",
    }


def _prepare_env_runtime_dirs(
    cfg: GhostDeskConfig,
    env: SandboxEnvConfig,
    *,
    include_traces: bool = False,
) -> tuple[Path, Path, dict[str, Any]]:
    """Ensure workspace, profile metadata, and profile directory exist for `env`."""
    pm = ProfileManager(cfg)
    meta = pm.ensure_profile(
        env.profile,
        proxy=env.proxy,
        tz=env.tz,
        lang=env.lang,
        resolution=env.resolution,
    )
    profile_host_dir = pm.profile_path(env.profile)
    profile_host_dir.mkdir(parents=True, exist_ok=True)
    ws_dir = env.workspace_dir or cfg.workspace_dir
    assert ws_dir is not None
    ws_dir.mkdir(parents=True, exist_ok=True)
    (ws_dir / "uploads").mkdir(parents=True, exist_ok=True)
    (ws_dir / "downloads").mkdir(parents=True, exist_ok=True)
    if include_traces:
        (ws_dir / "traces").mkdir(parents=True, exist_ok=True)
    return ws_dir, profile_host_dir, meta


def build_sandbox_env(
    cfg: GhostDeskConfig,
    env: SandboxEnvConfig,
    meta: dict[str, Any],
    *,
    gpu_mode: str | None = None,
    profile_dir: str | Path,
    daemon_host: str = "0.0.0.0",
    daemon_port: int | str = 44780,
    vnc_host: str = "0.0.0.0",
    vnc_port: int | str = 5900,
    policy_container_dir: str = "",
) -> dict[str, str]:
    """Build shared sandbox runtime environment variables across all drivers."""
    mode = (gpu_mode or env.gpu_mode).strip().lower()
    env_vars: dict[str, str] = {
        "LANG": meta["lang"],
        "TZ": meta["tz"],
        "GHOSTDESK_ACCEPT_LANGUAGE": meta["accept_language"],
        "GHOSTDESK_RESOLUTION": meta["resolution"],
        "GHOSTDESK_PROFILE": env.profile,
        "GHOSTDESK_PROFILE_DIR": str(profile_dir),
        "GHOSTDESK_DAEMON_HOST": daemon_host,
        "GHOSTDESK_DAEMON_PORT": str(daemon_port),
        "GHOSTDESK_VNC_HOST": vnc_host,
        "GHOSTDESK_VNC_PORT": str(vnc_port),
        "GHOSTDESK_DAEMON_TOKEN": env.daemon_token,
        # Optional wf-recorder 60s failure-replay ring buffer (PLAN 6.3); costs ~0.5 CPU core
        # while idle on headless sway, so default off unless explicitly enabled.
        "GHOSTDESK_RING_RECORDER": os.environ.get("GHOSTDESK_RING_RECORDER", "0"),
        "GHOSTDESK_CHROME_RESTORE_ON_STARTUP": "1" if cfg.chrome_restore_on_startup else "0",
        **build_gpu_env(mode),
    }
    if policy_container_dir:
        env_vars["GHOSTDESK_CHROME_POLICY_DIR"] = policy_container_dir
    if meta.get("proxy"):
        env_vars["GHOSTDESK_PROXY"] = str(meta["proxy"])
    return env_vars


def chrome_policy_container_dir() -> str:
    """Managed-policy dir inside the image for this host architecture.

    Chrome reads ``/etc/opt/chrome/policies/managed`` on x86_64; the
    Chromium build installed on other arches reads
    ``/etc/chromium/policies/managed``.
    """
    try:
        machine = os.uname().machine.strip().lower()
    except (AttributeError, OSError):
        machine = ""
    if machine in ("x86_64", "amd64"):
        return "/etc/opt/chrome/policies/managed"
    return "/etc/chromium/policies/managed"


def chrome_policy_host_dir(cfg: GhostDeskConfig, env_name: str = "default") -> Path:
    """Host bind-mount source for the Chrome managed-policy dir of `env_name`.

    Uses the same per-env layout as the non-default workspace dirs
    (``state_dir/envs/<env>/workspace``): ``state_dir/envs/<env>/chrome-policies``.
    """
    return cfg.state_dir / "envs" / env_name / "chrome-policies"


def _ensure_chrome_policy_host_dir(cfg: GhostDeskConfig, env_name: str = "default") -> Path:
    host_dir = chrome_policy_host_dir(cfg, env_name)
    host_dir.mkdir(parents=True, exist_ok=True)
    return host_dir


def _load_chrome_base_policy(cfg: GhostDeskConfig) -> dict[str, Any]:
    """Base Chrome managed policy dict, in spec parsing order.

    ``cfg.project_root/image/chrome-policy.json`` -> baked seed copy at
    ``/opt/ghostdesk/chrome-policy.json`` (present when the host driver
    itself runs inside the image) -> empty {}. An unreadable/invalid or
    non-dict candidate falls through to the next one.
    """
    for candidate in (
        cfg.project_root / "image" / "chrome-policy.json",
        Path("/opt/ghostdesk/chrome-policy.json"),
    ):
        if not candidate.is_file():
            continue
        try:
            data = json.loads(candidate.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict):
            return dict(data)
    return {}


def _ensure_chrome_restore_policy_file(cfg: GhostDeskConfig, env_name: str = "default") -> Path:
    """Render the final host-side ``policy.json`` for RestoreOnStartup.

    Only meaningful (and only writing) when
    ``cfg.chrome_restore_on_startup`` is true: the base policy (see
    :func:`_load_chrome_base_policy`, e.g. the WebRTC leak-protection
    keys) plus ``RestoreOnStartup=1`` is written atomically (temp file
    in the same dir, 0644, ``os.replace`` — re-running `up` idempotently
    overwrites a previous render) into the per-env host chrome-policies
    dir. The drivers then bind-mount that dir *read-only* over the
    container managed dir, so no process inside the container (not even
    a rootful entrypoint or a compromised `desktop`) can alter it.
    With restore off this writes nothing and creates nothing.
    """
    host_dir = chrome_policy_host_dir(cfg, env_name)
    if not cfg.chrome_restore_on_startup:
        return host_dir / "policy.json"
    _ensure_chrome_policy_host_dir(cfg, env_name)
    policy = _load_chrome_base_policy(cfg)
    policy["RestoreOnStartup"] = 1
    target = host_dir / "policy.json"
    tmp = host_dir / f".policy.json.tmp-{os.getpid()}"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(policy, ensure_ascii=False, indent=2) + "\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, target)
    finally:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
    os.chmod(target, 0o644)
    return target


def _probe_daemon_health(env: SandboxEnvConfig, timeout: float = 1.5) -> dict[str, Any] | None:
    try:
        resp = httpx.get(
            f"{env.daemon_base_url}/healthz",
            headers={"X-GhostDesk-Token": env.daemon_token},
            timeout=timeout,
        )
        if resp.status_code == 200:
            return resp.json()
    except Exception:
        return None
    return None


def _is_inside_container() -> bool:
    if Path("/.dockerenv").exists() or Path("/run/.containerenv").exists():
        return True
    try:
        cgroup = Path("/proc/1/cgroup").read_text(encoding="utf-8", errors="ignore")
        if any(tag in cgroup for tag in ("docker", "kubepods", "containerd", "libpod", "lxc")):
            return True
    except OSError:
        pass
    return False


def _systemd_user_available() -> bool:
    if not shutil.which("systemctl") or not shutil.which("podman"):
        return False
    try:
        res = subprocess.run(
            ["systemctl", "--user", "is-system-running"],
            capture_output=True,
            text=True,
            timeout=3,
        )
        return res.returncode == 0 or res.stdout.strip() in ("running", "degraded")
    except Exception:
        return False


def _detect_compose_engine() -> list[str] | None:
    if shutil.which("docker"):
        try:
            res = subprocess.run(
                ["docker", "info"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if res.returncode == 0:
                v = subprocess.run(
                    ["docker", "compose", "version"],
                    capture_output=True,
                    text=True,
                    timeout=3,
                )
                if v.returncode == 0:
                    return ["docker", "compose"]
        except Exception:
            pass
    if shutil.which("podman"):
        try:
            v = subprocess.run(
                ["podman", "compose", "version"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if v.returncode == 0:
                return ["podman", "compose"]
        except Exception:
            pass
    if shutil.which("podman-compose"):
        return ["podman-compose"]
    return None


def detect_runtime_driver(cfg: GhostDeskConfig) -> str:
    """Resolve `runtime_driver='auto'` to concrete driver (`podman_quadlet` | `compose` | `local`)."""
    if cfg.runtime_driver != "auto":
        return cfg.runtime_driver
    if _is_inside_container():
        return "local"
    if _systemd_user_available():
        return "podman_quadlet"
    if _detect_compose_engine() is not None:
        return "compose"
    return "local"


class RuntimeDriver(ABC):
    """Abstract runtime orchestrator for GhostDesk desktop sandboxes."""

    driver_name: str = "abstract"

    def __init__(self, cfg: GhostDeskConfig) -> None:
        self.cfg = cfg

    @abstractmethod
    def up(self, env_name: str = "default") -> dict[str, Any]:
        """Start the desktop sandbox environment."""

    @abstractmethod
    def down(self, env_name: str = "default") -> dict[str, Any]:
        """Stop the desktop sandbox environment."""

    @abstractmethod
    def status(self, env_name: str = "default") -> dict[str, Any]:
        """Return runtime status and daemon health for `env_name`."""

    def remove(self, env_name: str = "default") -> dict[str, Any]:
        """Remove persistent per-env runtime units (Quadlet file + daemon-reload)."""
        return {
            "ok": True,
            "driver": self.driver_name,
            "env": env_name,
            "removed": False,
            "detail": "driver keeps no persistent per-environment unit files",
        }

    def doctor(self, env_name: str = "default") -> dict[str, Any]:
        """Run full environment and host/sandbox diagnostic checks."""
        return run_system_doctor(self.cfg, env_name=env_name, driver=self)


# ---------------------------------------------------------------------------
# 1. PodmanQuadletDriver (Linux Rootless Podman + systemd Quadlet)
# ---------------------------------------------------------------------------


class PodmanQuadletDriver(RuntimeDriver):
    driver_name = "podman_quadlet"

    def quadlet_dir(self) -> Path:
        xdg_cfg = Path(os.environ.get("XDG_CONFIG_HOME", "~/.config")).expanduser()
        return xdg_cfg / "containers" / "systemd"

    def quadlet_path(self, env_name: str = "default") -> Path:
        return self.quadlet_dir() / f"ghostdesk-{env_name}.container"

    def service_name(self, env_name: str = "default") -> str:
        return f"ghostdesk-{env_name}.service"

    def nvidia_cdi_fix_script(self) -> Path:
        return Path(__file__).resolve().parent / "data" / "nvidia-cdi-podman-fix"

    def render_quadlet(self, env_name: str = "default") -> str:
        """Render `~/.config/containers/systemd/ghostdesk-<env>.container` unit content."""
        self.cfg.ensure_dirs()
        env = self.cfg.ensure_env(env_name)
        ws_dir, profile_host_dir, meta = _prepare_env_runtime_dirs(self.cfg, env)

        # RestoreOnStartup=true: the host renders the final policy.json
        # (base policy + RestoreOnStartup=1) into the per-env
        # chrome-policies dir and bind-mounts it over the managed dir
        # for this host arch *read-only* (:ro,Z below), pointing the
        # entrypoint at it via GHOSTDESK_CHROME_POLICY_DIR merely as the
        # mount-point marker. The baked dirs are root-owned 0755 and the
        # main (keep-id) deployment runs the entrypoint as `desktop`,
        # which cannot write them — under the old writable-mount scheme
        # the container itself wrote a drop-in there, which also meant a
        # compromised container process could rewrite the managed
        # policy. Without this mount the env flag alone would silently
        # do nothing.
        policy_host_dir: Path | None = None
        policy_container_dir = ""
        if self.cfg.chrome_restore_on_startup:
            _ensure_chrome_restore_policy_file(self.cfg, env.name)
            policy_host_dir = _ensure_chrome_policy_host_dir(self.cfg, env.name)
            policy_container_dir = chrome_policy_container_dir()

        seccomp_path = self.cfg.project_root / "deploy" / "chrome-seccomp.json"

        lines: list[str] = [
            f"# Generated by GhostDesk PodmanQuadletDriver for env={env.name}",
            "[Unit]",
            f"Description=GhostDesk Headless GPU Desktop Sandbox ({env.name})",
            "After=network-online.target",
            "",
            "[Container]",
            f"Image={self.cfg.image_name}",
            f"ContainerName=ghostdesk-{env.name}",
            "ShmSize=2g",
            "NoNewPrivileges=true",
            "PidsLimit=4096",
        ]
        if seccomp_path.is_file():
            lines.append(f"SeccompProfile={seccomp_path}")

        lines.extend(
            [
                f"PublishPort=127.0.0.1:{env.daemon_port}:44780",
                f"PublishPort=127.0.0.1:{env.vnc_port}:5900",
                # Strict isolation: NEVER mount $HOME, /dat, docker.sock, ssh-agent, or /dev/uinput
                f"Volume={ws_dir}:/workspace:Z",
                f"Volume={profile_host_dir}:/profiles/{env.profile}:Z",
            ]
        )
        if policy_host_dir is not None:
            lines.append(f"Volume={policy_host_dir}:{policy_container_dir}:ro,Z")

        if env.gpu_mode == "intel":
            lines.append("AddDevice=/dev/dri/renderD128")
            if Path("/dev/dri/card0").exists():
                lines.append("AddDevice=/dev/dri/card0")
        elif env.gpu_mode == "nvidia":
            lines.append("AddDevice=nvidia.com/gpu=all")
            lines.append("AddDevice=/dev/dri/renderD129")
        elif env.gpu_mode == "wsl2":
            lines.append("AddDevice=/dev/dxg")
            lines.append("Volume=/usr/lib/wsl/lib:/usr/lib/wsl/lib:ro")

        env_vars = {
            "XDG_RUNTIME_DIR": "/run/xdg",
            **build_sandbox_env(
                self.cfg,
                env,
                meta,
                gpu_mode=env.gpu_mode,
                profile_dir=f"/profiles/{env.profile}",
                daemon_host="0.0.0.0",
                daemon_port="44780",
                vnc_host="0.0.0.0",
                vnc_port="5900",
                policy_container_dir=policy_container_dir if policy_host_dir is not None else "",
            ),
        }

        for k, v in env_vars.items():
            lines.append(f"Environment={k}={v}")

        lines.extend(
            [
                # Rootless Podman maps host UID 1000 to container root by default, so the
                # in-container `desktop` user (UID 1000) cannot write the host-mounted
                # /workspace and /profiles volumes. keep-id preserves 1:1 UID mapping.
                "PodmanArgs=--cpus=4 --memory=6g --userns=keep-id --group-add=keep-groups",
                "",
                "[Service]",
                # Deployment-side stop timeout, aligned with
                # deploy/compose.yaml `stop_grace_period: 25s` and
                # deploy/ghostdesk.container: >= the entrypoint's 16s
                # default total shutdown grace plus margin, so systemd
                # does not SIGKILL the container mid-cleanup.
                f"TimeoutStopSec={CONTAINER_STOP_TIMEOUT_S}",
                "",
                "[Install]",
                "WantedBy=default.target",
                "",
            ]
        )
        return "\n".join(lines)

    def apply_nvidia_cdi_fix(self) -> dict[str, Any]:
        script = self.nvidia_cdi_fix_script()
        if not script.is_file():
            return {"applied": False, "reason": "script_missing"}
        if os.geteuid() != 0:
            return {"applied": False, "reason": "requires_root_for_etc_cdi", "script": str(script)}
        res = subprocess.run(["/bin/sh", str(script)], capture_output=True, text=True, timeout=10)
        return {"applied": res.returncode == 0, "returncode": res.returncode, "stderr": res.stderr.strip()}

    def up(self, env_name: str = "default") -> dict[str, Any]:
        env = self.cfg.ensure_env(env_name)
        if self.cfg.chrome_restore_on_startup:
            _ensure_chrome_restore_policy_file(self.cfg, env.name)
        ProfileManager(self.cfg).clean_singleton_locks(env.profile, terminate_active=False)
        if env.gpu_mode == "nvidia":
            self.apply_nvidia_cdi_fix()

        qpath = self.quadlet_path(env_name)
        qpath.parent.mkdir(parents=True, exist_ok=True)
        content = self.render_quadlet(env_name)
        existing_content: str | None = None
        if qpath.is_file():
            try:
                existing_content = qpath.read_text(encoding="utf-8")
            except OSError:
                existing_content = None
        unit_changed = existing_content != content

        if unit_changed:
            # The unit carries GHOSTDESK_DAEMON_TOKEN in plaintext, so it
            # must land 0600: os.open creates a new file 0600 (no
            # write-then-chmod window under the umask default), and
            # fchmod(0600) before writing the first byte also tightens a
            # pre-existing wider-than-0600 unit left by an older render
            # (whose mode os.open's argument cannot change). Same pattern
            # as the daemon.token solidification in host/config.py.
            fd = os.open(qpath, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                fp = os.fdopen(fd, "w", encoding="utf-8")
            except BaseException:
                os.close(fd)
                raise
            with fp:
                try:
                    os.fchmod(fp.fileno(), 0o600)
                except OSError:
                    pass
                fp.write(content)
                fp.flush()
                os.fsync(fp.fileno())
            try:
                qpath.chmod(0o600)
            except OSError:
                pass

            reload_res = subprocess.run(
                ["systemctl", "--user", "daemon-reload"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if reload_res.returncode != 0:
                return {
                    "ok": False,
                    "driver": self.driver_name,
                    "quadlet_path": str(qpath),
                    "error": reload_res.stderr.strip() or "systemctl --user daemon-reload failed",
                }
        else:
            try:
                if stat.S_IMODE(qpath.stat().st_mode) != 0o600:
                    qpath.chmod(0o600)
            except OSError:
                pass

        svc = self.service_name(env_name)
        start_res = subprocess.run(
            ["systemctl", "--user", "start", svc],
            capture_output=True,
            text=True,
            timeout=60,
        )
        return {
            "ok": start_res.returncode == 0,
            "driver": self.driver_name,
            "service": svc,
            "quadlet_path": str(qpath),
            "daemon_reloaded": unit_changed,
            "error": start_res.stderr.strip() if start_res.returncode != 0 else "",
            "daemon_health": _probe_daemon_health(env),
        }

    def down(self, env_name: str = "default") -> dict[str, Any]:
        svc = self.service_name(env_name)
        res = subprocess.run(
            ["systemctl", "--user", "stop", svc],
            capture_output=True,
            text=True,
            timeout=30,
        )
        return {
            "ok": res.returncode == 0,
            "driver": self.driver_name,
            "service": svc,
            "error": res.stderr.strip() if res.returncode != 0 else "",
        }

    def remove(self, env_name: str = "default") -> dict[str, Any]:
        """Delete the generated Quadlet `.container` unit and reload systemd."""
        qpath = self.quadlet_path(env_name)
        removed = False
        error = ""
        if qpath.exists():
            try:
                qpath.unlink()
                removed = True
            except OSError as exc:
                return {
                    "ok": False,
                    "driver": self.driver_name,
                    "env": env_name,
                    "quadlet_path": str(qpath),
                    "removed": False,
                    "error": str(exc),
                }
        reload_error = ""
        if shutil.which("systemctl"):
            try:
                reload_res = subprocess.run(
                    ["systemctl", "--user", "daemon-reload"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                if reload_res.returncode != 0:
                    reload_error = (
                        reload_res.stderr.strip() or "systemctl --user daemon-reload failed"
                    )
            except Exception as exc:
                reload_error = str(exc)
        if reload_error:
            error = reload_error
        return {
            "ok": not error,
            "driver": self.driver_name,
            "env": env_name,
            "quadlet_path": str(qpath),
            "removed": removed,
            "daemon_reloaded": not reload_error,
            "error": error,
        }

    def status(self, env_name: str = "default") -> dict[str, Any]:
        env = self.cfg.ensure_env(env_name)
        svc = self.service_name(env_name)
        qpath = self.quadlet_path(env_name)
        systemd_state = "unknown"
        if shutil.which("systemctl"):
            try:
                res = subprocess.run(
                    ["systemctl", "--user", "is-active", svc],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                systemd_state = res.stdout.strip() or "inactive"
            except Exception:
                systemd_state = "unavailable"
        health = _probe_daemon_health(env)
        return {
            "driver": self.driver_name,
            "env": env.name,
            "gpu_mode": env.gpu_mode,
            "service": svc,
            "quadlet_exists": qpath.is_file(),
            "systemd_state": systemd_state,
            "daemon_reachable": health is not None,
            "daemon_health": health,
        }


# ---------------------------------------------------------------------------
# 2. ComposeDriver (Docker Compose / Podman Compose + GPU Overlay)
# ---------------------------------------------------------------------------


class ComposeDriver(RuntimeDriver):
    driver_name = "compose"

    def _engine_cmd(self) -> list[str]:
        detected = _detect_compose_engine()
        if detected is not None:
            return detected
        if shutil.which("docker"):
            return ["docker", "compose"]
        if shutil.which("podman"):
            return ["podman", "compose"]
        return ["docker", "compose"]

    def compose_files(self, gpu_mode: str | None = None) -> list[Path]:
        mode = (gpu_mode or self.cfg.gpu_mode).strip().lower()
        deploy_dir = self.cfg.project_root / "deploy"
        files = [deploy_dir / "compose.yaml"]
        if mode in ("intel", "nvidia", "wsl2"):
            overlay = deploy_dir / f"compose.{mode}.yaml"
            files.append(overlay)
        elif mode == "cpu" and (deploy_dir / "compose.cpu.yaml").is_file():
            files.append(deploy_dir / "compose.cpu.yaml")
        if self.cfg.chrome_restore_on_startup:
            # RestoreOnStartup needs the chrome-policies bind mount +
            # policy-dir env, which live in the restore overlay (not the
            # base file, where an unconditional mount would shadow the
            # baked policy.json). Appended like the GPU overlays above,
            # i.e. listed even if missing so validate_compose() reports
            # it; render_compose_command() then fails loudly (see there).
            files.append(deploy_dir / "compose.restore.yaml")
        return files

    def _ensure_bind_dirs(self, env: SandboxEnvConfig) -> tuple[Path, Path]:
        """Create the host dirs behind the compose.yaml bind mounts.

        deploy/compose.yaml bind-mounts ``${GHOSTDESK_WORKSPACE_DIR}``
        at ``/workspace`` and ``${GHOSTDESK_PROFILE_HOST_DIR}`` at
        ``/profiles`` (no named volumes), so render/up must create both
        host dirs first — otherwise Docker auto-creates a missing bind
        source root-owned. Same pattern as the restore chrome-policies
        host dir (created on render and on ``up``).
        """
        ws_dir, profile_host_dir, _meta = _prepare_env_runtime_dirs(self.cfg, env)
        return ws_dir, profile_host_dir

    def render_compose_command(
        self,
        subcommand: list[str],
        env_name: str = "default",
        gpu_mode: str | None = None,
    ) -> tuple[list[str], dict[str, str]]:
        """Render full `docker/podman compose -f ...` argv and environment variables."""
        self.cfg.ensure_dirs()
        env = self.cfg.ensure_env(env_name)
        mode = (gpu_mode or env.gpu_mode).strip().lower()
        assert self.cfg.profiles_dir is not None
        # Bind-mount contract: compose.yaml mounts GHOSTDESK_WORKSPACE_DIR
        # and GHOSTDESK_PROFILE_HOST_DIR (set unconditionally in
        # compose_env below, overriding any leaked host values) over
        # /workspace and /profiles, so both per-env host dirs are created
        # here on every render, like the restore chrome-policies dir.
        ws_dir, profile_host_dir, meta = _prepare_env_runtime_dirs(self.cfg, env)

        # Same true path as Quadlet: when RestoreOnStartup is opted in,
        # the host renders the final policy.json (base policy +
        # RestoreOnStartup=1) into this env's chrome-policies dir, and
        # deploy/compose.restore.yaml (appended by compose_files())
        # bind-mounts GHOSTDESK_CHROME_POLICIES_HOST_DIR
        # (state_dir/envs/<env>/chrome-policies) *read-only* over the
        # managed dir for the host arch; GHOSTDESK_CHROME_POLICY_DIR
        # only marks that mount point for the entrypoint, which must
        # not write there. The base file carries no such mount, so
        # restore=false merges to a spec without any chrome-policies
        # bind (and no file is rendered below).
        policy_host_dir: Path | None = None
        policy_container_dir = ""
        if self.cfg.chrome_restore_on_startup:
            restore_overlay = self.cfg.project_root / "deploy" / "compose.restore.yaml"
            if not restore_overlay.is_file():
                # Explicit failure, never a silent fallback: without the
                # overlay the mount + policy-dir env would be missing and
                # RestoreOnStartup=true would silently do nothing.
                # validate_compose() checks missing files before rendering
                # and reports this path via `missing_files` instead.
                raise FileNotFoundError(
                    f"chrome_restore_on_startup=true requires the compose restore "
                    f"overlay '{restore_overlay}', but it does not exist; refusing to "
                    f"render a compose command without the chrome-policies bind mount"
                )
            _ensure_chrome_restore_policy_file(self.cfg, env.name)
            policy_host_dir = _ensure_chrome_policy_host_dir(self.cfg, env.name)
            policy_container_dir = chrome_policy_container_dir()

        cmd = [*self._engine_cmd(), "-p", f"ghostdesk-{env.name}"]
        for fpath in self.compose_files(mode):
            cmd.extend(["-f", str(fpath)])
        cmd.extend(subcommand)

        sandbox_env = build_sandbox_env(
            self.cfg,
            env,
            meta,
            gpu_mode=mode,
            profile_dir="/profiles",
            daemon_host="0.0.0.0",
            daemon_port=env.daemon_port,
            vnc_host="0.0.0.0",
            # Container-side wayvnc listens on fixed 5900 (deploy/compose.yaml:71);
            # GHOSTDESK_HOST_VNC_PORT moves only the published loopback host port.
            vnc_port=5900,
            policy_container_dir=policy_container_dir if policy_host_dir is not None else "",
        )
        compose_env = {
            **os.environ,
            **sandbox_env,
            "GHOSTDESK_ENV": env.name,
            "GHOSTDESK_CONTAINER_NAME": f"ghostdesk-{env.name}",
            "GHOSTDESK_IMAGE": self.cfg.image_name,
            "GHOSTDESK_WORKSPACE_DIR": str(ws_dir),
            "GHOSTDESK_PROFILES_DIR": str(self.cfg.profiles_dir),
            "GHOSTDESK_PROFILE_HOST_DIR": str(profile_host_dir),
            "GHOSTDESK_HOST_DAEMON_PORT": str(env.daemon_port),
            "GHOSTDESK_HOST_VNC_PORT": str(env.vnc_port),
            "GHOSTDESK_LANG": meta["lang"],
            "GHOSTDESK_TZ": meta["tz"],
        }
        if policy_host_dir is not None:
            compose_env["GHOSTDESK_CHROME_POLICIES_HOST_DIR"] = str(policy_host_dir)
            compose_env["GHOSTDESK_CHROME_POLICY_DIR"] = policy_container_dir
            compose_env["GHOSTDESK_CHROME_POLICY_CONTAINER_DIR"] = policy_container_dir
        else:
            # compose_env spreads os.environ above, so a host process that
            # still carries these three keys from an earlier opt-in run
            # would leak them into interpolation (half-on state: policy
            # dirs set, but no restore overlay/mount). With restore off,
            # drop all three explicitly; RESTORE=0 above stays as-is.
            for _policy_key in (
                "GHOSTDESK_CHROME_POLICY_DIR",
                "GHOSTDESK_CHROME_POLICIES_HOST_DIR",
                "GHOSTDESK_CHROME_POLICY_CONTAINER_DIR",
            ):
                compose_env.pop(_policy_key, None)
        return cmd, compose_env

    def validate_compose(
        self,
        env_name: str = "default",
        gpu_mode: str | None = None,
    ) -> dict[str, Any]:
        files = self.compose_files(gpu_mode)
        missing = [str(f) for f in files if not f.is_file()]
        if missing:
            # Checked before rendering: render_compose_command() raises
            # FileNotFoundError for a missing restore overlay, while this
            # validation entry point reports it as data instead.
            return {"ok": False, "missing_files": missing, "command": []}
        cmd, cenv = self.render_compose_command(["config", "-q"], env_name=env_name, gpu_mode=gpu_mode)
        try:
            res = subprocess.run(cmd, env=cenv, capture_output=True, text=True, timeout=15)
            return {
                "ok": res.returncode == 0,
                "command": cmd,
                "returncode": res.returncode,
                "stderr": res.stderr.strip(),
            }
        except Exception as exc:
            return {"ok": False, "command": cmd, "error": str(exc)}

    def up(self, env_name: str = "default") -> dict[str, Any]:
        env = self.cfg.ensure_env(env_name)
        if self.cfg.chrome_restore_on_startup:
            _ensure_chrome_restore_policy_file(self.cfg, env.name)
        # Create the workspace/profile bind-mount host dirs before `up`
        # (render_compose_command ensures them again, idempotently) so
        # Docker never auto-creates them root-owned.
        self._ensure_bind_dirs(env)
        ProfileManager(self.cfg).clean_singleton_locks(env.profile, terminate_active=False)
        cmd, cenv = self.render_compose_command(["up", "-d"], env_name=env_name)
        res = subprocess.run(cmd, env=cenv, capture_output=True, text=True, timeout=120)
        return {
            "ok": res.returncode == 0,
            "driver": self.driver_name,
            "command": cmd,
            "stdout": res.stdout.strip(),
            "error": res.stderr.strip() if res.returncode != 0 else "",
            "daemon_health": _probe_daemon_health(env),
        }

    def down(self, env_name: str = "default") -> dict[str, Any]:
        # Explicit --timeout aligns the driver path with the 25s
        # `stop_grace_period` in deploy/compose.yaml (which governs
        # manual `compose stop/down` runs): both are >= the
        # entrypoint's 16s default total shutdown grace plus margin.
        # The subprocess timeout below stays a wider client-side bound
        # (25s stop + container/network teardown).
        cmd, cenv = self.render_compose_command(
            ["down", "--timeout", str(CONTAINER_STOP_TIMEOUT_S)], env_name=env_name
        )
        res = subprocess.run(cmd, env=cenv, capture_output=True, text=True, timeout=60)
        return {
            "ok": res.returncode == 0,
            "driver": self.driver_name,
            "command": cmd,
            "error": res.stderr.strip() if res.returncode != 0 else "",
        }

    def status(self, env_name: str = "default") -> dict[str, Any]:
        env = self.cfg.ensure_env(env_name)
        cmd, cenv = self.render_compose_command(["ps", "--format", "json"], env_name=env_name)
        ps_out = ""
        try:
            res = subprocess.run(cmd, env=cenv, capture_output=True, text=True, timeout=10)
            ps_out = res.stdout.strip()
        except Exception:
            pass
        health = _probe_daemon_health(env)
        return {
            "driver": self.driver_name,
            "env": env.name,
            "gpu_mode": env.gpu_mode,
            "compose_files": [str(f) for f in self.compose_files(env.gpu_mode)],
            "compose_ps": ps_out,
            "daemon_reachable": health is not None,
            "daemon_health": health,
        }

    def remove(self, env_name: str = "default") -> dict[str, Any]:
        """Compose keeps no per-env unit file; the container is already gone after `down`."""
        return {
            "ok": True,
            "driver": self.driver_name,
            "env": env_name,
            "removed": False,
            "detail": "compose project metadata is grep-scoped; no per-env unit file to remove",
        }


# ---------------------------------------------------------------------------
# 3. LocalProcessDriver (Direct Headless Desktop Tree Inside VM/Sandbox)
# ---------------------------------------------------------------------------


_MAX_LOCAL_LOG_BYTES = 10 * 1024 * 1024


def _cleanup_stale_gvfs_mount(rdir: Path) -> None:
    """Best-effort unmount of any stale gvfs FUSE mount inside `rdir`."""
    gvfs_dir = rdir / "gvfs"
    try:
        gvfs_dir.lstat()
        if not gvfs_dir.is_mount():
            return
    except FileNotFoundError:
        return
    except OSError:
        # ENOTCONN ("Transport endpoint is not connected") or similar stale FUSE state.
        pass
    for cmd in (
        ["fusermount3", "-uz", str(gvfs_dir)],
        ["fusermount3", "-u", str(gvfs_dir)],
        ["fusermount", "-uz", str(gvfs_dir)],
        ["umount", "-l", str(gvfs_dir)],
    ):
        exe = shutil.which(cmd[0])
        if not exe:
            continue
        try:
            res = subprocess.run([exe, *cmd[1:]], capture_output=True, timeout=2.0)
            if res.returncode == 0:
                break
        except Exception:
            pass


class LocalProcessDriver(RuntimeDriver):
    """Launches `dbus-daemon -> at-spi -> pipewire -> sway -> wlr-inputd -> ghostdesk-daemon` directly."""

    driver_name = "local"
    _live_popens: dict[int, subprocess.Popen[bytes]] = {}

    def runtime_dir(self, env_name: str = "default") -> Path:
        rdir = self.cfg.state_dir / "run" / env_name
        rdir.mkdir(parents=True, exist_ok=True)
        try:
            rdir.chmod(0o700)
        except OSError:
            pass
        return rdir

    def pids_file(self, env_name: str = "default") -> Path:
        return self.runtime_dir(env_name) / "pids.json"

    def _render_sway_conf(self, resolution: str) -> str:
        tmpl = self.cfg.project_root / "image" / "sway.conf.tmpl"
        if tmpl.is_file():
            return tmpl.read_text(encoding="utf-8").replace("${GHOSTDESK_RESOLUTION}", resolution)
        w, _, h = resolution.partition("x")
        width = int(w) if w.isdigit() else 1920
        height = int(h) if h.isdigit() else 1080
        return (
            "focus_follows_mouse no\n"
            "mouse_warping none\n"
            "xwayland enable\n"
            "default_border pixel 2\n"
            "output * bg #1e1e2e solid_color\n"
            f"output HEADLESS-1 resolution {width}x{height} position 0,0 scale 1\n"
        )

    def _find_wlr_inputd(self) -> str | None:
        candidate = self.cfg.project_root / "native" / "wlr-inputd" / "wlr-inputd"
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
        return shutil.which("wlr-inputd")

    def _spawn(
        self,
        name: str,
        argv: list[str],
        env: dict[str, str],
        log_dir: Path,
    ) -> dict[str, Any]:
        log_path = log_dir / f"{name}.log"
        try:
            if log_path.is_file() and log_path.stat().st_size > _MAX_LOCAL_LOG_BYTES:
                os.replace(log_path, log_dir / f"{name}.log.1")
        except OSError:
            pass
        log_fp = log_path.open("ab")
        proc = subprocess.Popen(
            argv,
            env=env,
            stdout=log_fp,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )
        log_fp.close()
        LocalProcessDriver._live_popens[proc.pid] = proc
        return {"name": name, "pid": proc.pid, "argv": argv, "log": str(log_path)}

    def up(self, env_name: str = "default") -> dict[str, Any]:
        self.cfg.ensure_dirs()
        env = self.cfg.ensure_env(env_name)
        # No container here, so there is no bind mount to make a writable
        # managed-policy dir available: say so loudly instead of letting
        # chrome_restore_on_startup=true silently do nothing.
        restore_warning = ""
        if self.cfg.chrome_restore_on_startup:
            restore_warning = (
                "WARNING: chrome_restore_on_startup=true but LocalProcessDriver runs "
                "without a container, so the Chrome managed-policy dir bind mount "
                "(策略目录挂载) does not apply here and RestoreOnStartup 未生效; "
                "deploy with a container driver (podman_quadlet or compose), which "
                "mounts the host chrome-policies dir into the sandbox, or turn "
                "chrome_restore_on_startup off"
            )
            print(f"[ghostdesk] {restore_warning}", file=sys.stderr)
        existing_health = _probe_daemon_health(env)
        if existing_health is not None:
            already_running: dict[str, Any] = {
                "ok": True,
                "driver": self.driver_name,
                "already_running": True,
                "daemon_health": existing_health,
            }
            if restore_warning:
                already_running["warnings"] = [restore_warning]
                already_running["chrome_restore_on_startup_warning"] = restore_warning
            return already_running

        ws_dir, profile_host_dir, meta = _prepare_env_runtime_dirs(
            self.cfg, env, include_traces=True
        )
        ProfileManager(self.cfg).clean_singleton_locks(env.profile, terminate_active=False)

        xdg_dir = self.runtime_dir(env_name)
        log_dir = xdg_dir / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)

        effective_gpu = env.gpu_mode
        missing_gpu_dev = ""
        if effective_gpu == "intel" and not Path("/dev/dri/renderD128").exists():
            missing_gpu_dev = "/dev/dri/renderD128"
        elif effective_gpu == "nvidia" and not Path("/dev/dri/renderD129").exists():
            missing_gpu_dev = "/dev/dri/renderD129"
        elif effective_gpu == "wsl2" and not Path("/dev/dxg").exists():
            missing_gpu_dev = "/dev/dxg"
        if missing_gpu_dev:
            return {
                "ok": False,
                "driver": self.driver_name,
                "gpu_mode": effective_gpu,
                "error": "gpu_device_missing",
                "detail": (
                    f"GPU_MODE={effective_gpu} requires {missing_gpu_dev}; refusing silent fallback to CPU. "
                    "Pass --gpu cpu explicitly to force software rendering."
                ),
            }

        wlr_sock = xdg_dir / "wlr-inputd.sock"
        sandbox_env = build_sandbox_env(
            self.cfg,
            env,
            meta,
            gpu_mode=effective_gpu,
            profile_dir=profile_host_dir,
            daemon_host=env.daemon_host,
            daemon_port=env.daemon_port,
            vnc_host=env.vnc_host,
            vnc_port=env.vnc_port,
        )
        proc_env: dict[str, str] = {
            **os.environ,
            **sandbox_env,
            "XDG_RUNTIME_DIR": str(xdg_dir),
            "XDG_SESSION_TYPE": "wayland",
            "XDG_CURRENT_DESKTOP": "sway",
            "MOZ_ENABLE_WAYLAND": "1",
            "GTK_MODULES": "gail:atk-bridge",
            "QT_ACCESSIBILITY": "1",
            "QT_LINUX_ACCESSIBILITY_ALWAYS_ON": "1",
            "ACCESSIBILITY_ENABLED": "1",
            # Avoid spawning gvfsd-fuse mounts inside runtime_dir/gvfs.
            "GIO_USE_VFS": "local",
            "GVFS_DISABLE_FUSE": "1",
            "GHOSTDESK_WORKSPACE_DIR": str(ws_dir),
            "GHOSTDESK_PROFILES_DIR": str(self.cfg.profiles_dir),
            "GHOSTDESK_WAYVNC_HOST": env.vnc_host,
            "GHOSTDESK_WAYVNC_PORT": str(env.vnc_port),
            "GHOSTDESK_INPUTD_SOCK": str(wlr_sock),
            "GHOSTDESK_INPUTD_SOCKET": str(wlr_sock),
            # R21: default to headless so sway starts on GPU-less /
            # proprietary-Nvidia hosts (without WLR_BACKENDS sway exits
            # outright there); an explicit caller value wins, matching
            # the other drivers' headless default. Must stay AFTER
            # build_gpu_env() (via build_sandbox_env) above, which would overwrite it.
            "WLR_BACKENDS": os.environ.get("WLR_BACKENDS", "headless"),
        }
        repo_src = self.cfg.project_root / "src"
        if repo_src.is_dir():
            existing_pp = proc_env.get("PYTHONPATH", "")
            proc_env["PYTHONPATH"] = f"{repo_src}:{existing_pp}" if existing_pp else str(repo_src)

        started: list[dict[str, Any]] = []

        # 1. D-Bus session bus
        if shutil.which("dbus-daemon"):
            bus_sock = xdg_dir / "bus"
            bus_sock.unlink(missing_ok=True)
            started.append(
                self._spawn(
                    "dbus",
                    [
                        "dbus-daemon",
                        "--session",
                        f"--address=unix:path={bus_sock}",
                        "--nofork",
                        "--nopidfile",
                    ],
                    proc_env,
                    log_dir,
                )
            )
            for _ in range(30):
                if bus_sock.exists():
                    break
                time.sleep(0.05)
            proc_env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={bus_sock}"

        # 2. AT-SPI2 bus launcher (including Debian/Ubuntu multiarch libexec paths)
        for atspi_candidate in (
            shutil.which("at-spi-bus-launcher"),
            "/usr/libexec/at-spi-bus-launcher",
            "/usr/lib/at-spi2-core/at-spi-bus-launcher",
            "/usr/lib/x86_64-linux-gnu/at-spi2-core/at-spi-bus-launcher",
            "/usr/lib/aarch64-linux-gnu/at-spi2-core/at-spi-bus-launcher",
        ):
            if atspi_candidate and Path(atspi_candidate).is_file():
                started.append(
                    self._spawn(
                        "at-spi-bus-launcher",
                        [atspi_candidate, "--launch-immediately"],
                        proc_env,
                        log_dir,
                    )
                )
                break

        # 3. PipeWire / WirePlumber / PipeWire-Pulse best-effort audio stack
        if shutil.which("pipewire"):
            started.append(self._spawn("pipewire", ["pipewire"], proc_env, log_dir))
            if shutil.which("wireplumber"):
                started.append(self._spawn("wireplumber", ["wireplumber"], proc_env, log_dir))
            if shutil.which("pipewire-pulse"):
                started.append(self._spawn("pipewire-pulse", ["pipewire-pulse"], proc_env, log_dir))

        # 4. Sway headless Wayland compositor
        sway_running = False
        if shutil.which("sway"):
            for old_sock in [*xdg_dir.glob("wayland-*"), *xdg_dir.glob("sway-ipc.*.sock")]:
                old_sock.unlink(missing_ok=True)
            sway_conf = xdg_dir / "sway.conf"
            sway_conf.write_text(self._render_sway_conf(meta["resolution"]), encoding="utf-8")
            started.append(
                self._spawn(
                    "sway",
                    # R21: --unsupported-gpu (before -c) keeps sway alive on
                    # hosts with the proprietary Nvidia module loaded, where
                    # sway otherwise exits outright ("Proprietary Nvidia
                    # drivers are NOT supported") even headless. It is a
                    # hidden option in sway 1.9 (absent from --help) but
                    # accepted there, verified in the ghostdesk image.
                    ["sway", "--unsupported-gpu", "-c", str(sway_conf)],
                    proc_env,
                    log_dir,
                )
            )
            wayland_sock = ""
            sway_sock = ""
            deadline = time.monotonic() + 6.0
            while time.monotonic() < deadline:
                wl_candidates = sorted(xdg_dir.glob("wayland-*"))
                wl_socks = [p.name for p in wl_candidates if not p.name.endswith(".lock")]
                sw_candidates = sorted(xdg_dir.glob("sway-ipc.*.sock"))
                if wl_socks:
                    wayland_sock = wl_socks[0]
                if sw_candidates:
                    sway_sock = str(sw_candidates[0])
                if wayland_sock and sway_sock:
                    break
                time.sleep(0.1)
            if wayland_sock:
                # R21: sway exposed its Wayland socket within the wait
                # window; otherwise sway_running stays False so callers
                # can tell a dead compositor from a healthy up().
                sway_running = True
                proc_env["WAYLAND_DISPLAY"] = wayland_sock
            if sway_sock:
                proc_env["SWAYSOCK"] = sway_sock
                # Resolve exact XWayland DISPLAY socket owned by this Sway PID
                try:
                    m_sp = SWAY_SOCK_PID_RE.search(sway_sock)
                    if m_sp and Path("/proc/net/unix").is_file():
                        spid = int(m_sp.group(1))
                        time.sleep(0.15)
                        inodes = {
                            os.readlink(f)[8:-1]
                            for f in Path(f"/proc/{spid}/fd").iterdir()
                            if os.readlink(f).startswith("socket:[")
                        }
                        for uline in Path("/proc/net/unix").read_text(errors="ignore").splitlines():
                            uparts = uline.split()
                            if (
                                len(uparts) >= 8
                                and uparts[6] in inodes
                                and uparts[7].startswith("/tmp/.X11-unix/X")
                            ):
                                xnum = uparts[7][len("/tmp/.X11-unix/X") :]
                                if xnum.isdigit():
                                    proc_env["DISPLAY"] = f":{xnum}"
                                    break
                except Exception:
                    pass

        # 5. Native C humanized input daemon `wlr-inputd`
        wlr_bin = self._find_wlr_inputd()
        if wlr_bin and proc_env.get("WAYLAND_DISPLAY"):
            wlr_sock.unlink(missing_ok=True)
            started.append(
                self._spawn(
                    "wlr-inputd",
                    [wlr_bin, "--socket", str(wlr_sock)],
                    proc_env,
                    log_dir,
                )
            )
            for _ in range(30):
                if wlr_sock.exists():
                    break
                time.sleep(0.05)

        # 6. Sandbox Agent Runtime Daemon (`ghostdesk.sandbox.daemon`)
        daemon_spec = importlib.util.find_spec("ghostdesk.sandbox.daemon")
        if daemon_spec is not None:
            started.append(
                self._spawn(
                    "ghostdesk-daemon",
                    [sys.executable, "-m", "ghostdesk.sandbox.daemon"],
                    proc_env,
                    log_dir,
                )
            )

        record = {
            "env": env.name,
            "xdg_runtime_dir": str(xdg_dir),
            "wayland_display": proc_env.get("WAYLAND_DISPLAY", ""),
            "sway_running": sway_running,
            "swaysock": proc_env.get("SWAYSOCK", ""),
            "gpu_mode": effective_gpu,
            "started_at": time.time(),
            "processes": started,
        }
        self.pids_file(env_name).write_text(
            json.dumps(record, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

        health = None
        if daemon_spec is not None:
            deadline = time.monotonic() + 6.0
            while time.monotonic() < deadline:
                health = _probe_daemon_health(env, timeout=1.0)
                if health is not None:
                    break
                time.sleep(0.2)

        local_up_result: dict[str, Any] = {
            "ok": True,
            "driver": self.driver_name,
            "gpu_mode": effective_gpu,
            "xdg_runtime_dir": str(xdg_dir),
            "wayland_display": proc_env.get("WAYLAND_DISPLAY", ""),
            # R21: False when sway never exposed a Wayland socket in the
            # 6s wait window (or sway is absent); wayland_display is ""
            # in that case, and callers must not read ok=True alone as
            # compositor health.
            "sway_running": sway_running,
            "processes": started,
            "daemon_module_present": daemon_spec is not None,
            "daemon_health": health,
        }
        if restore_warning:
            local_up_result["warnings"] = [restore_warning]
            local_up_result["chrome_restore_on_startup_warning"] = restore_warning
        return local_up_result

    def down(self, env_name: str = "default") -> dict[str, Any]:
        pfile = self.pids_file(env_name)
        stopped: list[int] = []
        if pfile.is_file():
            swaysock = ""
            try:
                record = json.loads(pfile.read_text(encoding="utf-8"))
                procs = list(record.get("processes") or [])
                swaysock = str(record.get("swaysock") or "")
            except Exception:
                procs = []

            # Stop ghostdesk-daemon first so its lifespan shutdown cleanly closes Chrome, wayvnc, Wine, & ring recorder
            for entry in reversed(procs):
                if entry.get("name") == "ghostdesk-daemon":
                    dpid = int(entry.get("pid") or 0)
                    if dpid > 1:
                        try:
                            os.kill(dpid, signal.SIGTERM)
                        except OSError:
                            pass
                        p_obj = LocalProcessDriver._live_popens.get(dpid)
                        if p_obj is not None:
                            try:
                                # Same order of magnitude as the deployment
                                # stop timeout (see
                                # `_local_daemon_stop_wait_timeout_s`): the
                                # old 4s budget expired long before the
                                # daemon's worst browser.stop() flush path
                                # finished, so down fell through to killpg
                                # and could interrupt that flush. On timeout
                                # the existing killpg flow below is unchanged.
                                p_obj.wait(timeout=_local_daemon_stop_wait_timeout_s())
                            except Exception:
                                pass
                        else:
                            # R20 cross-process: no live Popen in this
                            # process (e.g. `ghostdesk down` CLI against a
                            # daemon started by the gateway). Poll
                            # /proc/<dpid> (zombie counts as exited, see
                            # `_local_pid_exited`) for the same grace
                            # budget before the killpg flow below, instead
                            # of skipping the wait and SIGKILLing the
                            # daemon's process group ~1.2s into its flush
                            # (profile truncation). A pid that is already
                            # gone exits the poll immediately and the
                            # existing cleanup proceeds unchanged.
                            _deadline = time.monotonic() + _local_daemon_stop_wait_timeout_s()
                            while time.monotonic() < _deadline:
                                if _local_pid_exited(dpid):
                                    break
                                time.sleep(0.05)

            # Ask Sway to exit cleanly via IPC so swaybg and Xwayland shut down without orphaning
            if swaysock and Path(swaysock).exists() and shutil.which("swaymsg"):
                try:
                    subprocess.run(
                        ["swaymsg", "-s", swaysock, "exit"],
                        capture_output=True,
                        timeout=2.5,
                    )
                except Exception:
                    pass

            for entry in reversed(procs):
                pid = int(entry.get("pid") or 0)
                if pid <= 1 or pid == os.getpid():
                    continue
                try:
                    os.killpg(pid, signal.SIGTERM)
                except OSError:
                    try:
                        os.kill(pid, signal.SIGTERM)
                    except OSError:
                        pass
                stopped.append(pid)

            deadline = time.monotonic() + 1.2
            while time.monotonic() < deadline:
                any_alive = False
                for pid in stopped:
                    p_obj = LocalProcessDriver._live_popens.get(pid)
                    if p_obj is not None:
                        if p_obj.poll() is None:
                            any_alive = True
                    elif not _local_pid_exited(pid):
                        any_alive = True
                if not any_alive:
                    break
                time.sleep(0.08)

            for pid in stopped:
                try:
                    os.killpg(pid, signal.SIGKILL)
                except OSError:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except OSError:
                        pass
                p_obj = LocalProcessDriver._live_popens.pop(pid, None)
                if p_obj is not None:
                    try:
                        p_obj.wait(timeout=1.0)
                    except Exception:
                        pass
            pfile.unlink(missing_ok=True)

        _cleanup_stale_gvfs_mount(self.cfg.state_dir / "run" / env_name)
        env = self.cfg.ensure_env(env_name)
        ProfileManager(self.cfg).clean_singleton_locks(env.profile, terminate_active=True)
        return {"ok": True, "driver": self.driver_name, "stopped_pids": stopped}

    def remove(self, env_name: str = "default") -> dict[str, Any]:
        """Drop this environment's isolated runtime directory (logs/sockets/pids)."""
        rdir = self.cfg.state_dir / "run" / env_name
        removed = False
        if rdir.exists():
            _cleanup_stale_gvfs_mount(rdir)
            shutil.rmtree(rdir, ignore_errors=True)
            removed = not rdir.exists()
        return {
            "ok": True,
            "driver": self.driver_name,
            "env": env_name,
            "runtime_dir": str(rdir),
            "removed": removed,
        }

    def status(self, env_name: str = "default") -> dict[str, Any]:
        env = self.cfg.ensure_env(env_name)
        pfile = self.pids_file(env_name)
        managed: list[dict[str, Any]] = []
        if pfile.is_file():
            try:
                record = json.loads(pfile.read_text(encoding="utf-8"))
                for p in record.get("processes") or []:
                    pid = int(p.get("pid") or 0)
                    alive = False
                    if pid > 1:
                        try:
                            os.kill(pid, 0)
                            alive = True
                        except OSError:
                            alive = False
                    managed.append({**p, "alive": alive})
            except Exception:
                pass
        health = _probe_daemon_health(env)
        return {
            "driver": self.driver_name,
            "env": env.name,
            "xdg_runtime_dir": str(self.runtime_dir(env_name)),
            "processes": managed,
            "daemon_reachable": health is not None,
            "daemon_health": health,
        }


def resolve_driver(cfg: GhostDeskConfig, override: str | None = None) -> RuntimeDriver:
    """Instantiate the selected `RuntimeDriver` (`podman_quadlet` | `compose` | `local`)."""
    name = (override or detect_runtime_driver(cfg)).strip().lower()
    if name == "auto":
        name = detect_runtime_driver(cfg)
    if name == "podman_quadlet":
        return PodmanQuadletDriver(cfg)
    if name == "compose":
        return ComposeDriver(cfg)
    if name == "local":
        return LocalProcessDriver(cfg)
    raise ValueError(f"Unknown runtime driver: {name!r}")


# ---------------------------------------------------------------------------
# System Doctor Diagnostics (`ghostdesk doctor`)
# ---------------------------------------------------------------------------


def run_system_doctor(
    cfg: GhostDeskConfig,
    env_name: str = "default",
    driver: RuntimeDriver | None = None,
) -> dict[str, Any]:
    """Comprehensive readiness diagnostics across binaries, `/dev/shm`, userns, GPU nodes, OCR, and static UI."""
    resolved_driver = driver or resolve_driver(cfg)

    chrome_bin = (
        ("/opt/google/chrome/chrome" if Path("/opt/google/chrome/chrome").is_file() else None)
        or shutil.which("google-chrome-stable")
        or ("/usr/lib/chromium/chromium" if Path("/usr/lib/chromium/chromium").is_file() else None)
        or shutil.which("google-chrome")
        or shutil.which("chromium")
        or shutil.which("chromium-browser")
    )
    wine_bin = (
        shutil.which("wine64")
        or ("/usr/lib/wine/wine64" if Path("/usr/lib/wine/wine64").is_file() else None)
        or shutil.which("wine")
        or ("/usr/lib/wine/wine" if Path("/usr/lib/wine/wine").is_file() else None)
    )
    wlr_inputd_bin = (
        str(cfg.project_root / "native" / "wlr-inputd" / "wlr-inputd")
        if (cfg.project_root / "native" / "wlr-inputd" / "wlr-inputd").is_file()
        else shutil.which("wlr-inputd")
    )
    atspi_bin = None
    for cand in (
        shutil.which("at-spi-bus-launcher"),
        "/usr/libexec/at-spi-bus-launcher",
        "/usr/lib/at-spi2-core/at-spi-bus-launcher",
        "/usr/lib/x86_64-linux-gnu/at-spi2-core/at-spi-bus-launcher",
        "/usr/lib/aarch64-linux-gnu/at-spi2-core/at-spi-bus-launcher",
    ):
        if cand and Path(cand).is_file():
            atspi_bin = cand
            break

    binaries = {
        "sway": shutil.which("sway"),
        "swaymsg": shutil.which("swaymsg"),
        "grim": shutil.which("grim"),
        "wf-recorder": shutil.which("wf-recorder"),
        "wayvnc": shutil.which("wayvnc"),
        "wlr-inputd": wlr_inputd_bin,
        "chrome": chrome_bin,
        "wine64": wine_bin,
        "wl-copy": shutil.which("wl-copy"),
        "wl-paste": shutil.which("wl-paste"),
        "wtype": shutil.which("wtype"),
        "dbus-daemon": shutil.which("dbus-daemon"),
        "at-spi-bus-launcher": atspi_bin,
        "podman": shutil.which("podman"),
        "docker": shutil.which("docker"),
    }

    py_modules = {
        mod: importlib.util.find_spec(mod) is not None
        for mod in ("fastapi", "uvicorn", "httpx", "websockets", "PIL", "rapidocr_onnxruntime")
    }

    shm_bytes = 0
    shm_ok = False
    if Path("/dev/shm").exists():
        try:
            st = os.statvfs("/dev/shm")
            shm_bytes = st.f_frsize * st.f_blocks
            shm_ok = shm_bytes >= int(1.85 * (1024**3))
        except OSError:
            pass

    max_userns = None
    apparmor_restrict = None
    try:
        if Path("/proc/sys/user/max_user_namespaces").is_file():
            max_userns = int(Path("/proc/sys/user/max_user_namespaces").read_text().strip())
    except Exception:
        pass
    try:
        if Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").is_file():
            apparmor_restrict = int(
                Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").read_text().strip()
            )
    except Exception:
        pass
    userns_ok = (max_userns is None or max_userns > 0) and (apparmor_restrict in (None, 0))

    gpu_nodes = {
        "intel_renderD128": Path("/dev/dri/renderD128").exists(),
        "nvidia_renderD129": Path("/dev/dri/renderD129").exists(),
        "nvidia_cdi_yaml": Path("/etc/cdi/nvidia.yaml").exists() or Path("/var/run/cdi/nvidia.yaml").exists(),
        "wsl2_dxg": Path("/dev/dxg").exists(),
    }

    rfb_js = Path(__file__).resolve().parent / "static" / "vendor" / "novnc" / "core" / "rfb.js"

    compose_drv = ComposeDriver(cfg)
    deploy_files = {
        name: (cfg.project_root / "deploy" / name).is_file()
        for name in (
            "ghostdesk.container",
            "chrome-seccomp.json",
            "compose.yaml",
            "compose.restore.yaml",
            "compose.intel.yaml",
            "compose.nvidia.yaml",
            "compose.wsl2.yaml",
        )
    }
    compose_validation = (
        compose_drv.validate_compose(env_name=env_name)
        if deploy_files["compose.yaml"] and _detect_compose_engine() is not None
        else {"ok": deploy_files["compose.yaml"], "skipped_engine_exec": True}
    )

    return {
        "ok": bool(py_modules["fastapi"] and py_modules["httpx"] and rfb_js.is_file()),
        "selected_driver": resolved_driver.driver_name,
        "inside_container": _is_inside_container(),
        "gpu_mode": cfg.gpu_mode,
        "shm": {
            "bytes": shm_bytes,
            "gib": round(shm_bytes / (1024**3), 2),
            "meets_2g_requirement": shm_ok,
        },
        "userns_sandbox": {
            "ok": userns_ok,
            "max_user_namespaces": max_userns,
            "apparmor_restrict_unprivileged_userns": apparmor_restrict,
        },
        "gpu_nodes": gpu_nodes,
        "binaries": binaries,
        "python_modules": py_modules,
        "novnc_rfb_present": rfb_js.is_file(),
        "deploy_files": deploy_files,
        "compose_validation": compose_validation,
        "runtime_status": resolved_driver.status(env_name=env_name),
    }
