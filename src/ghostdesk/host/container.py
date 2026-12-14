"""RuntimeDriver hierarchy (`PodmanQuadletDriver`, `ComposeDriver`, `LocalProcessDriver`) & `doctor`."""

from __future__ import annotations

from abc import ABC, abstractmethod
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
from typing import Any

import httpx

from .config import GhostDeskConfig, SandboxEnvConfig
from .profiles import ProfileManager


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
        pm = ProfileManager(self.cfg)
        meta = pm.ensure_profile(
            env.profile,
            proxy=env.proxy,
            tz=env.tz,
            lang=env.lang,
            resolution=env.resolution,
        )
        profile_host_dir = pm.profile_path(env.profile)
        ws_dir = env.workspace_dir or self.cfg.workspace_dir
        assert ws_dir is not None
        ws_dir.mkdir(parents=True, exist_ok=True)
        (ws_dir / "uploads").mkdir(parents=True, exist_ok=True)
        (ws_dir / "downloads").mkdir(parents=True, exist_ok=True)

        seccomp_path = self.cfg.project_root / "deploy" / "chrome-seccomp.json"
        gpu_env = build_gpu_env(env.gpu_mode)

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
            "LANG": meta["lang"],
            "TZ": meta["tz"],
            "GHOSTDESK_ACCEPT_LANGUAGE": meta["accept_language"],
            "GHOSTDESK_RESOLUTION": meta["resolution"],
            "GHOSTDESK_PROFILE": env.profile,
            "GHOSTDESK_PROFILE_DIR": f"/profiles/{env.profile}",
            "GHOSTDESK_DAEMON_HOST": "0.0.0.0",
            "GHOSTDESK_DAEMON_PORT": "44780",
            "GHOSTDESK_VNC_HOST": "0.0.0.0",
            "GHOSTDESK_VNC_PORT": "5900",
            "GHOSTDESK_DAEMON_TOKEN": env.daemon_token,
            # Optional wf-recorder 60s failure-replay ring buffer (PLAN 6.3); costs ~0.5 CPU core
            # while idle on headless sway, so it follows the host env and can be disabled.
            "GHOSTDESK_RING_RECORDER": os.environ.get("GHOSTDESK_RING_RECORDER", "1"),
            **gpu_env,
        }
        if meta.get("proxy"):
            env_vars["GHOSTDESK_PROXY"] = str(meta["proxy"])

        for k, v in env_vars.items():
            lines.append(f"Environment={k}={v}")

        lines.extend(
            [
                # Rootless Podman maps host UID 1000 to container root by default, so the
                # in-container `desktop` user (UID 1000) cannot write the host-mounted
                # /workspace and /profiles volumes. keep-id preserves 1:1 UID mapping.
                "PodmanArgs=--cpus=4 --memory=6g --userns=keep-id",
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
        ProfileManager(self.cfg).clean_singleton_locks(env.profile, terminate_active=False)
        if env.gpu_mode == "nvidia":
            self.apply_nvidia_cdi_fix()

        qpath = self.quadlet_path(env_name)
        qpath.parent.mkdir(parents=True, exist_ok=True)
        qpath.write_text(self.render_quadlet(env_name), encoding="utf-8")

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
        return files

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
        pm = ProfileManager(self.cfg)
        meta = pm.ensure_profile(
            env.profile,
            proxy=env.proxy,
            tz=env.tz,
            lang=env.lang,
            resolution=env.resolution,
        )
        ws_dir = env.workspace_dir or self.cfg.workspace_dir
        assert ws_dir is not None
        assert self.cfg.profiles_dir is not None

        cmd = [*self._engine_cmd(), "-p", f"ghostdesk-{env.name}"]
        for fpath in self.compose_files(mode):
            cmd.extend(["-f", str(fpath)])
        cmd.extend(subcommand)

        compose_env = {
            **os.environ,
            "GHOSTDESK_ENV": env.name,
            "GHOSTDESK_CONTAINER_NAME": f"ghostdesk-{env.name}",
            "GHOSTDESK_IMAGE": self.cfg.image_name,
            "GHOSTDESK_WORKSPACE_DIR": str(ws_dir),
            "GHOSTDESK_PROFILES_DIR": str(self.cfg.profiles_dir),
            "GHOSTDESK_PROFILE": env.profile,
            "GHOSTDESK_PROFILE_HOST_DIR": str(pm.profile_path(env.profile)),
            "GHOSTDESK_DAEMON_PORT": str(env.daemon_port),
            "GHOSTDESK_HOST_DAEMON_PORT": str(env.daemon_port),
            "GHOSTDESK_VNC_PORT": str(env.vnc_port),
            "GHOSTDESK_HOST_VNC_PORT": str(env.vnc_port),
            "GHOSTDESK_DAEMON_TOKEN": env.daemon_token,
            "GHOSTDESK_RESOLUTION": meta["resolution"],
            "GHOSTDESK_ACCEPT_LANGUAGE": meta["accept_language"],
            "GHOSTDESK_LANG": meta["lang"],
            "GHOSTDESK_TZ": meta["tz"],
            "LANG": meta["lang"],
            "TZ": meta["tz"],
            **build_gpu_env(mode),
        }
        return cmd, compose_env

    def validate_compose(
        self,
        env_name: str = "default",
        gpu_mode: str | None = None,
    ) -> dict[str, Any]:
        files = self.compose_files(gpu_mode)
        missing = [str(f) for f in files if not f.is_file()]
        cmd, cenv = self.render_compose_command(["config", "-q"], env_name=env_name, gpu_mode=gpu_mode)
        if missing:
            return {"ok": False, "missing_files": missing, "command": cmd}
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
        cmd, cenv = self.render_compose_command(["down"], env_name=env_name)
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


# ---------------------------------------------------------------------------
# 3. LocalProcessDriver (Direct Headless Desktop Tree Inside VM/Sandbox)
# ---------------------------------------------------------------------------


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
        existing_health = _probe_daemon_health(env)
        if existing_health is not None:
            return {
                "ok": True,
                "driver": self.driver_name,
                "already_running": True,
                "daemon_health": existing_health,
            }

        pm = ProfileManager(self.cfg)
        meta = pm.ensure_profile(
            env.profile,
            proxy=env.proxy,
            tz=env.tz,
            lang=env.lang,
            resolution=env.resolution,
        )
        pm.clean_singleton_locks(env.profile, terminate_active=False)

        xdg_dir = self.runtime_dir(env_name)
        log_dir = xdg_dir / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)

        effective_gpu = env.gpu_mode
        if effective_gpu == "intel" and not Path("/dev/dri/renderD128").exists():
            effective_gpu = "cpu"
        elif effective_gpu == "nvidia" and not Path("/dev/dri/renderD129").exists():
            effective_gpu = "cpu"
        elif effective_gpu == "wsl2" and not Path("/dev/dxg").exists():
            effective_gpu = "cpu"

        ws_dir = env.workspace_dir or self.cfg.workspace_dir
        assert ws_dir is not None
        ws_dir.mkdir(parents=True, exist_ok=True)
        (ws_dir / "uploads").mkdir(parents=True, exist_ok=True)
        (ws_dir / "downloads").mkdir(parents=True, exist_ok=True)
        (ws_dir / "traces").mkdir(parents=True, exist_ok=True)

        wlr_sock = xdg_dir / "wlr-inputd.sock"
        proc_env: dict[str, str] = {
            **os.environ,
            "XDG_RUNTIME_DIR": str(xdg_dir),
            "XDG_SESSION_TYPE": "wayland",
            "XDG_CURRENT_DESKTOP": "sway",
            "MOZ_ENABLE_WAYLAND": "1",
            "LANG": meta["lang"],
            "TZ": meta["tz"],
            "GTK_MODULES": "gail:atk-bridge",
            "QT_ACCESSIBILITY": "1",
            "QT_LINUX_ACCESSIBILITY_ALWAYS_ON": "1",
            "ACCESSIBILITY_ENABLED": "1",
            "GHOSTDESK_WORKSPACE_DIR": str(ws_dir),
            "GHOSTDESK_PROFILES_DIR": str(self.cfg.profiles_dir),
            "GHOSTDESK_PROFILE": env.profile,
            "GHOSTDESK_PROFILE_DIR": str(pm.profile_path(env.profile)),
            "GHOSTDESK_DAEMON_HOST": env.daemon_host,
            "GHOSTDESK_DAEMON_PORT": str(env.daemon_port),
            "GHOSTDESK_DAEMON_TOKEN": env.daemon_token,
            "GHOSTDESK_VNC_HOST": env.vnc_host,
            "GHOSTDESK_VNC_PORT": str(env.vnc_port),
            "GHOSTDESK_WAYVNC_HOST": env.vnc_host,
            "GHOSTDESK_WAYVNC_PORT": str(env.vnc_port),
            "GHOSTDESK_RESOLUTION": meta["resolution"],
            "GHOSTDESK_ACCEPT_LANGUAGE": meta["accept_language"],
            "GHOSTDESK_INPUTD_SOCK": str(wlr_sock),
            "GHOSTDESK_INPUTD_SOCKET": str(wlr_sock),
            **build_gpu_env(effective_gpu),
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
        if shutil.which("sway"):
            for old_sock in [*xdg_dir.glob("wayland-*"), *xdg_dir.glob("sway-ipc.*.sock")]:
                old_sock.unlink(missing_ok=True)
            sway_conf = xdg_dir / "sway.conf"
            sway_conf.write_text(self._render_sway_conf(meta["resolution"]), encoding="utf-8")
            started.append(
                self._spawn(
                    "sway",
                    ["sway", "-c", str(sway_conf)],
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
                proc_env["WAYLAND_DISPLAY"] = wayland_sock
            if sway_sock:
                proc_env["SWAYSOCK"] = sway_sock
                # Resolve exact XWayland DISPLAY socket owned by this Sway PID
                try:
                    from ..sandbox.desktop.sway import SWAY_SOCK_PID_RE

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

        return {
            "ok": True,
            "driver": self.driver_name,
            "gpu_mode": effective_gpu,
            "xdg_runtime_dir": str(xdg_dir),
            "wayland_display": proc_env.get("WAYLAND_DISPLAY", ""),
            "processes": started,
            "daemon_module_present": daemon_spec is not None,
            "daemon_health": health,
        }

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
                                p_obj.wait(timeout=4.0)
                            except Exception:
                                pass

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
                    else:
                        try:
                            os.kill(pid, 0)
                            any_alive = True
                        except OSError:
                            pass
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

        env = self.cfg.ensure_env(env_name)
        ProfileManager(self.cfg).clean_singleton_locks(env.profile, terminate_active=True)
        return {"ok": True, "driver": self.driver_name, "stopped_pids": stopped}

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
