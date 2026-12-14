"""Host Control Plane configuration (dataclass + TOML + environment overrides)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
import os
from pathlib import Path
import re
import secrets
import socket
import tomllib
from typing import Any

VALID_GPU_MODES = ("intel", "nvidia", "wsl2", "cpu")
VALID_RUNTIME_DRIVERS = ("auto", "podman_quadlet", "compose", "local")
ENV_NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")


def _parse_bool(val: Any, default: bool = False) -> bool:
    if isinstance(val, bool):
        return val
    if val is None:
        return default
    s = str(val).strip().lower()
    if s in ("1", "true", "yes", "on"):
        return True
    if s in ("0", "false", "no", "off"):
        return False
    return default


def _parse_int_list(val: Any) -> list[int]:
    if isinstance(val, list):
        out: list[int] = []
        for item in val:
            try:
                out.append(int(item))
            except (TypeError, ValueError):
                continue
        return out
    if isinstance(val, str) and val.strip():
        out = []
        for part in val.split(","):
            part = part.strip()
            if part:
                try:
                    out.append(int(part))
                except ValueError:
                    continue
        return out
    return []


def _default_project_root() -> Path:
    candidate = Path(__file__).resolve().parents[3]
    if (candidate / "pyproject.toml").exists() or (candidate / "PLAN.md").exists():
        return candidate
    return Path.cwd()


@dataclass
class SandboxEnvConfig:
    """Per-environment sandbox configuration bound to OAuth 2.1 MCP clients."""

    name: str = "default"
    enabled: bool = True
    profile: str = "default"
    workspace_dir: Path | None = None
    daemon_host: str = "127.0.0.1"
    daemon_port: int = 44780
    daemon_token: str = ""
    vnc_host: str = "127.0.0.1"
    vnc_port: int = 5900
    gpu_mode: str = "intel"
    resolution: str = "1920x1080"
    lang: str = "zh_CN.UTF-8"
    tz: str = "Asia/Shanghai"
    proxy: str | None = None

    @property
    def daemon_base_url(self) -> str:
        return f"http://{self.daemon_host}:{self.daemon_port}"

    @property
    def daemon_ws_url(self) -> str:
        return f"ws://{self.daemon_host}:{self.daemon_port}"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        if self.workspace_dir is not None:
            d["workspace_dir"] = str(self.workspace_dir)
        return d


@dataclass
class GhostDeskConfig:
    """Global Host Control Plane, OAuth 2.1 Gateway, and Sandbox Runtime configuration."""

    state_dir: Path = field(
        default_factory=lambda: Path(
            os.environ.get("GHOSTDESK_STATE_DIR", "~/.local/share/ghostdesk")
        ).expanduser()
    )
    workspace_dir: Path | None = None
    profiles_dir: Path | None = None

    gateway_host: str = "127.0.0.1"
    gateway_port: int = 18080

    daemon_host: str = "127.0.0.1"
    daemon_port: int = 44780
    daemon_token: str = ""

    vnc_host: str = "127.0.0.1"
    vnc_port: int = 5900

    gpu_mode: str = "intel"
    runtime_driver: str = "auto"

    resolution: str = "1920x1080"
    lang: str = "zh_CN.UTF-8"
    tz: str = "Asia/Shanghai"

    reviewer_enabled: bool = True
    reviewer_llm_base_url: str = ""
    reviewer_llm_api_key: str = ""
    reviewer_llm_model: str = "gpt-4o-mini"
    reviewer_llm_timeout_sec: float = 15.0

    block_private_networks: bool = True
    allow_localhost_fixtures: bool = False
    allowed_localhost_ports: list[int] = field(default_factory=list)

    default_env: str = "default"
    default_profile: str = "default"
    image_name: str = "localhost/ghostdesk-sandbox:latest"
    project_root: Path = field(default_factory=_default_project_root)

    envs: dict[str, SandboxEnvConfig] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.state_dir = Path(self.state_dir).expanduser().resolve()
        if self.workspace_dir is None:
            self.workspace_dir = self.state_dir / "workspace"
        else:
            self.workspace_dir = Path(self.workspace_dir).expanduser().resolve()

        if self.profiles_dir is None:
            self.profiles_dir = self.state_dir / "profiles"
        else:
            self.profiles_dir = Path(self.profiles_dir).expanduser().resolve()

        self.project_root = Path(self.project_root).expanduser().resolve()

        self.gpu_mode = str(self.gpu_mode or "intel").strip().lower()
        if self.gpu_mode not in VALID_GPU_MODES:
            raise ValueError(f"Invalid gpu_mode={self.gpu_mode!r}; expected one of {VALID_GPU_MODES}")

        self.runtime_driver = str(self.runtime_driver or "auto").strip().lower()
        if self.runtime_driver not in VALID_RUNTIME_DRIVERS:
            raise ValueError(
                f"Invalid runtime_driver={self.runtime_driver!r}; expected one of {VALID_RUNTIME_DRIVERS}"
            )

        self.gateway_port = int(self.gateway_port)
        self.daemon_port = int(self.daemon_port)
        self.vnc_port = int(self.vnc_port)

        if not self.daemon_token:
            self.daemon_token = self._load_or_create_daemon_token()

        if self.default_env not in self.envs:
            self.envs[self.default_env] = SandboxEnvConfig(
                name=self.default_env,
                enabled=True,
                profile=self.default_profile,
                workspace_dir=self.workspace_dir,
                daemon_host=self.daemon_host,
                daemon_port=self.daemon_port,
                daemon_token=self.daemon_token,
                vnc_host=self.vnc_host,
                vnc_port=self.vnc_port,
                gpu_mode=self.gpu_mode,
                resolution=self.resolution,
                lang=self.lang,
                tz=self.tz,
            )

    def _load_or_create_daemon_token(self) -> str:
        env_tok = os.environ.get("GHOSTDESK_DAEMON_TOKEN", "").strip()
        if env_tok:
            return env_tok
        token_path = self.state_dir / "daemon.token"
        try:
            if token_path.is_file():
                existing = token_path.read_text(encoding="utf-8").strip()
                if existing:
                    return existing
            self.state_dir.mkdir(parents=True, exist_ok=True)
            generated = secrets.token_urlsafe(32)
            token_path.write_text(generated + "\n", encoding="utf-8")
            try:
                token_path.chmod(0o600)
            except OSError:
                pass
            return generated
        except OSError:
            return secrets.token_urlsafe(32)

    def ensure_dirs(self) -> None:
        """Ensure state, workspace (uploads/downloads/traces), and profiles directories exist."""
        assert self.workspace_dir is not None
        assert self.profiles_dir is not None
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.workspace_dir.mkdir(parents=True, exist_ok=True)
        (self.workspace_dir / "uploads").mkdir(parents=True, exist_ok=True)
        (self.workspace_dir / "downloads").mkdir(parents=True, exist_ok=True)
        (self.workspace_dir / "traces").mkdir(parents=True, exist_ok=True)
        self.profiles_dir.mkdir(parents=True, exist_ok=True)

    @property
    def oauth_db_path(self) -> Path:
        return self.state_dir / "oauth.db"

    @property
    def uploads_dir(self) -> Path:
        assert self.workspace_dir is not None
        return self.workspace_dir / "uploads"

    @property
    def downloads_dir(self) -> Path:
        assert self.workspace_dir is not None
        return self.workspace_dir / "downloads"

    def get_env(self, env_name: str | None = None) -> SandboxEnvConfig | None:
        target = env_name or self.default_env
        env = self.envs.get(target)
        if env is not None:
            if env.workspace_dir is None:
                env.workspace_dir = (
                    self.workspace_dir
                    if target == self.default_env
                    else (self.state_dir / "envs" / target / "workspace")
                )
            if not env.daemon_token:
                env.daemon_token = self.daemon_token
            return env
        # Auto-materialize named environment if single-host setup uses custom env label
        if target == "default":
            env = SandboxEnvConfig(
                name="default",
                enabled=True,
                profile=self.default_profile,
                workspace_dir=self.workspace_dir,
                daemon_host=self.daemon_host,
                daemon_port=self.daemon_port,
                daemon_token=self.daemon_token,
                vnc_host=self.vnc_host,
                vnc_port=self.vnc_port,
                gpu_mode=self.gpu_mode,
                resolution=self.resolution,
                lang=self.lang,
                tz=self.tz,
            )
            self.envs["default"] = env
            return env
        return None

    def ensure_env(self, env_name: str) -> SandboxEnvConfig:
        existing = self.get_env(env_name)
        if existing is not None:
            return existing
        ws = (
            self.workspace_dir
            if env_name == self.default_env
            else (self.state_dir / "envs" / env_name / "workspace")
        )
        env = SandboxEnvConfig(
            name=env_name,
            enabled=True,
            profile=env_name,
            workspace_dir=ws,
            daemon_host=self.daemon_host,
            daemon_port=self.daemon_port,
            daemon_token=self.daemon_token,
            vnc_host=self.vnc_host,
            vnc_port=self.vnc_port,
            gpu_mode=self.gpu_mode,
            resolution=self.resolution,
            lang=self.lang,
            tz=self.tz,
        )
        self.envs[env_name] = env
        return env

    # ------------------------------------------------------------------
    # Environment lifecycle (MCP `env_create` / `env_list` / `env_select`)
    # ------------------------------------------------------------------

    def _port_free(self, port: int) -> bool:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                return False
        return True

    def allocate_ports(self) -> tuple[int, int]:
        """Pick a host-reachable `(daemon_port, vnc_port)` pair unused by config and kernel."""
        used: set[int] = set()
        for env in self.envs.values():
            used.update({int(env.daemon_port), int(env.vnc_port)})
        for step in range(0, 200):
            daemon_port = self.daemon_port + step * 10
            vnc_port = self.vnc_port + step * 10
            if daemon_port in used or vnc_port in used:
                continue
            if self._port_free(daemon_port) and self._port_free(vnc_port):
                return daemon_port, vnc_port
        raise RuntimeError("Unable to allocate free daemon/VNC port pair for new environment")

    def create_env(
        self,
        name: str,
        *,
        profile: str | None = None,
        gpu_mode: str | None = None,
        resolution: str | None = None,
        lang: str | None = None,
        tz: str | None = None,
        proxy: str | None = None,
        daemon_port: int | None = None,
        vnc_port: int | None = None,
    ) -> tuple[SandboxEnvConfig, bool]:
        """Create and persist a new sandbox environment. Returns `(env, created)`."""
        if not ENV_NAME_RE.fullmatch(name):
            raise ValueError(
                f"Invalid environment name {name!r}: use 1-32 chars of [a-z0-9][a-z0-9_-]*"
            )
        existing = self.get_env(name)
        if existing is not None:
            return existing, False

        if gpu_mode is not None:
            gpu_mode = str(gpu_mode).strip().lower()
            if gpu_mode not in VALID_GPU_MODES:
                raise ValueError(f"Invalid gpu_mode={gpu_mode!r}; expected one of {VALID_GPU_MODES}")

        if daemon_port is None or vnc_port is None:
            auto_daemon, auto_vnc = self.allocate_ports()
            daemon_port = daemon_port or auto_daemon
            vnc_port = vnc_port or auto_vnc
        for port in (int(daemon_port), int(vnc_port)):
            if not (1024 <= port <= 65535):
                raise ValueError(f"Port {port} out of range")
            if not self._port_free(port):
                raise ValueError(f"Port {port} is already in use on the host")

        env = SandboxEnvConfig(
            name=name,
            enabled=True,
            profile=profile or name,
            workspace_dir=self.state_dir / "envs" / name / "workspace",
            daemon_host=self.daemon_host,
            daemon_port=int(daemon_port),
            daemon_token=self.daemon_token,
            vnc_host=self.vnc_host,
            vnc_port=int(vnc_port),
            gpu_mode=gpu_mode or self.gpu_mode,
            resolution=resolution or self.resolution,
            lang=lang or self.lang,
            tz=tz or self.tz,
            proxy=proxy,
        )
        env.workspace_dir.mkdir(parents=True, exist_ok=True)
        for sub in ("uploads", "downloads", "traces"):
            (env.workspace_dir / sub).mkdir(parents=True, exist_ok=True)
        if self.profiles_dir is not None:
            (self.profiles_dir / env.profile).mkdir(parents=True, exist_ok=True)
        self.envs[name] = env
        self.save()
        return env, True

    def save(self, config_path: Path | None = None) -> Path:
        """Persist environment definitions to `state_dir/config.toml` (no secrets)."""
        target = Path(config_path or os.environ.get("GHOSTDESK_CONFIG") or (self.state_dir / "config.toml"))
        target.parent.mkdir(parents=True, exist_ok=True)

        def _q(value: Any) -> str:
            return json.dumps(str(value), ensure_ascii=False)

        lines: list[str] = [
            "# Generated by GhostDesk (environment definitions; daemon token lives in daemon.token)",
            f"default_env = {_q(self.default_env)}",
            f"default_profile = {_q(self.default_profile)}",
            f"gpu_mode = {_q(self.gpu_mode)}",
            f"resolution = {_q(self.resolution)}",
            f"lang = {_q(self.lang)}",
            f"tz = {_q(self.tz)}",
            f"gateway_host = {_q(self.gateway_host)}",
            f"gateway_port = {int(self.gateway_port)}",
            "",
        ]
        for env in self.envs.values():
            lines.append(f"[envs.{env.name}]")
            lines.append(f"enabled = {'true' if env.enabled else 'false'}")
            lines.append(f"profile = {_q(env.profile)}")
            lines.append(f"daemon_host = {_q(env.daemon_host)}")
            lines.append(f"daemon_port = {int(env.daemon_port)}")
            lines.append(f"vnc_host = {_q(env.vnc_host)}")
            lines.append(f"vnc_port = {int(env.vnc_port)}")
            lines.append(f"gpu_mode = {_q(env.gpu_mode)}")
            lines.append(f"resolution = {_q(env.resolution)}")
            lines.append(f"lang = {_q(env.lang)}")
            lines.append(f"tz = {_q(env.tz)}")
            if env.proxy:
                lines.append(f"proxy = {_q(env.proxy)}")
            lines.append("")
        target.write_text("\n".join(lines), encoding="utf-8")
        return target

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> GhostDeskConfig:
        data = dict(raw)
        raw_envs = data.pop("envs", {}) or {}
        if "state_dir" in data and data["state_dir"] is not None:
            data["state_dir"] = Path(str(data["state_dir"])).expanduser()
        for key in ("workspace_dir", "profiles_dir", "project_root"):
            if key in data and data[key] is not None:
                data[key] = Path(str(data[key])).expanduser()
        if "allowed_localhost_ports" in data:
            data["allowed_localhost_ports"] = _parse_int_list(data["allowed_localhost_ports"])

        cfg = cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})
        for env_name, env_dict in raw_envs.items():
            if not isinstance(env_dict, dict):
                continue
            ed = dict(env_dict)
            ed["name"] = env_name
            if ed.get("workspace_dir"):
                ed["workspace_dir"] = Path(str(ed["workspace_dir"])).expanduser().resolve()
            else:
                ed["workspace_dir"] = (
                    cfg.workspace_dir
                    if env_name == cfg.default_env
                    else (cfg.state_dir / "envs" / env_name / "workspace")
                )
            ed.setdefault("daemon_host", cfg.daemon_host)
            ed.setdefault("daemon_port", cfg.daemon_port)
            ed.setdefault("daemon_token", cfg.daemon_token)
            ed.setdefault("vnc_host", cfg.vnc_host)
            ed.setdefault("vnc_port", cfg.vnc_port)
            ed.setdefault("gpu_mode", cfg.gpu_mode)
            ed.setdefault("resolution", cfg.resolution)
            ed.setdefault("lang", cfg.lang)
            ed.setdefault("tz", cfg.tz)
            cfg.envs[env_name] = SandboxEnvConfig(
                **{k: v for k, v in ed.items() if k in SandboxEnvConfig.__dataclass_fields__}
            )
        return cfg


def load_config(config_path: str | Path | None = None) -> GhostDeskConfig:
    """Load GhostDeskConfig from optional TOML file and environment variable overrides."""
    state_dir = Path(
        os.environ.get("GHOSTDESK_STATE_DIR", "~/.local/share/ghostdesk")
    ).expanduser()

    toml_data: dict[str, Any] = {}
    candidate_path: Path | None = None
    if config_path is not None:
        candidate_path = Path(config_path).expanduser()
    elif os.environ.get("GHOSTDESK_CONFIG"):
        candidate_path = Path(os.environ["GHOSTDESK_CONFIG"]).expanduser()
    elif (state_dir / "config.toml").is_file():
        candidate_path = state_dir / "config.toml"

    if candidate_path is not None and candidate_path.is_file():
        with candidate_path.open("rb") as fp:
            toml_data = tomllib.load(fp)

    merged: dict[str, Any] = dict(toml_data)
    if "GHOSTDESK_STATE_DIR" in os.environ:
        merged["state_dir"] = os.environ["GHOSTDESK_STATE_DIR"]
    if "GHOSTDESK_WORKSPACE_DIR" in os.environ:
        merged["workspace_dir"] = os.environ["GHOSTDESK_WORKSPACE_DIR"]
    if "GHOSTDESK_PROFILES_DIR" in os.environ:
        merged["profiles_dir"] = os.environ["GHOSTDESK_PROFILES_DIR"]
    if "GHOSTDESK_PROJECT_ROOT" in os.environ:
        merged["project_root"] = os.environ["GHOSTDESK_PROJECT_ROOT"]
    if "GHOSTDESK_IMAGE" in os.environ:
        merged["image_name"] = os.environ["GHOSTDESK_IMAGE"]

    str_env_map = {
        "GHOSTDESK_GATEWAY_HOST": "gateway_host",
        "GHOSTDESK_DAEMON_HOST": "daemon_host",
        "GHOSTDESK_DAEMON_TOKEN": "daemon_token",
        "GHOSTDESK_VNC_HOST": "vnc_host",
        "GHOSTDESK_RUNTIME_DRIVER": "runtime_driver",
        "GHOSTDESK_RESOLUTION": "resolution",
        "GHOSTDESK_LANG": "lang",
        "GHOSTDESK_TZ": "tz",
        "GHOSTDESK_REVIEWER_LLM_BASE_URL": "reviewer_llm_base_url",
        "GHOSTDESK_REVIEWER_LLM_API_KEY": "reviewer_llm_api_key",
        "GHOSTDESK_REVIEWER_LLM_MODEL": "reviewer_llm_model",
    }
    for env_key, attr in str_env_map.items():
        if env_key in os.environ and os.environ[env_key].strip():
            merged[attr] = os.environ[env_key].strip()

    gpu_env = os.environ.get("GHOSTDESK_GPU_MODE") or os.environ.get("GPU_MODE")
    if gpu_env and gpu_env.strip():
        merged["gpu_mode"] = gpu_env.strip().lower()

    int_env_map = {
        "GHOSTDESK_GATEWAY_PORT": "gateway_port",
        "GHOSTDESK_DAEMON_PORT": "daemon_port",
        "GHOSTDESK_VNC_PORT": "vnc_port",
    }
    for env_key, attr in int_env_map.items():
        if env_key in os.environ and os.environ[env_key].strip():
            merged[attr] = int(os.environ[env_key].strip())

    bool_env_map = {
        "GHOSTDESK_REVIEWER_ENABLED": "reviewer_enabled",
        "GHOSTDESK_BLOCK_PRIVATE_NETWORKS": "block_private_networks",
        "GHOSTDESK_ALLOW_LOCALHOST_FIXTURES": "allow_localhost_fixtures",
    }
    for env_key, attr in bool_env_map.items():
        if env_key in os.environ:
            merged[attr] = _parse_bool(os.environ[env_key], True)

    if "GHOSTDESK_ALLOWED_LOCALHOST_PORTS" in os.environ:
        merged["allowed_localhost_ports"] = _parse_int_list(
            os.environ["GHOSTDESK_ALLOWED_LOCALHOST_PORTS"]
        )

    return GhostDeskConfig.from_dict(merged)
