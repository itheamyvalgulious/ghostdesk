"""Host Control Plane configuration (dataclass + TOML + environment overrides)."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import socket
import threading
import tomllib
from typing import Any

VALID_GPU_MODES = ("intel", "nvidia", "hybrid", "wsl2", "cpu")
VALID_RUNTIME_DRIVERS = ("auto", "podman_quadlet", "compose", "local")
VALID_ENV_BACKENDS = ("sandbox", "host_x11", "host_wayland")
HOST_ENV_BACKENDS = ("host_x11", "host_wayland")
VALID_VNC_BACKENDS = ("", "auto", "x11vnc", "x0vncserver", "wayvnc", "custom")
# Intranet penetration transport (`ghostdesk tunnel`); "" means no tunnel.
# "cloudflare" is a named tunnel behind a DNS hostname the operator owns;
# "cloudflare-quick" is the throwaway `*.trycloudflare.com` URL whose random
# hostname changes whenever the service restarts.
VALID_TUNNEL_MODES = ("", "tailscale", "cloudflare", "cloudflare-quick")
# cloudflared transport to the Cloudflare edge; "" leaves the binary default
# (cloudflared picks QUIC, then falls back to HTTP/2 on its own).
VALID_TUNNEL_CF_PROTOCOLS = ("", "auto", "http2", "quic")
ENV_NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")


def _pick_default_env(envs: dict[str, Any], preferred: str = "") -> str:
    """Pick a valid `default_env` name without hardcoding `desktop10`.

    Prefers `preferred` when it exists, then any host desktop env
    (`host_x11` / `host_wayland`), else the first registered env.
    """
    pref = str(preferred or "").strip()
    if pref and pref in envs:
        return pref
    for name, env in envs.items():
        if str(getattr(env, "backend", "sandbox") or "sandbox") in HOST_ENV_BACKENDS:
            return name
    return next(iter(envs), "")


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
    env_root = os.environ.get("GHOSTDESK_PROJECT_ROOT", "").strip()
    if env_root:
        return Path(env_root).expanduser().resolve()
    candidate = Path(__file__).resolve().parents[3]
    if (candidate / "pyproject.toml").exists() or (candidate / "plan.md").exists():
        return candidate
    return Path.cwd()


def resolve_config_path(config_path: str | Path | None = None) -> Path:
    """Resolve the canonical GhostDesk config file path.

    Precedence:
    1. explicit `--config` argument
    2. `GHOSTDESK_CONFIG` environment variable
    3. `<project_root>/ghostdesk.toml` when it exists
    4. legacy `<state_dir>/config.toml` when it exists
    5. default save target `<project_root>/ghostdesk.toml`
    """
    explicit = str(config_path or "").strip()
    if explicit:
        return Path(explicit).expanduser()
    env_cfg = os.environ.get("GHOSTDESK_CONFIG", "").strip()
    if env_cfg:
        return Path(env_cfg).expanduser()
    project_root = _default_project_root()
    root_toml = project_root / "ghostdesk.toml"
    if root_toml.is_file():
        return root_toml
    legacy = _default_state_dir() / "config.toml"
    if legacy.is_file():
        return legacy
    return root_toml


def _is_root() -> bool:
    """True when running as root (i.e. the usual `sudo ghostdesk ...` case)."""
    try:
        return os.geteuid() == 0
    except AttributeError:  # pragma: no cover - non-POSIX
        return False


def _sudo_invoking_user() -> str:
    """Name of the human behind `sudo`, or "" when not running under sudo.

    `sudo` without `-E` resets `HOME` to `/root`, so every `~`-relative state
    path would resolve into root's own tree and never see the operator's
    config. Only trusted when we are actually root and `SUDO_USER` names a
    real non-root account.
    """
    if not _is_root():
        return ""
    name = os.environ.get("SUDO_USER", "").strip()
    return "" if not name or name == "root" else name


def _default_state_dir() -> Path:
    """Default state directory, `~/.local/share/ghostdesk` of the real user.

    `GHOSTDESK_STATE_DIR` always wins. Under `sudo` (euid 0 with `SUDO_USER`)
    the invoking user's home is used instead of root's, otherwise
    `sudo ghostdesk ...` would read/write `/root/.local/share/ghostdesk`.
    """
    env_dir = os.environ.get("GHOSTDESK_STATE_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser()
    sudo_user = _sudo_invoking_user()
    if sudo_user:
        try:
            home = pwd.getpwnam(sudo_user).pw_dir
        except KeyError:
            home = ""
        if home:
            return Path(home) / ".local/share/ghostdesk"
    return Path("~/.local/share/ghostdesk").expanduser()


def _state_file_owner(target: Path) -> tuple[int, int] | None:
    """`(uid, gid)` a state file written as root must end up owned by.

    Prefers the file's current owner (a pre-existing user-owned config must
    not turn `root:root` just because `sudo ghostdesk ...` rewrote it). For a
    brand-new/root-owned file it falls back to the `SUDO_USER` account, but
    only inside that user's home: a system-wide path such as
    `/etc/ghostdesk/config.toml` must stay root-owned. Returns None when not
    root / nothing to preserve.
    """
    if not _is_root():
        return None
    try:
        st = target.stat()
    except OSError:
        st = None
    else:
        if st.st_uid != 0:
            return (st.st_uid, st.st_gid)
    sudo_user = _sudo_invoking_user()
    if sudo_user:
        try:
            pw = pwd.getpwnam(sudo_user)
        except KeyError:
            return None
        try:
            home = Path(pw.pw_dir).resolve()
            in_home = Path(target).expanduser().resolve().is_relative_to(home)
        except (OSError, RuntimeError, ValueError):  # pragma: no cover - odd paths
            in_home = False
        return (pw.pw_uid, pw.pw_gid) if in_home else None
    return None


def _chown_posix(path: Path, owner: tuple[int, int] | None) -> bool:
    """Best-effort `chown(path, owner)`; never raises, False when skipped/failed."""
    if owner is None:
        return False
    try:
        os.chown(path, owner[0], owner[1])
        return True
    except (OSError, NotImplementedError, AttributeError):  # pragma: no cover
        return False


def _mkdir_owned(path: Path, owner: tuple[int, int] | None) -> None:
    """`mkdir(parents=True)` as root, handing every newly created dir to `owner`.

    A state dir created under `sudo` would otherwise leave root-owned
    directories in the operator's home, which their own later runs cannot
    write into. Only directories this call actually creates are chowned.
    """
    if path.is_dir():
        return
    missing: list[Path] = []
    probe = path
    while not probe.exists():
        missing.append(probe)
        parent = probe.parent
        if parent == probe:
            break
        probe = parent
    path.mkdir(parents=True, exist_ok=True)
    for created in reversed(missing):  # shallow -> deep
        _chown_posix(created, owner)


def _toml_value(value: Any) -> str:
    """Render a TOML scalar/array/inline-table value (used for preserved unknown keys)."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, Path):
        return json.dumps(str(value), ensure_ascii=False)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    if isinstance(value, dict):
        parts = []
        for k, v in value.items():
            key = str(k)
            if not re.fullmatch(r"[A-Za-z0-9_-]+", key):
                key = json.dumps(key, ensure_ascii=False)
            parts.append(f"{key} = {_toml_value(v)}")
        return "{" + ", ".join(parts) + "}"
    # tomllib may produce dates etc. for unknown keys; quote their ISO text.
    return json.dumps(str(value), ensure_ascii=False)


def _snapshot_config(cfg: "GhostDeskConfig") -> dict[str, Any]:
    """Field snapshot used as the reload baseline (last load/save state)."""
    snap: dict[str, Any] = {}
    for fname in type(cfg).__dataclass_fields__:
        if fname == "envs":
            snap[fname] = {name: env.to_dict() for name, env in cfg.envs.items()}
        else:
            val = getattr(cfg, fname)
            snap[fname] = list(val) if isinstance(val, list) else val
    return snap


_config_lock_tls = threading.local()


def _held_config_locks() -> dict[str, dict[str, Any]]:
    """Per-thread registry of held config locks, keyed by resolved lock path."""
    held = getattr(_config_lock_tls, "held", None)
    if held is None:
        held = {}
        _config_lock_tls.held = held
    return held


@contextmanager
def _config_file_lock(target: Path, *, exclusive: bool):
    """Cross-process advisory lock on `<config>.lock` (created 0600).

    `save()` holds it exclusively across its reload-merge + atomic write;
    `reload()` holds it shared while parsing/merging so a reader never
    observes a half-merged state. `flock` locks are per open-file
    description, so separate opens from threads/processes mutually exclude.

    The lock is reentrant per thread (R17): a thread that already holds
    the lock for a config file re-enters without opening a second fd
    (which would self-deadlock against its own exclusive lock). This
    is what lets callers wrap a whole reload -> mutate -> save sequence
    in one critical section (see `GhostDeskConfig.locked`) while the
    nested `reload()`/`save()` calls keep using this same helper.

    R20 shared->exclusive upgrade: the held shared lock is NEVER
    converted in place (`flock(LOCK_EX)` on an fd holding LOCK_SH):
    two processes/threads that both hold SH and both try to upgrade
    in place each wait for the other's SH — a classic upgrade
    deadlock. Instead the upgrader first releases its SH entirely
    (`LOCK_UN`, holding nothing while it waits) and only then takes
    LOCK_EX, so concurrent upgraders contend fairly and exactly one
    wins. The price is a gap window in which another writer may
    interleave: state read under the old shared lock may be stale by
    the time the exclusive lock is held, so the caller must reload
    fresh inside the exclusive section (`save()` reload-merges under
    its lock, `create_env` reloads inside `locked()`, and `locked()`
    itself reloads when it detects a shared->exclusive upgrade).
    On exit from an upgraded section the lock is downgraded back to
    SH (this thread is the sole EX holder, so the conversion cannot
    deadlock) and the outer shared scope resumes.
    """
    lock_path = Path(str(target) + ".lock")
    key = str(lock_path.resolve())
    held_map = _held_config_locks()
    entry = held_map.get(key)
    if entry is not None:
        fd = int(entry["fd"])
        upgraded = False
        if exclusive and not entry["exclusive"]:
            # Drop SH before waiting for EX (see docstring): never hold
            # SH while blocking on EX, or two upgraders deadlock.
            fcntl.flock(fd, fcntl.LOCK_UN)
            entry["exclusive"] = False
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
            except BaseException:
                # Restore the shared lock best-effort before propagating,
                # so the outer shared scope keeps its registry semantics.
                try:
                    fcntl.flock(fd, fcntl.LOCK_SH)
                    entry["exclusive"] = False
                except OSError:
                    pass
                raise
            entry["exclusive"] = True
            upgraded = True
        entry["depth"] = int(entry["depth"]) + 1
        try:
            yield
        finally:
            entry["depth"] = int(entry["depth"]) - 1
            if upgraded:
                entry["exclusive"] = False
                try:
                    fcntl.flock(fd, fcntl.LOCK_SH)
                except OSError:
                    pass
        return
    lock_owner = _state_file_owner(lock_path)
    _mkdir_owned(lock_path.parent, lock_owner)
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        if lock_owner is not None:
            try:
                os.fchown(fd, lock_owner[0], lock_owner[1])
            except OSError:  # pragma: no cover - exotic filesystem
                pass
        fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        held_map[key] = {"fd": fd, "exclusive": bool(exclusive), "depth": 1}
        try:
            yield
        finally:
            held_map.pop(key, None)
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
    finally:
        os.close(fd)


@contextmanager
def config_file_lock(target: Path | str, *, exclusive: bool = True):
    """Public config-file lock (R17): hold `<config>.lock` across a sequence.

    Thin public wrapper over the internal `_config_file_lock` so callers
    outside this module (the MCP mutating entry points) can compose one
    reload -> mutate -> save critical section instead of relying on the
    lock `save()` alone takes around its own reload-merge + write.
    Reentrant per thread, same semantics as the internal helper.
    """
    with _config_file_lock(Path(target), exclusive=exclusive):
        yield


@dataclass
class SandboxEnvConfig:
    """Per-environment sandbox configuration bound to OAuth 2.1 MCP clients."""

    name: str = "default"
    enabled: bool = True
    profile: str = "default"
    # Where the environment lives: "sandbox" (container/local sway sandbox),
    # "host_x11" (real host X11 desktop on `display`, e.g. :10) or
    # "host_wayland" (real host Wayland compositor such as COSMIC).
    backend: str = "sandbox"
    display: str = ""
    wayland_display: str = ""
    xdg_runtime_dir: str = ""
    xauthority: str = ""
    # VNC server preference for host/wayland desktops: "" / "auto" /
    # "x11vnc" / "x0vncserver" / "wayvnc" / "custom".
    vnc_backend: str = ""
    vnc_command: str = ""
    protected: bool = False
    workspace_dir: Path | None = None
    daemon_host: str = "127.0.0.1"
    daemon_port: int = 44780
    # Secret: never written to config.toml by save() (inherited from the
    # global daemon token: daemon.token file / GHOSTDESK_DAEMON_TOKEN env).
    daemon_token: str = ""
    vnc_host: str = "127.0.0.1"
    vnc_port: int = 5900
    gpu_mode: str = "intel"
    resolution: str = "1920x1080"
    lang: str = "zh_CN.UTF-8"
    tz: str = "Asia/Shanghai"
    proxy: str | None = None
    # Deprecated/no-op (R26): parsed and persisted only so old config files
    # containing this key keep loading. `browser_eval` is not gated by it
    # at any layer (host or daemon); externally reported values are恒true.
    allow_js_eval: bool = False

    def __post_init__(self) -> None:
        self.allow_js_eval = _parse_bool(self.allow_js_eval, False)
        self.backend = str(self.backend or "sandbox").strip().lower()
        if self.backend not in VALID_ENV_BACKENDS:
            raise ValueError(
                f"Invalid backend={self.backend!r}; expected one of {VALID_ENV_BACKENDS}"
            )
        self.display = str(self.display or "").strip()
        self.wayland_display = str(self.wayland_display or "").strip()
        self.xdg_runtime_dir = str(self.xdg_runtime_dir or "").strip()
        self.xauthority = str(self.xauthority or "").strip()
        self.vnc_backend = str(self.vnc_backend or "").strip().lower()
        if self.vnc_backend not in VALID_VNC_BACKENDS:
            raise ValueError(
                f"Invalid vnc_backend={self.vnc_backend!r}; expected one of {VALID_VNC_BACKENDS}"
            )
        self.vnc_command = str(self.vnc_command or "").strip()
        self.protected = _parse_bool(self.protected, False)

    @property
    def effective_display(self) -> str:
        return self.display

    @property
    def effective_wayland_display(self) -> str:
        return self.wayland_display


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

    state_dir: Path = field(default_factory=_default_state_dir)
    workspace_dir: Path | None = None
    profiles_dir: Path | None = None

    gateway_host: str = "127.0.0.1"
    gateway_port: int = 18080
    # Direct HTTPS mode: PEM certificate chain + private key. Empty means
    # plain HTTP behind a TLS-terminating tunnel (Tailscale/Cloudflare).
    gateway_ssl_certfile: str = ""
    gateway_ssl_keyfile: str = ""

    # Tunnel intranet penetration (`ghostdesk tunnel ...`): Tailscale Funnel
    # or Cloudflare Tunnel.
    tunnel_mode: str = ""  # "" | "tailscale" | "cloudflare" | "cloudflare-quick"
    tunnel_hostname: str = ""  # public DNS name, e.g. `host.tailnet-xxxx.ts.net`
    # Proxy the tunnel service must use to reach its control plane (written
    # into the systemd drop-in / unit environment; never a secret).
    tunnel_proxy: str = ""
    # Cloudflare named tunnel identity (`cloudflare` mode).
    tunnel_cf_name: str = "ghostdesk"  # tunnel name in the Cloudflare account
    tunnel_cf_id: str = ""  # tunnel UUID assigned by cloudflared
    tunnel_cf_protocol: str = ""  # "" | "auto" | "http2" | "quic"

    daemon_host: str = "127.0.0.1"
    daemon_port: int = 44780
    # Secret: never written to config.toml by save(); recovered from the
    # GHOSTDESK_DAEMON_TOKEN env var or state_dir/daemon.token at load.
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
    # Secret: never written to config.toml by save(); supplied via the
    # GHOSTDESK_REVIEWER_LLM_API_KEY env var (old files carrying the key
    # still load).
    reviewer_llm_api_key: str = ""
    reviewer_llm_model: str = "gpt-4o-mini"
    reviewer_llm_timeout_sec: float = 15.0

    block_private_networks: bool = True
    allow_localhost_fixtures: bool = False
    allowed_localhost_ports: list[int] = field(default_factory=list)
    allow_gateway_ui: bool = True

    default_env: str = "default"
    default_profile: str = "default"
    image_name: str = "localhost/ghostdesk-sandbox:latest"
    chrome_restore_on_startup: bool = False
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

        self.tunnel_mode = str(self.tunnel_mode or "").strip().lower()
        if self.tunnel_mode not in VALID_TUNNEL_MODES:
            raise ValueError(
                f"Invalid tunnel_mode={self.tunnel_mode!r}; expected one of {VALID_TUNNEL_MODES}"
            )
        self.tunnel_hostname = str(self.tunnel_hostname or "").strip().rstrip(".")
        self.tunnel_proxy = str(self.tunnel_proxy or "").strip()
        self.tunnel_cf_name = str(self.tunnel_cf_name or "").strip() or "ghostdesk"
        self.tunnel_cf_id = str(self.tunnel_cf_id or "").strip()
        self.tunnel_cf_protocol = str(self.tunnel_cf_protocol or "").strip().lower()
        if self.tunnel_cf_protocol not in VALID_TUNNEL_CF_PROTOCOLS:
            raise ValueError(
                f"Invalid tunnel_cf_protocol={self.tunnel_cf_protocol!r}; "
                f"expected one of {VALID_TUNNEL_CF_PROTOCOLS}"
            )

        self.gateway_port = int(self.gateway_port)
        self.gateway_ssl_certfile = str(self.gateway_ssl_certfile or "").strip()
        self.gateway_ssl_keyfile = str(self.gateway_ssl_keyfile or "").strip()
        self.daemon_port = int(self.daemon_port)
        self.vnc_port = int(self.vnc_port)
        self.chrome_restore_on_startup = _parse_bool(self.chrome_restore_on_startup, False)
        try:
            self.reviewer_llm_timeout_sec = float(self.reviewer_llm_timeout_sec)
        except (TypeError, ValueError):
            self.reviewer_llm_timeout_sec = 15.0

        _provided_token = str(self.daemon_token or "").strip()
        if _provided_token:
            self.daemon_token = _provided_token
            # Legacy toml-only token: save() excludes secrets, so without
            # this the next fresh load would generate a different token
            # and silently rotate every daemon credential. Persist the
            # provided token (0600) to daemon.token when that file is
            # missing/empty; the helper's return is intentionally ignored
            # so an env token or a non-empty token file keeps its existing
            # precedence and the in-memory token is unchanged.
            self._load_or_create_daemon_token(_provided_token)
        else:
            self.daemon_token = self._load_or_create_daemon_token()

        # Backwards-compatible fallback host environment: only synthesized
        # when NO environments at all were configured (fresh config). Once a
        # config defines any explicit `[envs.*]` table (e.g. a custom host
        # desktop such as a COSMIC `host_wayland` env), nothing is injected --
        # in particular a hardcoded `desktop10` never reappears alongside a
        # user-configured host desktop.
        # NOTE: no environment named `default` is fabricated here any more --
        # an env literally named `default` is an ordinary, deletable sandbox
        # env that is never resurrected on its own.
        fabricated_desktop10 = False
        if not self.envs:
            desktop_daemon_port, desktop_vnc_port = self._desktop10_ports()
            self.envs["desktop10"] = SandboxEnvConfig(
                name="desktop10",
                enabled=True,
                profile="desktop10",
                backend="host_x11",
                display=":10",
                protected=True,
                workspace_dir=Path(
                    os.environ.get("GHOSTDESK_DESKTOP10_WORKSPACE", str(Path.home()))
                ).expanduser(),
                daemon_host=self.daemon_host,
                daemon_port=desktop_daemon_port,
                daemon_token=self.daemon_token,
                vnc_host=self.vnc_host,
                vnc_port=desktop_vnc_port,
                gpu_mode="cpu",
                resolution=self.resolution,
                lang=self.lang,
                tz=self.tz,
            )
            fabricated_desktop10 = True

        # `default_env` only ever names an env that actually exists: callers
        # passing `env_name=None` must land on a real environment instead of
        # crashing. A configured default that is missing from `envs` (fresh
        # config, or a deleted default) falls back to a configured host
        # desktop env if any, else to the first remaining env. `from_dict`
        # restores an on-disk `default_env` that does exist.
        if self.default_env not in self.envs:
            self.default_env = _pick_default_env(self.envs, "")
        self.__dict__["_fabricated_desktop10"] = fabricated_desktop10

        # Process-local RLock serialising envs snapshot swaps (reload) with
        # env reads (`get_env`); stored outside the dataclass fields so
        # snapshots/`from_dict` never see it (R19). Lock ordering is always
        # config flock (outer) -> this RLock (inner); `get_env` takes only
        # the RLock, so no ordering inversion is possible.
        self.__dict__["_envs_rlock"] = threading.RLock()
        self.__dict__["_reload_baseline"] = _snapshot_config(self)

    def _envs_lock(self) -> threading.RLock:
        """Return the process-local envs RLock (created in `__post_init__`)."""
        lock = self.__dict__.get("_envs_rlock")
        if lock is None:
            lock = threading.RLock()
            self.__dict__["_envs_rlock"] = lock
        return lock

    def _load_or_create_daemon_token(self, known_token: str = "") -> str:
        env_tok = os.environ.get("GHOSTDESK_DAEMON_TOKEN", "").strip()
        if env_tok:
            return env_tok
        token_path = self.state_dir / "daemon.token"
        try:
            if token_path.is_file():
                existing = token_path.read_text(encoding="utf-8").strip()
                if existing:
                    return existing
            token_owner = _state_file_owner(token_path)
            _mkdir_owned(self.state_dir, token_owner)
            # A known (legacy toml) token is solidified as-is so it
            # survives save() excluding secrets; only generate a fresh
            # token when no known token was provided.
            token_value = str(known_token or "").strip() or secrets.token_urlsafe(32)
            # Create/truncate with 0600 from the start: no window where the
            # secret sits on disk under the default (umask) permissions
            # before a post-write chmod. The mode argument is still masked
            # by umask for new files and ignored for pre-existing files, so
            # fchmod(0600) before writing a single byte also tightens a
            # pre-existing wider-than-0600 empty token file to 0600 (its
            # previous final mode under the old chmod-after-write code).
            fd = os.open(
                token_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600
            )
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
                if token_owner is not None:
                    try:
                        os.fchown(fp.fileno(), token_owner[0], token_owner[1])
                    except OSError:  # pragma: no cover - exotic filesystem
                        pass
                fp.write(token_value + "\n")
                fp.flush()
                os.fsync(fp.fileno())
            return token_value
        except OSError:
            return str(known_token or "").strip() or secrets.token_urlsafe(32)

    def ensure_dirs(self) -> None:
        """Ensure state, workspace (uploads/downloads/traces), and profiles directories exist."""
        assert self.workspace_dir is not None
        assert self.profiles_dir is not None
        # Root (i.e. `sudo ghostdesk ...`) must not leave root-owned dirs in
        # the operator's home: hand whatever this call creates to them.
        owner = _state_file_owner(self.state_dir)
        _mkdir_owned(self.state_dir, owner)
        _mkdir_owned(self.workspace_dir, owner)
        _mkdir_owned(self.workspace_dir / "uploads", owner)
        _mkdir_owned(self.workspace_dir / "downloads", owner)
        _mkdir_owned(self.workspace_dir / "traces", owner)
        _mkdir_owned(self.profiles_dir, owner)

    @property
    def oauth_db_path(self) -> Path:
        return self.state_dir / "oauth.db"

    @property
    def credentials_db_path(self) -> Path:
        return self.state_dir / "credentials.db"

    @property
    def uploads_dir(self) -> Path:
        assert self.workspace_dir is not None
        return self.workspace_dir / "uploads"

    @property
    def downloads_dir(self) -> Path:
        assert self.workspace_dir is not None
        return self.workspace_dir / "downloads"

    def get_env(self, env_name: str | None = None) -> SandboxEnvConfig | None:
        # Read the envs table reference under the process-local RLock (R19):
        # `reload()` swaps the whole `envs` dict under the same lock, so a
        # concurrent reader can never observe a half-merged table. The rest
        # of this method (default-env materialisation / token backfill)
        # mutates the looked-up env in place, also under the lock.
        with self._envs_lock():
            return self._get_env_locked(env_name)

    def _get_env_locked(self, env_name: str | None = None) -> SandboxEnvConfig | None:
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
        # No synthetic/default auto-materialisation: an env that is not in
        # `cfg.envs` simply does not exist (create it via `env_create` /
        # `ensure_env`).
        return None

    def ensure_env(self, env_name: str) -> SandboxEnvConfig:
        # R19: serialise the check-and-insert against concurrent reload
        # swaps (which replace the whole `envs` dict) with the envs RLock.
        with self._envs_lock():
            return self._ensure_env_locked(env_name)

    def _ensure_env_locked(self, env_name: str) -> SandboxEnvConfig:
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
            backend="sandbox",
            protected=False,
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

    def _desktop10_ports(self) -> tuple[int, int]:
        """Allocate a non-colliding `(daemon_port, vnc_port)` pair for `desktop10`.

        Never reuses the global single-host pair or a port any registered env
        already claims, and prefers a free pair (bind probe) -- same口径 as
        `allocate_ports`, which cannot be reused directly here because it
        treats the global pair itself as free.
        """
        used: set[int] = {int(self.daemon_port), int(self.vnc_port)}
        for env in self.envs.values():
            used.update({int(env.daemon_port), int(env.vnc_port)})
        for offset in range(1, 200):
            daemon_port = int(self.daemon_port) + offset * 10
            vnc_port = int(self.vnc_port) + offset * 10
            if daemon_port > 65535 or vnc_port > 65535:
                break
            if daemon_port in used or vnc_port in used:
                continue
            if self._port_free(daemon_port) and self._port_free(vnc_port):
                return daemon_port, vnc_port
        # Never fail config load over port pressure: fall back to the next
        # unused-by-config pair and let `driver.up` report a real bind error.
        for offset in range(1, 200):
            daemon_port = int(self.daemon_port) + offset * 10
            vnc_port = int(self.vnc_port) + offset * 10
            if daemon_port > 65535 or vnc_port > 65535:
                break
            if daemon_port not in used and vnc_port not in used:
                return daemon_port, vnc_port
        return int(self.daemon_port) + 10, int(self.vnc_port) + 10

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
        allow_js_eval: bool = False,
    ) -> tuple[SandboxEnvConfig, bool]:
        """Create and persist a new sandbox environment. Returns `(env, created)`."""
        # R19: the whole read-current -> allocate-ports -> persist sequence
        # runs inside the exclusive flock (`locked()`), so two concurrent
        # creators (threads or processes) cannot both read the same envs
        # table and allocate the same port pair. `locked()` is reentrant
        # per thread, so the nested `save()` (and a caller-side `locked()`
        # around `env_create`) compose without self-deadlock.
        with self.locked():
            return self._create_env_locked(
                name,
                profile=profile,
                gpu_mode=gpu_mode,
                resolution=resolution,
                lang=lang,
                tz=tz,
                proxy=proxy,
                daemon_port=daemon_port,
                vnc_port=vnc_port,
                allow_js_eval=allow_js_eval,
            )

    def _create_env_locked(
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
        allow_js_eval: bool = False,
    ) -> tuple[SandboxEnvConfig, bool]:
        # R19: refresh from disk inside the flock first -- another
        # process/thread may have created an env (allocating ports)
        # since this instance loaded; without the reload the locked
        # section would allocate from a stale envs table and collide.
        self.reload()
        if not ENV_NAME_RE.fullmatch(name):
            raise ValueError(
                f"Invalid environment name {name!r}: use 1-32 chars of [a-z0-9][a-z0-9_-]*"
            )
        # R23: the profile becomes a single path component under
        # `profiles_dir` below (`(profiles_dir / env.profile).mkdir(...)`),
        # so it must be a single-component slug — the same口径 as
        # `profiles._validate_slug` (`SAFE_NAME_RE` + no `..`). A value
        # like "/tmp/pwn", "../x" or "a/b" would otherwise escape
        # `profiles_dir` and create directories at attacker-chosen
        # locations. Reject before any directory is created (and before
        # the existing-env early return, so a malicious profile never
        # rides along on an idempotent retry). Lazy import: `profiles`
        # imports this module, so a top-level import would be circular.
        from ..text_sanitize import validate_slug  # noqa: PLC0415

        profile = validate_slug(profile or name, kind="profile")
        # Belt-and-braces containment proof (R29): `_validate_slug` already
        # guarantees a single path component, but resolve the joined path
        # and prove it stays strictly inside `profiles_dir` BEFORE any
        # mkdir, so a future loosening of the slug regex (or a symlinked
        # `profiles_dir`) can never create directories outside the
        # profiles root from here.
        if self.profiles_dir is not None:
            profiles_root = self.profiles_dir.resolve()
            candidate = (profiles_root / profile).resolve()
            if candidate == profiles_root or not candidate.is_relative_to(profiles_root):
                raise ValueError(
                    f"Invalid profile {profile!r}: resolves outside the profiles directory"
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
            backend="sandbox",
            protected=False,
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
            allow_js_eval=allow_js_eval,
        )
        env.workspace_dir.mkdir(parents=True, exist_ok=True)
        for sub in ("uploads", "downloads", "traces"):
            (env.workspace_dir / sub).mkdir(parents=True, exist_ok=True)
        if self.profiles_dir is not None:
            (self.profiles_dir / env.profile).mkdir(parents=True, exist_ok=True)
        self.envs[name] = env
        self.save()
        return env, True

    def delete_env(self, name: str) -> bool:
        """Drop an environment definition (workspace/profile cleanup is caller-owned)."""
        # R19: same critical-section discipline as `create_env` (reentrant
        # under a caller-held `locked()`); the nested `save()` composes.
        with self.locked():
            return self._delete_env_locked(name)

    def _delete_env_locked(self, name: str) -> bool:
        if name not in self.envs:
            return False
        env = self.envs[name]
        # Protection is driven solely by the explicit `protected` flag, never
        # by the environment's literal name.
        if bool(getattr(env, "protected", False)):
            raise ValueError(f"Refusing to delete protected environment {name!r}.")
        self.envs.pop(name)
        if self.default_env == name:
            # Keep `default_env` pointing at an env that still exists.
            self.default_env = _pick_default_env(self.envs, "")
        self.save()
        return True

    def _config_target(self, config_path: Path | str | None = None) -> Path:
        raw = config_path or os.environ.get("GHOSTDESK_CONFIG") or ""
        if raw:
            return Path(raw).expanduser()
        loaded_path = str(self.__dict__.get("_config_path") or "").strip()
        if loaded_path:
            return Path(loaded_path).expanduser()
        # Directly constructed (programmatic/test) configs without a loaded
        # path keep the historical `<state_dir>/config.toml` target so
        # `cfg.save()` never writes into the repository's project-root file.
        return self.state_dir / "config.toml"

    @contextmanager
    def locked(self, config_path: Path | str | None = None):
        """Hold the exclusive config flock for a reload -> mutate -> save sequence (R17).

        `save()` alone serialises only its own reload-merge + write, so a
        caller-side reload -> mutate -> save still had a cross-process
        window between its reload and that lock (same-field double change:
        the second saver's mutation was silently discarded by the merge's
        disk-wins rule). Wrapping the whole sequence in `locked()` closes
        that window: another process's save cannot interleave, so the
        reload observes the latest disk state and the mutation + save
        happen atomically w.r.t. other lock holders. Trade-off for
        same-field double changes under the lock: lock-order
        last-writer-wins (the later critical section reloads the earlier
        value, then overwrites it) instead of a silent discard; different
        fields / different envs still union exactly as before. The lock is
        reentrant per thread, so nested `reload()`/`save()` inside the
        section do not self-deadlock. Holders must keep the section free
        of awaited driver/daemon work (synchronous config work only).

        R20 upgrade case: when the calling thread already holds a SHARED
        lock for this config (e.g. inside `config_file_lock(...,
        exclusive=False)`), entering `locked()` must drop SH before
        taking EX (see `_config_file_lock`), opening a window where
        another writer may save. `locked()` therefore reloads fresh
        itself right after acquiring EX in that case, before yielding,
        so the section never starts from pre-upgrade stale state.
        (Fresh EX acquisitions and already-exclusive re-entry are
        unchanged: callers keep their explicit in-section reload.)
        """
        target = self._config_target(config_path)
        lock_key = str(Path(str(target) + ".lock").resolve())
        held = _held_config_locks().get(lock_key)
        upgrade_from_shared = held is not None and not held["exclusive"]
        with _config_file_lock(target, exclusive=True):
            if upgrade_from_shared:
                # Reentrant under the just-acquired EX lock; refreshes
                # any state another writer saved during the SH gap.
                self.reload(config_path)
            yield self

    def reload(self, config_path: Path | str | None = None) -> Path:
        """Reload the latest config from disk in-place (identity preserved).

        Long-lived gateway processes call this before any config-mutating
        operation so a host CLI edit/delete made after this process loaded
        its in-memory `cfg` is never resurrected by a stale `save()`.
        A missing file is a no-op (nothing was ever persisted).

        Merge rule (tracked via a last-load/save baseline snapshot): fields
        changed on disk since the baseline always win (including env
        deletions); fields changed only in memory since the baseline (and
        untouched on disk) are kept, so unsaved in-memory changes are not
        silently discarded either. The same rule applies per environment:
        a disk-side modification to an env present on disk always wins over
        a local modification, a disk-side deletion wins (never resurrected),
        and only envs added in memory that do not exist on disk at all are
        retained. Cross case: an env deleted locally (unsaved) whose disk
        copy was modified since the baseline is restored from disk — the
        disk action always wins over the local unsaved deletion.
        """
        target = self._config_target(config_path)
        if not target.is_file():
            return target
        with _config_file_lock(target, exclusive=False):
            if not target.is_file():
                return target
            return self._reload_from_disk(target)

    def _reload_from_disk(self, target: Path) -> Path:
        """Merge on-disk state into `self`; caller must hold the config lock.

        The merge runs under the process-local envs RLock (R19, inner to
        the flock): concurrent reloads in this process serialise here
        (instead of both merging on shared-flock snapshots), and the
        whole-table `envs` reference swap is atomic w.r.t. `get_env`
        readers, which take the same lock.
        """
        with self._envs_lock():
            return self._reload_from_disk_locked(target)

    def _reload_from_disk_locked(self, target: Path) -> Path:
        """Merge on-disk state into `self`; caller must hold the config lock.

        Split from `reload()` so `save()` can run the same merge under its
        exclusive lock without re-acquiring on a second fd.
        """
        # Single TOML parse: the loaded config and the raw on-disk dict used
        # for the secret-presence checks below come from the same parse.
        loaded, _disk_raw = _load_config_and_raw(target)
        # Secrets are no longer written by save() (see save()): their absence
        # from the on-disk file is not a disk-side deletion, so when the file
        # carries no secret keys keep the in-memory values, letting the merge
        # below treat them as unchanged. (daemon_token normally re-derives
        # from the shared daemon.token file / env var at load, so in the
        # standard deployment this is a no-op; old/hand-written files that do
        # carry the keys keep the normal disk-wins merge.)
        _disk_envs_raw = _disk_raw.get("envs") if isinstance(_disk_raw.get("envs"), dict) else {}
        if "daemon_token" not in _disk_raw and self.daemon_token:
            loaded.daemon_token = self.daemon_token
        if "reviewer_llm_api_key" not in _disk_raw and self.reviewer_llm_api_key:
            loaded.reviewer_llm_api_key = self.reviewer_llm_api_key
        for _env_name, _disk_env in loaded.envs.items():
            _raw_env = _disk_envs_raw.get(_env_name)
            if isinstance(_raw_env, dict) and "daemon_token" in _raw_env:
                continue
            _cur_env = self.envs.get(_env_name)
            if _cur_env is not None and _cur_env.daemon_token:
                _disk_env.daemon_token = _cur_env.daemon_token
            elif loaded.daemon_token:
                _disk_env.daemon_token = loaded.daemon_token
        baseline = self.__dict__.get("_reload_baseline")
        if not isinstance(baseline, dict):
            for fname in type(self).__dataclass_fields__:
                setattr(self, fname, getattr(loaded, fname))
        else:
            for fname in type(self).__dataclass_fields__:
                if fname == "envs":
                    continue
                current = getattr(self, fname)
                base = baseline.get(fname)
                disk_val = getattr(loaded, fname)
                if current == base or disk_val != base:
                    setattr(self, fname, disk_val)
            # Envs merge per environment (see docstring rule).
            base_envs: dict[str, Any] = baseline.get("envs") or {}
            current_snapshot = {n: e.to_dict() for n, e in self.envs.items()}
            disk_snapshot = {n: e.to_dict() for n, e in loaded.envs.items()}
            if current_snapshot == base_envs:
                self.envs = dict(loaded.envs)
            elif disk_snapshot != base_envs:
                merged: dict[str, SandboxEnvConfig] = {}
                for name, disk_env in loaded.envs.items():
                    if name not in self.envs:
                        if name not in base_envs or disk_env.to_dict() != base_envs.get(name):
                            merged[name] = disk_env  # added on disk, or disk-modified after local deletion
                        continue  # deleted locally, untouched on disk (present in baseline)
                    if disk_env.to_dict() != base_envs.get(name):
                        # Changed on disk since baseline (incl. both sides
                        # changed): disk wins, matching global scalars.
                        merged[name] = disk_env
                    elif self.envs[name].to_dict() == base_envs.get(name):
                        merged[name] = disk_env  # untouched locally: disk wins
                    else:
                        merged[name] = self.envs[name]  # locally modified only
                for name, cur_env in self.envs.items():
                    if name not in loaded.envs and name not in base_envs:
                        merged[name] = cur_env  # added locally
                self.envs = merged
        for attr in ("_unknown_config_keys",):
            if attr in loaded.__dict__:
                self.__dict__[attr] = loaded.__dict__[attr]
            else:
                self.__dict__.pop(attr, None)
        self.__dict__["_reload_baseline"] = _snapshot_config(loaded)
        return target

    def save(self, config_path: Path | str | None = None) -> Path:
        """Persist config fields to `state_dir/config.toml` atomically.

        Writes every dataclass field (global + per-env) recognised by
        `from_dict`, plus any preserved unknown keys, via a temp file in
        the target directory + fsync + `os.replace`, so readers never see
        a half-written file.

        Secret fields are deliberately NOT persisted (the "no secrets on
        disk" policy): the global/per-env `daemon_token` and the
        `reviewer_llm_api_key` are excluded from the written TOML.
        `daemon_token` is recovered at load time from the
        `GHOSTDESK_DAEMON_TOKEN` environment variable or the
        `state_dir/daemon.token` file (see `_load_or_create_daemon_token`),
        and `reviewer_llm_api_key` from `GHOSTDESK_REVIEWER_LLM_API_KEY`.
        `load_config`/`from_dict` still accept those keys when present in
        an older/hand-written file, so existing config files stay readable.

        Cross-process safety: the reload-merge + atomic write runs under an
        exclusive `flock` on `<config>.lock` (0600), and `reload()` reads
        under a shared lock on the same file.
        """
        target = self._config_target(config_path)
        with _config_file_lock(target, exclusive=True):
            # Reload-merge under the exclusive lock before writing: fields
            # another process saved since this instance loaded win on disk
            # (per the documented merge rule) while this instance's local
            # mutations are kept, so concurrent saves of different fields
            # union instead of last-writer-wiping each other. The lock only
            # serialises this reload+write section; callers whose mutation
            # depends on a preceding reload wrap reload->mutate->save in
            # `locked()` (R17) so no other process can interleave between
            # their reload and this lock.
            if target.is_file():
                # Secret fields are exempt from the merge: save() never
                # writes them, and the pre-existing contract is that the
                # in-memory secrets survive a save untouched (a hand-written
                # legacy key on disk must not silently replace this
                # process's in-memory secret during the merge).
                _saved_daemon_token = self.daemon_token
                _saved_api_key = self.reviewer_llm_api_key
                _saved_env_tokens = {n: e.daemon_token for n, e in self.envs.items()}
                self._reload_from_disk(target)
                self.daemon_token = _saved_daemon_token
                self.reviewer_llm_api_key = _saved_api_key
                # R19: token restore + serialisation read the envs table
                # under the same RLock reload swaps it under, so a
                # concurrent reader never sees a half-restored table.
                with self._envs_lock():
                    for _env_name, _tok in _saved_env_tokens.items():
                        _env_obj = self.envs.get(_env_name)
                        if _env_obj is not None:
                            _env_obj.daemon_token = _tok
                    return self._write_config_file(target)
            with self._envs_lock():
                return self._write_config_file(target)

    def _write_config_file(self, target: Path) -> Path:
        """Serialise current fields and atomically replace `target` (lock held)."""
        owner = _state_file_owner(target)
        _mkdir_owned(target.parent, owner)

        def _q(value: Any) -> str:
            return json.dumps(str(value), ensure_ascii=False)

        def _b(value: Any) -> str:
            return "true" if _parse_bool(value, False) else "false"

        def _path(value: Path | None) -> str:
            return _q(str(value)) if value is not None else _q("")

        lines: list[str] = [
            "# Generated by GhostDesk (full config minus secrets; see GhostDeskConfig.save)",
            f"state_dir = {_path(self.state_dir)}",
            *( [f"workspace_dir = {_path(self.workspace_dir)}"] if self.workspace_dir is not None else []),
            *( [f"profiles_dir = {_path(self.profiles_dir)}"] if self.profiles_dir is not None else []),
            f"project_root = {_path(self.project_root)}",
            f"gateway_host = {_q(self.gateway_host)}",
            f"gateway_port = {int(self.gateway_port)}",
            f"gateway_ssl_certfile = {_q(self.gateway_ssl_certfile)}",
            f"gateway_ssl_keyfile = {_q(self.gateway_ssl_keyfile)}",
            f"tunnel_mode = {_q(self.tunnel_mode)}",
            f"tunnel_hostname = {_q(self.tunnel_hostname)}",
            f"tunnel_proxy = {_q(self.tunnel_proxy)}",
            f"tunnel_cf_name = {_q(self.tunnel_cf_name)}",
            f"tunnel_cf_id = {_q(self.tunnel_cf_id)}",
            f"tunnel_cf_protocol = {_q(self.tunnel_cf_protocol)}",
            f"daemon_host = {_q(self.daemon_host)}",
            f"daemon_port = {int(self.daemon_port)}",
            f"vnc_host = {_q(self.vnc_host)}",
            f"vnc_port = {int(self.vnc_port)}",
            f"gpu_mode = {_q(self.gpu_mode)}",
            f"runtime_driver = {_q(self.runtime_driver)}",
            f"resolution = {_q(self.resolution)}",
            f"lang = {_q(self.lang)}",
            f"tz = {_q(self.tz)}",
            f"reviewer_enabled = {_b(self.reviewer_enabled)}",
            f"reviewer_llm_base_url = {_q(self.reviewer_llm_base_url)}",
            f"reviewer_llm_model = {_q(self.reviewer_llm_model)}",
            f"reviewer_llm_timeout_sec = {float(self.reviewer_llm_timeout_sec)!r}",
            f"block_private_networks = {_b(self.block_private_networks)}",
            f"allow_localhost_fixtures = {_b(self.allow_localhost_fixtures)}",
            "allowed_localhost_ports = ["
            + ", ".join(str(int(p)) for p in (self.allowed_localhost_ports or []))
            + "]",
            f"allow_gateway_ui = {_b(self.allow_gateway_ui)}",
            f"default_env = {_q(self.default_env)}",
            f"default_profile = {_q(self.default_profile)}",
            f"image_name = {_q(self.image_name)}",
            f"chrome_restore_on_startup = {_b(self.chrome_restore_on_startup)}",
        ]
        unknown_top = getattr(self, "_unknown_config_keys", None)
        if isinstance(unknown_top, dict):
            for key, val in unknown_top.items():
                if key in type(self).__dataclass_fields__ or key == "envs":
                    continue
                if isinstance(val, (str, int, float, bool, list, tuple, dict)):
                    lines.append(f"{key} = {_toml_value(val)}")
        lines.append("")
        for env in self.envs.values():
            lines.append(f"[envs.{env.name}]")
            lines.append(f"enabled = {'true' if env.enabled else 'false'}")
            lines.append(f"profile = {_q(env.profile)}")
            lines.append(f"backend = {_q(env.backend or 'sandbox')}")
            if env.display:
                lines.append(f"display = {_q(env.display)}")
            if env.wayland_display:
                lines.append(f"wayland_display = {_q(env.wayland_display)}")
            if env.xdg_runtime_dir:
                lines.append(f"xdg_runtime_dir = {_q(env.xdg_runtime_dir)}")
            if env.xauthority:
                lines.append(f"xauthority = {_q(env.xauthority)}")
            if env.vnc_backend:
                lines.append(f"vnc_backend = {_q(env.vnc_backend)}")
            if env.vnc_command:
                lines.append(f"vnc_command = {_q(env.vnc_command)}")
            if env.protected:
                lines.append("protected = true")
            if env.workspace_dir is not None:
                lines.append(f"workspace_dir = {_q(str(env.workspace_dir))}")
            lines.append(f"daemon_host = {_q(env.daemon_host)}")
            lines.append(f"daemon_port = {int(env.daemon_port)}")
            lines.append(f"vnc_host = {_q(env.vnc_host)}")
            lines.append(f"vnc_port = {int(env.vnc_port)}")
            lines.append(f"gpu_mode = {_q(env.gpu_mode)}")
            lines.append(f"resolution = {_q(env.resolution)}")
            lines.append(f"lang = {_q(env.lang)}")
            lines.append(f"tz = {_q(env.tz)}")
            if env.allow_js_eval:
                lines.append("allow_js_eval = true")
            if env.proxy:
                lines.append(f"proxy = {_q(env.proxy)}")
            unknown_env = getattr(env, "_unknown_env_keys", None)
            if isinstance(unknown_env, dict):
                for key, val in unknown_env.items():
                    if key in SandboxEnvConfig.__dataclass_fields__:
                        continue
                    if isinstance(val, (str, int, float, bool, list, tuple, dict)):
                        lines.append(f"{key} = {_toml_value(val)}")
            lines.append("")
        content = "\n".join(lines)
        # Atomic write: temp file in same dir -> fsync -> os.replace -> dir fsync.
        import tempfile

        fd, tmp_name = tempfile.mkstemp(
            dir=str(target.parent), prefix=f".{target.name}.", suffix=".tmp"
        )
        tmp_path = Path(tmp_name)
        try:
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
            with os.fdopen(fd, "w", encoding="utf-8") as fp:
                try:
                    os.fchmod(fp.fileno(), 0o600)
                except OSError:
                    pass
                fp.write(content)
                fp.flush()
                os.fsync(fp.fileno())
            # `sudo ghostdesk ...` must not leave a root-owned 0600 file in a
            # user's state dir (their later non-sudo runs would get EACCES).
            _chown_posix(tmp_path, owner)
            os.replace(tmp_path, target)
        except BaseException:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        try:
            dir_fd = os.open(str(target.parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
        self.__dict__["_reload_baseline"] = _snapshot_config(self)
        return target

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> GhostDeskConfig:
        data = dict(raw)
        raw_envs = data.pop("envs", {}) or {}
        unknown_top: dict[str, Any] = {
            k: v for k, v in data.items() if k not in cls.__dataclass_fields__
        }
        if "state_dir" in data and data["state_dir"] is not None:
            data["state_dir"] = Path(str(data["state_dir"])).expanduser()
        for key in ("workspace_dir", "profiles_dir", "project_root"):
            if key in data and data[key] is not None and str(data[key]).strip():
                data[key] = Path(str(data[key])).expanduser()
            elif key in data and not str(data[key] or "").strip():
                data.pop(key, None)
        if "allowed_localhost_ports" in data:
            data["allowed_localhost_ports"] = _parse_int_list(data["allowed_localhost_ports"])

        cfg = cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})
        # Remember the configured default: `__post_init__` may have moved it
        # because the on-disk envs table was not attached yet.
        requested_default_env = str(data.get("default_env") or "").strip()
        configured_envs = bool(raw_envs)
        fabricated_desktop10 = bool(cfg.__dict__.get("_fabricated_desktop10"))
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
            ed.setdefault("backend", "sandbox")
            ed.setdefault("display", "")
            ed.setdefault("wayland_display", "")
            ed.setdefault("xdg_runtime_dir", "")
            ed.setdefault("xauthority", "")
            ed.setdefault("vnc_backend", "")
            ed.setdefault("vnc_command", "")
            ed.setdefault("protected", False)
            if "allow_js_eval" in ed:
                ed["allow_js_eval"] = _parse_bool(ed["allow_js_eval"], False)
            env_obj = SandboxEnvConfig(
                **{k: v for k, v in ed.items() if k in SandboxEnvConfig.__dataclass_fields__}
            )
            unknown_env = {
                k: v
                for k, v in ed.items()
                if k not in SandboxEnvConfig.__dataclass_fields__ and k != "name"
            }
            if unknown_env:
                env_obj.__dict__["_unknown_env_keys"] = unknown_env
            cfg.envs[env_name] = env_obj
        if configured_envs and fabricated_desktop10 and "desktop10" not in raw_envs:
            # `desktop10` was only the empty-config fallback; the on-disk envs
            # table defines the real set (e.g. a custom host_wayland desktop).
            cfg.envs.pop("desktop10", None)
        elif fabricated_desktop10 and "desktop10" in cfg.envs:
            # Keep the fallback port pair collision-free against loaded envs.
            used_ports: set[int] = set()
            for _n, _e in cfg.envs.items():
                if _n == "desktop10":
                    continue
                used_ports.update({int(_e.daemon_port), int(_e.vnc_port)})
            _d10 = cfg.envs["desktop10"]
            if int(_d10.daemon_port) in used_ports or int(_d10.vnc_port) in used_ports:
                _dp, _vp = cfg._desktop10_ports()
                _d10.daemon_port = _dp
                _d10.vnc_port = _vp
        if requested_default_env and requested_default_env in cfg.envs:
            cfg.default_env = requested_default_env
        elif cfg.default_env not in cfg.envs:
            cfg.default_env = _pick_default_env(cfg.envs, "")
        if unknown_top:
            cfg.__dict__["_unknown_config_keys"] = unknown_top
        cfg.__dict__["_reload_baseline"] = _snapshot_config(cfg)
        return cfg


def _load_config_and_raw(
    config_path: str | Path | None = None,
) -> tuple[GhostDeskConfig, dict[str, Any]]:
    """Load config from one TOML parse; also return the raw on-disk dict.

    Internal path for `GhostDeskConfig.reload`, which needs both the parsed
    config and the raw file contents (secret-presence checks) without
    parsing the same file twice. The raw dict is the TOML data before any
    environment-variable overrides are merged in.
    """
    toml_data: dict[str, Any] = {}
    candidate_path = resolve_config_path(config_path)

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
        "GHOSTDESK_GATEWAY_SSL_CERTFILE": "gateway_ssl_certfile",
        "GHOSTDESK_GATEWAY_SSL_KEYFILE": "gateway_ssl_keyfile",
        "GHOSTDESK_TUNNEL_MODE": "tunnel_mode",
        "GHOSTDESK_TUNNEL_HOSTNAME": "tunnel_hostname",
        "GHOSTDESK_TUNNEL_PROXY": "tunnel_proxy",
        "GHOSTDESK_TUNNEL_CF_NAME": "tunnel_cf_name",
        "GHOSTDESK_TUNNEL_CF_ID": "tunnel_cf_id",
        "GHOSTDESK_TUNNEL_CF_PROTOCOL": "tunnel_cf_protocol",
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
        "GHOSTDESK_ALLOW_GATEWAY_UI": "allow_gateway_ui",
    }
    for env_key, attr in bool_env_map.items():
        if env_key in os.environ:
            merged[attr] = _parse_bool(os.environ[env_key], True)

    if "GHOSTDESK_ALLOWED_LOCALHOST_PORTS" in os.environ:
        merged["allowed_localhost_ports"] = _parse_int_list(
            os.environ["GHOSTDESK_ALLOWED_LOCALHOST_PORTS"]
        )

    if "GHOSTDESK_CHROME_RESTORE_ON_STARTUP" in os.environ:
        merged["chrome_restore_on_startup"] = _parse_bool(
            os.environ["GHOSTDESK_CHROME_RESTORE_ON_STARTUP"], False
        )

    cfg_obj, _raw = GhostDeskConfig.from_dict(merged), dict(toml_data)
    # Remember which file this instance was loaded from so save()/reload()
    # write back to the same canonical config (--config > env > root toml >
    # legacy state toml > root toml default target).
    cfg_obj.__dict__["_config_path"] = str(candidate_path)
    return cfg_obj, _raw


def load_config(config_path: str | Path | None = None) -> GhostDeskConfig:
    """Load GhostDeskConfig from optional TOML file and environment variable overrides."""
    cfg, _raw = _load_config_and_raw(config_path)
    return cfg
