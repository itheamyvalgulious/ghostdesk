"""Tailscale Funnel / Cloudflare Tunnel intranet penetration for the gateway.

The gateway normally listens on `127.0.0.1:<port>`. To reach it from outside
the host without opening an inbound port, one of two tunnel backends is used:

* Tailscale Funnel terminates TLS at `https://<node>.<tailnet>.ts.net` and
  proxies to the local port over loopback.
* Cloudflare Tunnel (`cloudflared`) either runs a named tunnel behind a
  hostname in a zone you own (`cloudflare` mode) or a throwaway
  `*.trycloudflare.com` endpoint (`cloudflare-quick` mode).

Because every hop is loopback, the gateway can safely trust `X-Forwarded-*`
headers from `127.0.0.1` (see `ghostdesk gateway`).

Lifecycle (each step is idempotent and prints the exact manual follow-up when
the tunnel provider itself needs the operator, e.g. the interactive login URL):

    sudo ghostdesk tunnel ts-install          # apt repo + tailscaled
    sudo ghostdesk tunnel ts-up               # interactive login, node name
    sudo ghostdesk tunnel ts-serve            # funnel --bg <gateway_port>

    ghostdesk tunnel config --mode cloudflare --hostname desk.example.com \
        --protocol http2                      # persist the tunnel section
    sudo ghostdesk tunnel cf-install          # cloudflared .deb (GitHub release)
    ghostdesk tunnel cf-login                 # interactive browser OAuth
    sudo ghostdesk tunnel cf-setup            # tunnel + DNS + systemd unit
    sudo ghostdesk tunnel cf-quick            # *.trycloudflare.com, no domain

    ghostdesk tunnel status                   # both backends at a glance
    sudo ghostdesk tunnel uninstall [--target {all,tailscale,cloudflare}]

Tailscale Funnel must also be allowed for the tailnet in the Tailscale admin
console (DNS -> HTTPS certificates + Access controls -> `funnel` node
attribute); the commands below can only report that, never grant it.

Cloudflare artefacts are namespaced (`ghostdesk-cloudflared*.service`,
`/etc/cloudflared/ghostdesk.yml`, `/etc/ghostdesk/tunnel/`, metrics port
20242) so a co-installed `cloudflared.service` + `/etc/cloudflared/config.yml`
+ port 20241 deployment is never clobbered.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import platform
import pwd
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Sequence
import urllib.request

from .config import (
    VALID_TUNNEL_CF_PROTOCOLS,
    VALID_TUNNEL_MODES,
    GhostDeskConfig,
    _chown_posix,
    _mkdir_owned,
    _state_file_owner,
)

# systemd drop-in used to give tailscaled an outbound proxy.
TAILSCALE_PROXY_CONF = Path("/etc/systemd/system/tailscaled.service.d/proxy.conf")
# Ubuntu apt repository artefacts (written by `ts-install`).
TAILSCALE_KEYRING = Path("/usr/share/keyrings/tailscale-archive-keyring.gpg")
TAILSCALE_APT_LIST = Path("/etc/apt/sources.list.d/tailscale.list")
TAILSCALE_KEY_URL = "https://pkgs.tailscale.com/stable/ubuntu/noble.noarmor.gpg"
TAILSCALE_APT_ENTRY = (
    "deb [signed-by=/usr/share/keyrings/tailscale-archive-keyring.gpg] "
    "https://pkgs.tailscale.com/stable/ubuntu noble main\n"
)
# Funnel is a loopback hop, so local + its own CGNAT range must bypass proxies.
NO_PROXY_VALUE = "localhost,127.0.0.1,100.64.0.0/10"
DEFAULT_HOSTNAME = "ghostdesk"

# ---------------------------------------------------------------------------
# Cloudflare Tunnel (named + quick) artefacts.
#
# Everything here is GhostDesk-namespaced on purpose: the pre-existing
# gemini-task-local-agent deployment owns `/etc/systemd/system/cloudflared*.service`,
# `/etc/cloudflared/config.yml` and metrics port 20241, so sharing any of those
# would clobber a live tunnel. GhostDesk uses its own unit names, its own
# config file, its own credentials directory and metrics port 20242.
# ---------------------------------------------------------------------------
CLOUDFLARED_CREDS_DIR = Path("/etc/ghostdesk/tunnel")
CLOUDFLARED_CONFIG = Path("/etc/cloudflared/ghostdesk.yml")
CLOUDFLARED_UNIT = Path("/etc/systemd/system/ghostdesk-cloudflared.service")
CLOUDFLARED_QUICK_UNIT = Path("/etc/systemd/system/ghostdesk-cloudflared-quick.service")
CLOUDFLARED_SERVICE = "ghostdesk-cloudflared.service"
CLOUDFLARED_QUICK_SERVICE = "ghostdesk-cloudflared-quick.service"
CLOUDFLARED_QUICK_METRICS = "127.0.0.1:20242"
CLOUDFLARED_DEB_URL = (
    "https://github.com/cloudflare/cloudflared/releases/latest/download/"
    "cloudflared-linux-{arch}.deb"
)
# cloudflared publishes architecture-specific .deb packages under these names.
CLOUDFLARED_ARCHES = {"x86_64": "amd64", "aarch64": "arm64"}
DEFAULT_CF_TUNNEL_NAME = "ghostdesk"
# Quick-tunnel hostname polling (1 s apart, 30 attempts ≈ 30 s worst case).
QUICK_URL_ATTEMPTS = 30
QUICK_URL_INTERVAL_SEC = 1.0


FUNNEL_ADMIN_HINT = (
    "Funnel was refused. If Tailscale reports a missing attribute / HTTPS problem, "
    "open the Tailscale admin console and (1) enable HTTPS certificates for the "
    "tailnet under DNS, (2) grant this node the `funnel` attribute in the access "
    "policy, then retry `sudo ghostdesk tunnel ts-serve`."
)


@dataclass
class CommandResult:
    """Minimal result of a child process (mirrors the reference CLI helper)."""

    code: int
    out: str = ""
    err: str = ""

    @property
    def ok(self) -> bool:
        return self.code == 0


def _run(
    cmd: Sequence[str],
    *,
    inherit: bool = False,
    input: str | None = None,
) -> CommandResult:
    """Run a command; `inherit=True` keeps the TTY attached (interactive login).

    `check=False` on purpose: callers branch on the return code and print
    their own guidance instead of raising a traceback at the operator.
    """
    if inherit:
        proc = subprocess.run(list(cmd), check=False)
        return CommandResult(int(proc.returncode))
    proc = subprocess.run(
        list(cmd), check=False, capture_output=True, text=True, input=input
    )
    return CommandResult(int(proc.returncode), proc.stdout or "", proc.stderr or "")


def _systemctl(*args: str) -> CommandResult:
    return _run(["systemctl", *args])


def _is_root() -> bool:
    try:
        return os.geteuid() == 0
    except AttributeError:  # pragma: no cover - non-POSIX
        return False


def _require_root(action: str) -> None:
    if not _is_root():
        raise SystemExit(f"`{action}` needs root (apt / systemctl / tailscale): retry with sudo")


def _invoking_user() -> tuple[str, str]:
    """`(name, home)` of the human behind sudo.

    Account-level `cloudflared` commands (`tunnel login`, `tunnel list`,
    `tunnel create`, `tunnel route dns`) must run as that user: cloudflared
    writes `~/.cloudflared/cert.pem` and `<tunnel-id>.json` into its own
    `$HOME`, and a root-owned cert is unusable for the account-scoped API.
    """
    name = ""
    if _is_root():
        name = os.environ.get("SUDO_USER", "").strip()
    if not name or name == "root":
        try:
            name = pwd.getpwuid(os.geteuid()).pw_name
        except (KeyError, AttributeError):  # pragma: no cover - non-POSIX
            name = "root"
    try:
        home = pwd.getpwnam(name).pw_dir
    except KeyError:  # pragma: no cover - unknown account
        home = str(Path.home())
    return name, home


def _as_user(args: Sequence[str], *, inherit: bool = False) -> CommandResult:
    """Run an argv as the sudo-invoking user (via `sudo -u` only when root)."""
    argv = [str(part) for part in args]
    user = _invoking_user()[0]
    if _is_root() and user != "root":
        return _run(["sudo", "-u", user, *argv], inherit=inherit)
    return _run(argv, inherit=inherit)


# ---------------------------------------------------------------------------
# Status probes
# ---------------------------------------------------------------------------


def tailscale_bin() -> str | None:
    return shutil.which("tailscale")


def dns_name_from_status(data: dict[str, Any]) -> str:
    """Return this node's MagicDNS name from `tailscale status --json` (no trailing dot)."""
    name = (data.get("Self") or {}).get("DNSName", "")
    return str(name or "").rstrip(".")


def ts_status() -> dict[str, Any]:
    ts = tailscale_bin()
    if not ts:
        return {}
    res = _run([ts, "status", "--json"])
    if not res.ok:
        return {}
    try:
        data = json.loads(res.out or "{}")
    except json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


def ts_url() -> str | None:
    """Public Funnel URL for this node, or None when the node name is unknown."""
    name = dns_name_from_status(ts_status())
    return f"https://{name}" if name else None


def funnel_active() -> bool:
    ts = tailscale_bin()
    if not ts:
        return False
    res = _run([ts, "serve", "status", "--json"])
    if not res.ok:
        res = _run([ts, "serve", "status"])
        return res.ok and "funnel" in (res.out or "").lower()
    try:
        data = json.loads(res.out or "{}")
    except json.JSONDecodeError:
        return False
    web = json.dumps(data).lower()
    return "funnel" in web or bool(data.get("Web"))


# ---------------------------------------------------------------------------
# Cloudflare probes
# ---------------------------------------------------------------------------


def cloudflared_bin() -> str | None:
    return shutil.which("cloudflared")


def cf_user_cloudflared_dir() -> Path:
    """`~/.cloudflared` of the sudo-invoking user (where cert.pem + creds live)."""
    return Path(_invoking_user()[1]) / ".cloudflared"


def cf_cert_path() -> Path:
    return cf_user_cloudflared_dir() / "cert.pem"


def quick_url_cache_path(cfg: Any) -> Path:
    return Path(cfg.state_dir) / "tunnel" / "quick_url.txt"


def _quick_hostname_once() -> str | None:
    """Current `*.trycloudflare.com` hostname from cloudflared's metrics endpoint."""
    url = f"http://{CLOUDFLARED_QUICK_METRICS}/quicktunnel"
    try:
        with urllib.request.urlopen(url, timeout=2) as resp:
            data = json.loads(resp.read().decode("utf-8") or "{}")
    except Exception:  # noqa: BLE001 - metrics endpoint is best-effort
        return None
    host = str((data or {}).get("hostname") or "").strip()
    return host or None


def _cached_quick_url(cfg: Any) -> str | None:
    path = quick_url_cache_path(cfg)
    try:
        text = path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return text or None


def _write_quick_url(cfg: Any, host: str) -> Path:
    path = quick_url_cache_path(cfg)
    owner = _state_file_owner(path)
    _mkdir_owned(path.parent, owner)
    path.write_text(host.strip() + "\n", encoding="utf-8")
    # `sudo ghostdesk tunnel cf-quick` writes this cache as root: keep it
    # readable/writable by the sudo-invoking user afterwards.
    _chown_posix(path, owner)
    return path


def _sleep(seconds: float) -> None:
    """Indirection so tests never actually wait for the quick-tunnel URL."""
    time.sleep(seconds)


def quick_url(cfg: Any, *, attempts: int | None = None) -> str | None:
    """Poll cloudflared's metrics endpoint for the quick-tunnel hostname.

    Sleeps `QUICK_URL_INTERVAL_SEC` between attempts (at most `attempts - 1`
    sleeps, default `QUICK_URL_ATTEMPTS`, read at call time so it stays
    patchable), caches the answer under `state_dir/tunnel/quick_url.txt`, and
    falls back to that cache when the endpoint never answers.
    """
    total = max(1, int(QUICK_URL_ATTEMPTS if attempts is None else attempts))
    for attempt in range(total):
        host = _quick_hostname_once()
        if host:
            _write_quick_url(cfg, host)
            return host
        if attempt + 1 < total:
            _sleep(QUICK_URL_INTERVAL_SEC)
    return _cached_quick_url(cfg)


def _unit_state(service: str) -> str:
    """Best-effort `systemctl is-active` probe (never raises)."""
    try:
        res = _systemctl("is-active", service)
    except OSError:  # pragma: no cover - systemctl missing
        return "unknown"
    state = (res.out or "").strip().splitlines()
    return state[0] if state else "unknown"


# ---------------------------------------------------------------------------
# Proxy plumbing
# ---------------------------------------------------------------------------


def _resolve_proxy(cfg: Any, cli_proxy: str = "") -> str:
    """Proxy precedence: `--proxy` > `cfg.tunnel_proxy` > env vars > none."""
    explicit = str(cli_proxy or "").strip()
    if explicit:
        return explicit
    configured = str(getattr(cfg, "tunnel_proxy", "") or "").strip()
    if configured:
        return configured
    for key in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        value = os.environ.get(key)
        if value and value.strip():
            return value.strip()
    return ""


def _proxy_conf_text(proxy: str) -> str:
    return (
        "[Service]\n"
        f"Environment=HTTPS_PROXY={proxy}\n"
        f"Environment=HTTP_PROXY={proxy}\n"
        f"Environment=NO_PROXY={NO_PROXY_VALUE}\n"
        # Newer Go TLS ClientHellos carry an ML-KEM key share that some
        # proxies/middleboxes stall on at the handshake; disabling it is the
        # known-good workaround for tailscaled behind such a proxy.
        "Environment=GODEBUG=tlsmlkem=0\n"
    )


def _ensure_tailscale_proxy(proxy: str) -> bool:
    """Write the tailscaled proxy drop-in and restart it when the config changed.

    Returns True only when the unit was actually (re)started, so callers can
    report the restart instead of claiming one on every idempotent rerun.
    """
    if not proxy:
        return False
    content = _proxy_conf_text(proxy)
    if TAILSCALE_PROXY_CONF.is_file() and TAILSCALE_PROXY_CONF.read_text() == content:
        return False
    TAILSCALE_PROXY_CONF.parent.mkdir(parents=True, exist_ok=True)
    TAILSCALE_PROXY_CONF.write_text(content)
    _systemctl("daemon-reload")
    _systemctl("restart", "tailscaled")
    return True


def _persist_proxy(cfg: Any, cli_proxy: str) -> None:
    """Persist an explicit `--proxy` so later commands reuse it (best effort)."""
    explicit = str(cli_proxy or "").strip()
    if not explicit or str(getattr(cfg, "tunnel_proxy", "") or "") == explicit:
        return
    cfg.tunnel_proxy = explicit
    try:
        cfg.save()
    except Exception as exc:  # noqa: BLE001 - never block install on persistence
        print(f"warning: could not persist tunnel_proxy: {exc}", file=sys.stderr)


def _fetch(url: str, dest: Path, proxy: str) -> tuple[bool, str]:
    """Download `url` to `dest` with curl (through `proxy` when configured)."""
    cmd = ["curl", "-fsSL"]
    if proxy:
        cmd += ["-x", proxy]
    cmd += ["-o", str(dest), url]
    res = _run(cmd)
    return res.ok, res.err.strip()


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def ts_install(cfg: GhostDeskConfig, proxy: str = "") -> int:
    """Install Tailscale from its Ubuntu apt repository and start tailscaled."""
    _require_root("ghostdesk tunnel ts-install")
    resolved = _resolve_proxy(cfg, proxy)
    _persist_proxy(cfg, proxy)
    existing = tailscale_bin()
    if existing:
        print(f"tailscale is already installed: {existing}")
        if resolved and _ensure_tailscale_proxy(resolved):
            print(f"configured tailscaled to use proxy {resolved} and restarted it")
        print("next: sudo ghostdesk tunnel ts-up")
        return 0

    apt = ["apt-get"]
    if resolved:
        apt += [
            "-o",
            f"Acquire::http::Proxy={resolved}",
            "-o",
            f"Acquire::https::Proxy={resolved}",
        ]

    TAILSCALE_KEYRING.parent.mkdir(parents=True, exist_ok=True)
    ok, err = _fetch(TAILSCALE_KEY_URL, TAILSCALE_KEYRING, resolved)
    if not ok:
        print(f"failed to download the Tailscale GPG key: {err}", file=sys.stderr)
        return 1

    TAILSCALE_APT_LIST.parent.mkdir(parents=True, exist_ok=True)
    TAILSCALE_APT_LIST.write_text(TAILSCALE_APT_ENTRY)

    res = _run([*apt, "update"])
    if not res.ok:
        print(res.err or "apt-get update failed", file=sys.stderr)
        return 1
    res = _run([*apt, "install", "-y", "tailscale"])
    if not res.ok:
        print(res.err or "apt-get install failed", file=sys.stderr)
        return 1

    _systemctl("enable", "--now", "tailscaled")
    if resolved and _ensure_tailscale_proxy(resolved):
        print(f"configured tailscaled to use proxy {resolved} and restarted it")
    print("tailscale installed; the tailscaled service is running")
    print("next: sudo ghostdesk tunnel ts-up")
    return 0


def ts_up(cfg: GhostDeskConfig, hostname: str = DEFAULT_HOSTNAME, proxy: str = "") -> int:
    """Log this node into the tailnet (`tailscale up`), keeping the host DNS intact."""
    _require_root("ghostdesk tunnel ts-up")
    ts = tailscale_bin()
    if not ts:
        raise SystemExit("tailscale is not installed; run: sudo ghostdesk tunnel ts-install")

    resolved = _resolve_proxy(cfg, proxy)
    _persist_proxy(cfg, proxy)
    if resolved and _ensure_tailscale_proxy(resolved):
        print(f"configured tailscaled to use proxy {resolved} and restarted it")

    name = str(hostname or "").strip() or DEFAULT_HOSTNAME
    print(f"logging in to Tailscale as node {name!r} ...")
    print(
        "Open the authorization URL printed below in a browser; if the terminal "
        "does not show one, rerun this command from an interactive shell."
    )
    # inherit: tailscale needs the real TTY to detect interactivity, print the
    # auth URL and wait for the browser callback. --accept-dns=false keeps the
    # host's own resolver untouched.
    res = _run([ts, "up", f"--hostname={name}", "--accept-dns=false"], inherit=True)
    if res.code != 0:
        print("tailscale up failed; see the output above", file=sys.stderr)
        return res.code

    print(f"logged in: {ts_url() or '(run `ghostdesk tunnel status` to see the node name)'}")
    print("next: sudo ghostdesk tunnel ts-serve")
    return 0


def ts_serve(cfg: GhostDeskConfig, port: int = 0) -> int:
    """Expose the local gateway through Tailscale Funnel and persist the result."""
    _require_root("ghostdesk tunnel ts-serve")
    ts = tailscale_bin()
    if not ts:
        raise SystemExit("tailscale is not installed; run: sudo ghostdesk tunnel ts-install")

    status = ts_status()
    backend = str(status.get("BackendState") or "")
    if backend != "Running":
        print(
            f"tailscale is not logged in (BackendState={backend or 'unknown'}); "
            "run: sudo ghostdesk tunnel ts-up",
            file=sys.stderr,
        )
        return 1

    target_port = int(port or cfg.gateway_port)
    print(f"enabling Funnel: https://<node>.ts.net -> http://127.0.0.1:{target_port}")
    res = _run([ts, "funnel", "--bg", str(target_port)], inherit=True)
    if res.code != 0:
        print(FUNNEL_ADMIN_HINT, file=sys.stderr)
        return res.code

    dns = dns_name_from_status(status) or cfg.tunnel_hostname
    cfg.tunnel_mode = "tailscale"
    if dns:
        cfg.tunnel_hostname = dns
    cfg.save()

    url = ts_url() or (f"https://{dns}" if dns else "")
    print("")
    if url:
        print(f"Funnel is live: {url}")
        print(f"smoke test: curl {url}/healthz")
    else:
        print("Funnel is live, but the node name is unknown; run: ghostdesk tunnel status")
    if str(cfg.gateway_host) not in ("127.0.0.1", "localhost", "::1"):
        print(
            f"note: the gateway is bound to {cfg.gateway_host}; Funnel proxies to "
            f"127.0.0.1:{target_port}, so run `ghostdesk gateway --host 127.0.0.1`.",
            file=sys.stderr,
        )
    return 0


# ---------------------------------------------------------------------------
# Cloudflare Tunnel commands
# ---------------------------------------------------------------------------


def _write_if_changed(path: Path, text: str, mode: int) -> bool:
    """Write `text` to `path` only when it differs; True when (re)written."""
    try:
        if path.is_file() and path.read_text(encoding="utf-8") == text:
            try:
                path.chmod(mode)
            except OSError:
                pass
            return False
    except OSError:  # pragma: no cover - unreadable file, rewrite below
        pass
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    try:
        path.chmod(mode)
    except OSError:  # pragma: no cover - exotic filesystem
        pass
    return True


def _normalize_hostname(value: str) -> str:
    """`https://host.example.com/` -> `host.example.com` (no scheme/path/dot)."""
    text = str(value or "").strip()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0].strip()
    return text.rstrip(".")


def _stop_service(unit: Path, service: str) -> bool:
    """Stop + disable `service` when its unit file exists; True if touched."""
    if not unit.is_file():
        return False
    _systemctl("disable", "--now", service)
    print(f"stopped {service}")
    return True


def print_tunnel_config(cfg: GhostDeskConfig) -> None:
    """Print the persisted tunnel section (what `cf-*` commands will use)."""
    print("tunnel config:")
    print(f"  mode     : {cfg.tunnel_mode or '-'}")
    print(f"  hostname : {cfg.tunnel_hostname or '-'}")
    print(f"  cf name  : {cfg.tunnel_cf_name or '-'}")
    print(f"  cf id    : {cfg.tunnel_cf_id or '-'}")
    print(f"  protocol : {cfg.tunnel_cf_protocol or '-'}")
    print(f"  proxy    : {cfg.tunnel_proxy or '-'}")


def _cf_protocol(cfg: GhostDeskConfig, protocol: str | None) -> str:
    """Resolve the cloudflared transport from the CLI flag or the saved config."""
    value = str(
        (cfg.tunnel_cf_protocol if protocol is None else protocol) or ""
    ).strip().lower()
    if value not in VALID_TUNNEL_CF_PROTOCOLS:
        raise SystemExit(
            f"invalid cloudflared protocol {value!r}; expected one of {VALID_TUNNEL_CF_PROTOCOLS}"
        )
    return value


def configure_tunnel(
    cfg: GhostDeskConfig,
    *,
    mode: str | None = None,
    hostname: str | None = None,
    name: str | None = None,
    protocol: str | None = None,
    proxy: str | None = None,
) -> int:
    """Persist the `tunnel_*` config fields (never needs root).

    Only non-None arguments are touched, so `ghostdesk tunnel config
    --protocol http2` changes exactly one field. Values are validated with
    the same rules `GhostDeskConfig.__post_init__` enforces, then written
    through `save()` under the config lock so a concurrent writer's fields
    survive.
    """
    updates: dict[str, str] = {}
    if mode is not None:
        wanted_mode = str(mode).strip().lower()
        if wanted_mode not in VALID_TUNNEL_MODES:
            raise SystemExit(
                f"invalid tunnel mode {mode!r}; expected one of {VALID_TUNNEL_MODES}"
            )
        updates["tunnel_mode"] = wanted_mode
    if hostname is not None:
        updates["tunnel_hostname"] = _normalize_hostname(hostname)
    if name is not None:
        wanted_name = str(name).strip()
        if not wanted_name:
            raise SystemExit("--name must not be empty")
        updates["tunnel_cf_name"] = wanted_name
    if protocol is not None:
        wanted_proto = str(protocol).strip().lower()
        if wanted_proto not in VALID_TUNNEL_CF_PROTOCOLS:
            raise SystemExit(
                f"invalid cloudflared protocol {protocol!r}; "
                f"expected one of {VALID_TUNNEL_CF_PROTOCOLS}"
            )
        updates["tunnel_cf_protocol"] = wanted_proto
    if proxy is not None:
        updates["tunnel_proxy"] = str(proxy).strip()

    with cfg.locked():
        cfg.reload()
        for key, value in updates.items():
            setattr(cfg, key, value)
        if updates:
            cfg.save()

    print_tunnel_config(cfg)
    if not updates:
        print("(nothing changed)")
    return 0


def cf_install(cfg: GhostDeskConfig, *, proxy: str | None = None) -> int:
    """Install cloudflared from its official GitHub release .deb."""
    _require_root("ghostdesk tunnel cf-install")
    existing = cloudflared_bin()
    if existing:
        print(f"cloudflared is already installed: {existing}")
        print("next: ghostdesk tunnel cf-login")
        return 0

    arch = CLOUDFLARED_ARCHES.get(platform.machine())
    if not arch:
        raise SystemExit(
            f"unsupported architecture {platform.machine()!r}: install cloudflared manually"
        )

    resolved = _resolve_proxy(cfg, proxy or "")
    _persist_proxy(cfg, proxy or "")
    url = CLOUDFLARED_DEB_URL.format(arch=arch)
    # Unique temp dir: never collide with a concurrent install or with the
    # gemini-task-agent style fixed /tmp/cloudflared.deb path.
    workdir = Path(tempfile.mkdtemp(prefix="ghostdesk-cloudflared-"))
    deb = workdir / f"cloudflared-linux-{arch}.deb"
    print(f"downloading {url}")
    try:
        ok, err = _fetch(url, deb, resolved)
        if not ok:
            print(f"failed to download cloudflared: {err}", file=sys.stderr)
            return 1
        res = _run(["dpkg", "-i", str(deb)])
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    if not res.ok:
        print(
            (res.err or "").strip() or (res.out or "").strip() or "dpkg -i failed",
            file=sys.stderr,
        )
        return 1
    print(f"cloudflared installed: {cloudflared_bin() or '(check PATH)'}")
    print("next: ghostdesk tunnel cf-login")
    return 0


def cf_login(cfg: GhostDeskConfig, *, force: bool = False) -> int:
    """Authorize a Cloudflare account (interactive browser flow) as the operator."""
    cf = cloudflared_bin()
    if not cf:
        raise SystemExit(
            "cloudflared is not installed; run: sudo ghostdesk tunnel cf-install"
        )
    cert = cf_cert_path()
    if cert.is_file() and not force:
        print(f"already authorized: {cert} (rerun with --force to re-authorize)")
        print("next: sudo ghostdesk tunnel cf-setup --hostname <fqdn>")
        return 0

    user = _invoking_user()[0]
    print(
        f"authorizing Cloudflare as {user!r}: pick the zone for this tunnel in the "
        "browser window cloudflared opens, then come back here"
    )
    # inherit: cloudflared prints the authorization URL, opens the browser and
    # waits for the callback, so it needs the real TTY.
    res = _as_user([cf, "tunnel", "login"], inherit=True)
    if res.code != 0:
        print("cloudflared tunnel login failed; see the output above", file=sys.stderr)
        return int(res.code)
    print(f"authorized: {cert}")
    print("next: sudo ghostdesk tunnel cf-setup --hostname <fqdn>")
    return 0


def _cf_tunnel_list() -> list[dict[str, Any]]:
    """`cloudflared tunnel list` as JSON (both output-flag spellings)."""
    cf = cloudflared_bin()
    if not cf:
        return []
    for flag in (["--output", "json"], ["-o", "json"]):
        res = _as_user([cf, "tunnel", "list", *flag])
        text = (res.out or "").strip()
        if not res.ok or not text.startswith("["):
            continue
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            continue
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
    return []


def _cf_find_tunnel(name: str) -> dict[str, Any] | None:
    wanted = str(name or "").strip()
    if not wanted:
        return None
    for tunnel in _cf_tunnel_list():
        if str(tunnel.get("name") or "").strip() == wanted:
            return tunnel
    return None


def _cf_route_dns(cf: str, name: str, hostname: str) -> CommandResult:
    """Create the DNS CNAME, overwriting a stale record when supported.

    `--overwrite-dns` exists on this host's cloudflared 2026.12.0; older
    builds reject the flag, so retry without it when the binary complains.
    """
    res = _as_user([cf, "tunnel", "route", "dns", "--overwrite-dns", name, hostname])
    if res.ok:
        return res
    text = f"{res.err} {res.out}".lower()
    if "flag" in text or "unknown" in text or "usage" in text:
        return _as_user([cf, "tunnel", "route", "dns", name, hostname])
    return res


def _cf_config_text(
    tunnel_id: str, creds: Path, hostname: str, port: int, protocol: str
) -> str:
    lines = [f"tunnel: {tunnel_id}", f"credentials-file: {creds}"]
    if protocol and protocol != "auto":
        lines.append(f"protocol: {protocol}")
    lines += [
        "",
        "ingress:",
        f"  - hostname: {hostname}",
        f"    service: http://127.0.0.1:{int(port)}",
        "  - service: http_status:404",
    ]
    return "\n".join(lines) + "\n"


def _cf_unit_text(cf: str) -> str:
    return (
        "[Unit]\n"
        "Description=Cloudflare Tunnel for GhostDesk\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"ExecStart={cf} --no-autoupdate --config {CLOUDFLARED_CONFIG} tunnel run\n"
        "Restart=always\n"
        "RestartSec=2\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def _cf_quick_unit_text(cf: str, port: int, protocol: str) -> str:
    proto_arg = f" --protocol {protocol}" if protocol and protocol != "auto" else ""
    return (
        "[Unit]\n"
        "Description=Cloudflare Quick Tunnel for GhostDesk\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"ExecStart={cf} --no-autoupdate --metrics {CLOUDFLARED_QUICK_METRICS}"
        f"{proto_arg} tunnel --url http://127.0.0.1:{int(port)}\n"
        "Restart=always\n"
        "RestartSec=2\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def cf_setup(
    cfg: GhostDeskConfig,
    *,
    hostname: str | None = None,
    name: str | None = None,
    protocol: str | None = None,
    skip_dns: bool = False,
) -> int:
    """Attach (or create) a named Cloudflare tunnel and run it under systemd."""
    _require_root("ghostdesk tunnel cf-setup")
    cf = cloudflared_bin()
    if not cf:
        raise SystemExit(
            "cloudflared is not installed; run: sudo ghostdesk tunnel cf-install"
        )
    cert = cf_cert_path()
    if not cert.is_file():
        raise SystemExit(
            f"missing Cloudflare certificate {cert}: run `ghostdesk tunnel cf-login` first"
        )

    target = _normalize_hostname(hostname or cfg.tunnel_hostname)
    if not target:
        raise SystemExit(
            "a public hostname is required: "
            "sudo ghostdesk tunnel cf-setup --hostname office.example.com"
        )
    tunnel_name = (
        str(name or cfg.tunnel_cf_name or DEFAULT_CF_TUNNEL_NAME).strip()
        or DEFAULT_CF_TUNNEL_NAME
    )
    proto = _cf_protocol(cfg, protocol)

    tunnel = _cf_find_tunnel(tunnel_name)
    if tunnel is None:
        print(f"creating Cloudflare tunnel {tunnel_name!r} ...")
        res = _as_user([cf, "tunnel", "create", tunnel_name])
        if not res.ok:
            print(
                (res.err or "").strip()
                or (res.out or "").strip()
                or "cloudflared tunnel create failed",
                file=sys.stderr,
            )
            return 1
        tunnel = _cf_find_tunnel(tunnel_name)
        if tunnel is None:
            raise SystemExit(
                "the tunnel was created but is not listed; check `cloudflared tunnel list`"
            )
    tunnel_id = str(tunnel.get("id") or tunnel.get("uuid") or "").strip()
    if not tunnel_id:
        raise SystemExit("could not read the tunnel id from `cloudflared tunnel list`")

    if skip_dns:
        print(f"skipping the DNS route for {target} (--skip-dns)")
    else:
        print(f"routing DNS {target} -> {tunnel_name} ({tunnel_id}) ...")
        res = _cf_route_dns(cf, tunnel_name, target)
        if not res.ok:
            print(
                (res.err or "").strip()
                or (res.out or "").strip()
                or "cloudflared tunnel route dns failed",
                file=sys.stderr,
            )
            return 1

    source = cf_user_cloudflared_dir() / f"{tunnel_id}.json"
    if not source.is_file():
        raise SystemExit(
            f"missing tunnel credentials {source}: run `ghostdesk tunnel cf-login`, "
            "then retry the setup"
        )
    CLOUDFLARED_CREDS_DIR.mkdir(parents=True, exist_ok=True)
    try:
        CLOUDFLARED_CREDS_DIR.chmod(0o700)
    except OSError:  # pragma: no cover - exotic filesystem
        pass
    creds = CLOUDFLARED_CREDS_DIR / f"{tunnel_id}.json"
    shutil.copyfile(source, creds)
    try:
        creds.chmod(0o600)
    except OSError:  # pragma: no cover - exotic filesystem
        pass

    if _write_if_changed(
        CLOUDFLARED_CONFIG,
        _cf_config_text(tunnel_id, creds, target, int(cfg.gateway_port), proto),
        0o644,
    ):
        print(f"wrote {CLOUDFLARED_CONFIG}")
    if _write_if_changed(CLOUDFLARED_UNIT, _cf_unit_text(cf), 0o644):
        print(f"wrote {CLOUDFLARED_UNIT}")

    # The two modes are mutually exclusive: never leave the quick tunnel
    # running against the same fixed hostname.
    _stop_service(CLOUDFLARED_QUICK_UNIT, CLOUDFLARED_QUICK_SERVICE)
    _systemctl("daemon-reload")
    _systemctl("enable", "--now", CLOUDFLARED_SERVICE)

    cfg.tunnel_mode = "cloudflare"
    cfg.tunnel_hostname = target
    cfg.tunnel_cf_name = tunnel_name
    cfg.tunnel_cf_id = tunnel_id
    cfg.tunnel_cf_protocol = proto
    cfg.save()

    print("")
    print("Cloudflare tunnel is configured:")
    print("  mode     : cloudflare")
    print(f"  tunnel   : {tunnel_name} ({tunnel_id})")
    print(f"  domain   : https://{target}")
    print(f"  upstream : http://127.0.0.1:{int(cfg.gateway_port)}")
    print(f"  protocol : {proto or '(cloudflared default)'}")
    print(f"  service  : {CLOUDFLARED_SERVICE}")
    print(f"smoke test: curl https://{target}/healthz")
    if str(cfg.gateway_host) not in ("127.0.0.1", "localhost", "::1"):
        print(
            f"note: the gateway is bound to {cfg.gateway_host}; cloudflared proxies to "
            f"127.0.0.1:{cfg.gateway_port}, so run `ghostdesk gateway --host 127.0.0.1`.",
            file=sys.stderr,
        )
    return 0


def cf_quick(cfg: GhostDeskConfig, *, protocol: str | None = None) -> int:
    """Run a throwaway `*.trycloudflare.com` tunnel (no owned domain needed)."""
    _require_root("ghostdesk tunnel cf-quick")
    cf = cloudflared_bin()
    if not cf:
        raise SystemExit(
            "cloudflared is not installed; run: sudo ghostdesk tunnel cf-install"
        )
    proto = _cf_protocol(cfg, protocol)
    port = int(cfg.gateway_port)

    if _write_if_changed(
        CLOUDFLARED_QUICK_UNIT, _cf_quick_unit_text(cf, port, proto), 0o644
    ):
        print(f"wrote {CLOUDFLARED_QUICK_UNIT}")
    _stop_service(CLOUDFLARED_UNIT, CLOUDFLARED_SERVICE)
    _systemctl("daemon-reload")
    _systemctl("enable", "--now", CLOUDFLARED_QUICK_SERVICE)

    cfg.tunnel_mode = "cloudflare-quick"
    cfg.tunnel_cf_protocol = proto
    cfg.save()

    print("waiting for Cloudflare to hand out a quick-tunnel address (up to 30 s) ...")
    host = quick_url(cfg)
    if not host:
        print(
            "no quick-tunnel address yet; rerun `ghostdesk tunnel status` in a few seconds",
            file=sys.stderr,
        )
        print(f"logs: journalctl -u {CLOUDFLARED_QUICK_SERVICE} -n 50")
        return 1

    cfg.tunnel_hostname = host
    cfg.save()
    print("")
    print("quick tunnel is live:")
    print(f"  url      : https://{host}")
    print(f"  upstream : http://127.0.0.1:{port}")
    print("  note     : the random hostname changes whenever the service restarts")
    print(f"smoke test: curl https://{host}/healthz")
    return 0



def tunnel_status(cfg: GhostDeskConfig) -> int:
    """Print Tailscale Funnel and Cloudflare Tunnel state (never raises)."""
    ts = tailscale_bin()
    ts_public = ""
    if not ts:
        print("tailscale   : not installed (sudo ghostdesk tunnel ts-install)")
    else:
        status = ts_status()
        backend = str(status.get("BackendState") or "unknown")
        ts_public = ts_url() or ""
        print(
            f"tailscale   : {backend}  {ts_public or '(not logged in / no node name)'}  "
            f"funnel={'on' if funnel_active() else 'off'}"
        )

    cf = cloudflared_bin()
    if not cf:
        print("cloudflared : not installed (sudo ghostdesk tunnel cf-install)")
    else:
        cert = cf_cert_path()
        cert_state = (
            f"present ({cert})"
            if cert.is_file()
            else f"missing ({cert}; run: ghostdesk tunnel cf-login)"
        )
        print(f"cloudflared : {cf}  cert={cert_state}")
    print(f"cf named    : {_unit_state(CLOUDFLARED_SERVICE)}  service={CLOUDFLARED_SERVICE}")
    print(f"cf quick    : {_unit_state(CLOUDFLARED_QUICK_SERVICE)}  service={CLOUDFLARED_QUICK_SERVICE}")

    host = cfg.tunnel_hostname
    if cfg.tunnel_mode == "cloudflare-quick":
        # The random hostname rotates whenever the service restarts: prefer the
        # live metrics value, then the cached one, then the saved config.
        host = _quick_hostname_once() or _cached_quick_url(cfg) or host
    print(
        f"config      : mode={cfg.tunnel_mode or '-'} host={host or '-'} "
        f"cf_name={cfg.tunnel_cf_name or '-'} protocol={cfg.tunnel_cf_protocol or '-'}"
    )
    if cfg.tunnel_cf_id:
        print(f"cf tunnel id: {cfg.tunnel_cf_id}")
    if cfg.tunnel_proxy:
        print(f"proxy       : {cfg.tunnel_proxy}")
    url = (
        f"https://{host}"
        if host and str(cfg.tunnel_mode).startswith("cloudflare")
        else ts_public
    )
    if url:
        print(f"smoke test  : curl {url}/healthz")
    return 0


def _cf_teardown(cfg: Any) -> bool:
    """Stop + delete GhostDesk's cloudflared units/config/cache; True if changed."""
    changed = False
    for unit, service in (
        (CLOUDFLARED_UNIT, CLOUDFLARED_SERVICE),
        (CLOUDFLARED_QUICK_UNIT, CLOUDFLARED_QUICK_SERVICE),
    ):
        if not unit.is_file():
            continue
        _systemctl("disable", "--now", service)
        try:
            unit.unlink()
        except OSError:  # pragma: no cover - exotic filesystem
            pass
        print(f"removed {service}")
        changed = True
    if CLOUDFLARED_CONFIG.is_file():
        try:
            CLOUDFLARED_CONFIG.unlink()
        except OSError:  # pragma: no cover - exotic filesystem
            pass
        print(f"removed {CLOUDFLARED_CONFIG}")
        changed = True
    cache = quick_url_cache_path(cfg)
    if cache.is_file():
        try:
            cache.unlink()
        except OSError:  # pragma: no cover - exotic filesystem
            pass
        changed = True
    if changed:
        _systemctl("daemon-reload")
    return changed


def tunnel_uninstall(cfg: GhostDeskConfig, *, target: str = "all") -> int:
    """Stop the Tailscale Funnel and/or Cloudflare Tunnel and clear the config.

    `target` scopes the teardown so one backend can be removed without
    touching the other: "all" (default, the original behaviour),
    "tailscale" or "cloudflare". Only GhostDesk's own units are touched --
    a co-installed `cloudflared.service` / `cloudflared-quick.service`
    (e.g. gemini-task-local-agent's) is never stopped or deleted.
    """
    if target not in ("all", "tailscale", "cloudflare"):
        raise SystemExit(
            f"invalid target {target!r}; expected one of ('all', 'tailscale', 'cloudflare')"
        )
    _require_root("ghostdesk tunnel uninstall")

    if target in ("all", "tailscale"):
        ts = tailscale_bin()
        if ts:
            _run([ts, "funnel", "off"])
            _run([ts, "serve", "reset"])
        else:
            print("tailscale is not installed; clearing only the GhostDesk config")
    if target in ("all", "cloudflare") and not _cf_teardown(cfg):
        print("no GhostDesk Cloudflare tunnel artefacts to remove")

    cleared = False
    if target == "all":
        cfg.tunnel_mode = ""
        cfg.tunnel_hostname = ""
        cleared = True
    elif target == "cloudflare" and cfg.tunnel_mode in ("cloudflare", "cloudflare-quick"):
        cfg.tunnel_mode = ""
        cfg.tunnel_hostname = ""
        cfg.tunnel_cf_id = ""
        cleared = True
    elif target == "tailscale" and cfg.tunnel_mode == "tailscale":
        cfg.tunnel_mode = ""
        cfg.tunnel_hostname = ""
        cleared = True
    if cleared:
        cfg.save()

    if target in ("all", "tailscale"):
        print("Funnel disabled and serve config reset; tunnel settings cleared")
        print("Tailscale itself stays installed (proxy drop-in kept); remove it with apt if undesired")
    if target in ("all", "cloudflare"):
        print("Cloudflare Tunnel services stopped/removed; the cloudflared binary stays installed")
    return 0


# `uninstall(cfg, target=...)` / `status(cfg)` aliases: mirror the command
# names used by the CLI and the reference implementation.
uninstall = tunnel_uninstall
status = tunnel_status

