"""GhostDesk Host Control Plane CLI (`ghostdesk`)."""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path
import sys
from typing import Any

import uvicorn

from . import oauth, tunnel
from .config import (
    ENV_NAME_RE,
    VALID_ENV_BACKENDS,
    VALID_GPU_MODES,
    VALID_RUNTIME_DRIVERS,
    VALID_TUNNEL_CF_PROTOCOLS,
    VALID_TUNNEL_MODES,
    VALID_VNC_BACKENDS,
    SandboxEnvConfig,
    load_config,
    resolve_config_path,
)
from .container import resolve_driver, run_system_doctor
from .gateway import create_gateway_app
from .mcp_env_tools import purge_env_runtime, remove_env_workspace
from .mcp_format import _scrub_token_text
from .mcp_tools import run_stdio_server
from .profiles import ProfileManager


def _print_json(data: Any) -> None:
    sys.stdout.write(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    sys.stdout.flush()


def _parse_env_list(raw: str) -> list[str]:
    return [part.strip() for part in str(raw or "").split(",") if part.strip()]


# Exact option strings that must never be swallowed as a --claim-token
# value when that option's value is omitted (real token_urlsafe claim
# tokens are 43 chars, never any of these).
_CLAIM_TOKEN_KNOWN_OPTIONS = frozenset(
    {"--claim-token", "--confirm", "--driver", "--force", "--help", "-h", "--"}
)


def _rewrite_claim_token_argv(argv: list[str] | None) -> list[str]:
    """Rewrite `--claim-token -<token>` to `--claim-token=-<token>`.

    A token_urlsafe claim token starting with '-' (~1/64 of tokens)
    makes argparse reject the space form ("expected one argument"),
    while the hints printed that broken space form. The equals form
    always parses, so rewrite just this option's dash-leading value
    before parsing; every other argument (negative numbers, other
    options) is left untouched.
    """
    raw = list(sys.argv[1:] if argv is None else argv)
    out: list[str] = []
    i = 0
    while i < len(raw):
        arg = raw[i]
        nxt = raw[i + 1] if i + 1 < len(raw) else None
        if (
            arg == "--claim-token"
            and nxt is not None
            and nxt.startswith("-")
            and nxt not in _CLAIM_TOKEN_KNOWN_OPTIONS
        ):
            out.append(f"--claim-token={nxt}")
            i += 2
            continue
        out.append(arg)
        i += 1
    return out


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ghostdesk",
        description="GhostDesk Host Control Plane, OAuth 2.1 MCP Gateway & Web Desktop Console CLI",
    )
    parser.add_argument("--config", help="Optional path to GhostDesk config.toml", default=None)

    sub = parser.add_subparsers(dest="subcommand", required=True)

    # ghostdesk up
    p_up = sub.add_parser("up", help="Start the GhostDesk headless GPU desktop sandbox")
    p_up.add_argument("--driver", choices=VALID_RUNTIME_DRIVERS, default=None)
    p_up.add_argument("--gpu", choices=VALID_GPU_MODES, default=None)
    p_up.add_argument("--port", type=int, default=None, help="Gateway port override")
    p_up.add_argument("--env", default="", help="Target environment name (default: the configured default env)")

    # ghostdesk down
    p_down = sub.add_parser("down", help="Stop the GhostDesk sandbox")
    p_down.add_argument("--driver", choices=VALID_RUNTIME_DRIVERS, default=None)
    p_down.add_argument("--env", default="", help="Target environment name (default: the configured default env)")

    # ghostdesk status
    p_status = sub.add_parser("status", help="Inspect sandbox runtime and daemon health")
    p_status.add_argument("--driver", choices=VALID_RUNTIME_DRIVERS, default=None)
    p_status.add_argument("--env", default="", help="Target environment name (default: the configured default env)")

    # ghostdesk gateway
    p_gw = sub.add_parser("gateway", help="Run the unified OAuth 2.1 MCP + Web Desktop Console FastAPI gateway")
    p_gw.add_argument("--host", default=None, help="Bind host (default 127.0.0.1)")
    p_gw.add_argument("--port", type=int, default=None, help="Bind port (default 18080)")
    p_gw.add_argument(
        "--ssl-certfile",
        default=None,
        help="Optional TLS certificate chain for direct HTTPS mode (requires --ssl-keyfile)",
    )
    p_gw.add_argument(
        "--ssl-keyfile",
        default=None,
        help="Optional TLS private key for direct HTTPS mode (requires --ssl-certfile)",
    )

    # ghostdesk api-key {create,list,revoke,rotate}
    p_key = sub.add_parser(
        "api-key",
        help="Manage Ed25519 HTTPS API keys (public keys live in state_dir/api_keys.json)",
    )
    k_sub = p_key.add_subparsers(dest="api_key_action", required=True)
    k_create = k_sub.add_parser(
        "create",
        help="Generate a keypair, register the public key and write the 0600 private PEM",
    )
    k_create.add_argument("--label", default="", help="Human label; also the key-id prefix (default gd)")
    k_create.add_argument(
        "--allowed-envs",
        default="",
        help="Comma-separated environment allowlist (default: * = every env)",
    )
    k_create.add_argument(
        "--key-out",
        default="",
        help="Private key PEM path (default ~/.config/ghostdesk/keys/<key_id>.pem)",
    )
    k_create.add_argument(
        "--keys-dir",
        default="",
        help="Directory for the default private key path (overrides ~/.config/ghostdesk/keys)",
    )
    k_sub.add_parser("list", help="List registered API keys with their status")
    k_revoke = k_sub.add_parser("revoke", help="Disable an API key by id (kept for audit)")
    k_revoke.add_argument("key_id", help="Key id, e.g. gd-20260101-deadbeef")
    k_rotate = k_sub.add_parser(
        "rotate",
        help="Disable a key and register a fresh one with the same envs/label",
    )
    k_rotate.add_argument("key_id", help="Key id to rotate")
    k_rotate.add_argument(
        "--key-out",
        default="",
        help="Private key PEM path for the NEW key (default ~/.config/ghostdesk/keys/<new_id>.pem)",
    )
    k_rotate.add_argument(
        "--keys-dir",
        default="",
        help="Directory for the default private key path (overrides ~/.config/ghostdesk/keys)",
    )

    # ghostdesk config {path,show}
    p_config = sub.add_parser(
        "config", help="Show the resolved config file path or the effective config"
    )
    p_config.add_argument("action", choices=("path", "show"), nargs="?", default="path")
    p_config.add_argument("--json", action="store_true", help="Emit JSON for `path`")

    # ghostdesk tunnel {config,cf-*,ts-*,status,uninstall}
    p_tunnel = sub.add_parser(
        "tunnel",
        help="Expose the gateway publicly through Tailscale Funnel or Cloudflare Tunnel",
    )
    t_sub = p_tunnel.add_subparsers(dest="tunnel_action", required=True)
    t_config = t_sub.add_parser(
        "config",
        help="Set the tunnel section of config.toml (no root needed); only given flags change",
    )
    t_config.add_argument(
        "--mode",
        choices=VALID_TUNNEL_MODES,
        default=None,
        help="Tunnel backend ('' disables it)",
    )
    t_config.add_argument("--hostname", default=None, help="Public DNS name, e.g. desk.example.com")
    t_config.add_argument(
        "--name", default=None, help="Cloudflare tunnel name in your account (default ghostdesk)"
    )
    t_config.add_argument(
        "--protocol",
        choices=VALID_TUNNEL_CF_PROTOCOLS,
        default=None,
        help="cloudflared transport ('' or auto = binary default)",
    )
    t_config.add_argument(
        "--proxy", default=None, help="HTTP proxy for the tunnel service ('' clears it)"
    )
    t_cf_install = t_sub.add_parser(
        "cf-install",
        help="Install cloudflared from the official GitHub release .deb",
    )
    t_cf_install.add_argument(
        "--proxy",
        default="",
        help="HTTP proxy for the download (default: config tunnel_proxy / env)",
    )
    t_cf_login = t_sub.add_parser(
        "cf-login",
        help="Authorize a Cloudflare account in the browser (interactive; writes ~/.cloudflared/cert.pem)",
    )
    t_cf_login.add_argument(
        "--force", action="store_true", help="Re-authorize even when cert.pem already exists"
    )
    t_cf_setup = t_sub.add_parser(
        "cf-setup",
        help="Create/attach a named Cloudflare tunnel, route DNS and run it as a systemd unit",
    )
    t_cf_setup.add_argument(
        "--hostname",
        default=None,
        help="Public hostname in your zone (default: config tunnel_hostname)",
    )
    t_cf_setup.add_argument(
        "--name", default=None, help="Cloudflare tunnel name (default: config tunnel_cf_name)"
    )
    t_cf_setup.add_argument(
        "--protocol",
        choices=VALID_TUNNEL_CF_PROTOCOLS,
        default=None,
        help="cloudflared transport (default: config tunnel_cf_protocol)",
    )
    t_cf_setup.add_argument(
        "--skip-dns",
        action="store_true",
        help="Do not create the DNS CNAME (route it yourself)",
    )
    t_cf_quick = t_sub.add_parser(
        "cf-quick",
        help="Run a throwaway *.trycloudflare.com tunnel (no owned domain needed)",
    )
    t_cf_quick.add_argument(
        "--protocol",
        choices=VALID_TUNNEL_CF_PROTOCOLS,
        default=None,
        help="cloudflared transport (default: config tunnel_cf_protocol)",
    )
    t_install = t_sub.add_parser(
        "ts-install",
        help="Install Tailscale from the Ubuntu apt repo and enable the tailscaled service",
    )
    t_install.add_argument(
        "--proxy",
        default="",
        help="HTTP proxy for apt/curl and the tailscaled unit (default: config tunnel_proxy / env)",
    )
    t_up = t_sub.add_parser(
        "ts-up",
        help="Log this node into the tailnet (interactive; prints the browser auth URL)",
    )
    t_up.add_argument(
        "--hostname",
        default=tunnel.DEFAULT_HOSTNAME,
        help=f"Tailnet node name (default {tunnel.DEFAULT_HOSTNAME})",
    )
    t_up.add_argument(
        "--proxy",
        default="",
        help="HTTP proxy for tailscaled to reach the control plane (default: config tunnel_proxy / env)",
    )
    t_serve = t_sub.add_parser(
        "ts-serve",
        help="Enable Funnel to the local gateway port and print the public URL",
    )
    t_serve.add_argument(
        "--port",
        type=int,
        default=0,
        help="Local gateway port to expose (default: cfg.gateway_port)",
    )
    t_sub.add_parser(
        "status",
        help="Show tailscaled/cloudflared state, public URLs and service status",
    )
    t_uninstall = t_sub.add_parser(
        "uninstall",
        help="Stop the tunnel backend(s) and clear the tunnel settings",
    )
    t_uninstall.add_argument(
        "--target",
        choices=("all", "tailscale", "cloudflare"),
        default="all",
        help="Which tunnel backend to tear down (default all)",
    )

    # ghostdesk ui
    p_ui = sub.add_parser("ui", help="Issue a one-time bootstrap token and print the authenticated /ui URL")
    p_ui.add_argument("--env", default="", help="Target environment name (default: the configured default env)")
    p_ui.add_argument("--host", default=None)
    p_ui.add_argument("--port", type=int, default=None)
    p_ui.add_argument(
        "--ttl",
        type=int,
        default=600,
        help="Bootstrap token validity in seconds (default 600; bootstrap URL token only — "
        "after exchange, the /ui session cookie lasts 12h)",
    )
    p_ui.add_argument("--json", action="store_true", help="Output JSON instead of plain URL")

    # ghostdesk mcp-client {create,list,revoke,delete,prune}
    p_mcp = sub.add_parser(
        "mcp-client",
        help="Manage global OAuth 2.1 MCP client credentials (all environments by default)",
    )
    p_mcp.add_argument("action", choices=("create", "list", "revoke", "delete", "prune"))
    p_mcp.add_argument(
        "--allow-env",
        default="",
        help=(
            "Comma-separated environments visible to this client "
            "(default: every environment, i.e. '*')"
        ),
    )
    p_mcp.add_argument("--label", default="", help="Human-readable client label")
    p_mcp.add_argument(
        "--redirect-uri",
        action="append",
        default=None,
        help=(
            "Registered redirect URI for action=create (repeatable): an exact URI "
            "or an https://host/path/* prefix pattern"
        ),
    )
    p_mcp.add_argument(
        "--client-id", default="", help="Client ID for action=revoke/delete"
    )
    p_mcp.add_argument(
        "--all",
        action="store_true",
        help="For action=list: include disabled/revoked clients (hidden by default)",
    )
    p_mcp.add_argument(
        "target_id", nargs="?", default="", help="Positional client_id for revoke/delete"
    )

    # ghostdesk env {list,add,stop,delete,unlock}
    p_env = sub.add_parser(
        "env",
        help="Host-side environment governance (list/add/stop/delete/unlock)",
    )
    p_env.add_argument("action", choices=("list", "add", "stop", "delete", "unlock"))
    p_env.add_argument("name", nargs="?", default="", help="Target environment name")
    p_env.add_argument(
        "--confirm",
        default="",
        help="For delete: must exactly equal the environment name",
    )
    p_env.add_argument(
        "--force",
        action="store_true",
        help=(
            "Host override: for `env unlock`, release the lock without a token; "
            "for `env stop`, stop the container AND force-release its lock. "
            "Without --force, `env stop` refuses while a real env lock is held "
            "(it only claim-placeholders an unlocked env, like MCP env_stop)"
        ),
    )
    p_env.add_argument(
        "--claim-token",
        default="",
        help=(
            "Retry token from a previous failed `env stop`/`env delete` response "
            "(its `claim_token` field): re-arms the retained same-client claim "
            "for local-stdio; without it an active claim refuses env_locked"
        ),
    )
    p_env.add_argument(
        "--keep-lock",
        "--no-release-lock",
        dest="keep_lock",
        action="store_true",
        help=(
            "For `env stop --force`: stop the container but keep the real env lock "
            "instead of releasing it (mirrors MCP env_stop release_lock=false; the "
            "default, like MCP, is to release the lock once the container has stopped)"
        ),
    )
    p_env.add_argument("--driver", choices=VALID_RUNTIME_DRIVERS, default=None)
    p_env.add_argument(
        "--backend",
        choices=VALID_ENV_BACKENDS,
        default=None,
        help="For `env add`: sandbox | host_x11 | host_wayland (default sandbox)",
    )
    p_env.add_argument("--display", default=None, help="For `env add` host_x11: X display, e.g. :10")
    p_env.add_argument(
        "--wayland-display",
        default=None,
        help="For `env add` host_wayland: Wayland display name, e.g. wayland-1",
    )
    p_env.add_argument(
        "--xdg-runtime-dir",
        default=None,
        help="For `env add`: XDG_RUNTIME_DIR (e.g. /run/user/1000)",
    )
    p_env.add_argument("--xauthority", default=None, help="For `env add`: XAUTHORITY file path")
    p_env.add_argument(
        "--vnc-backend",
        choices=VALID_VNC_BACKENDS,
        default=None,
        help="For `env add`: auto | x11vnc | x0vncserver | wayvnc | custom",
    )
    p_env.add_argument(
        "--vnc-command", default=None, help="For `env add`: custom VNC command override"
    )
    p_env.add_argument(
        "--workspace", default=None, help="For `env add`: host workspace directory"
    )
    p_env.add_argument(
        "--protected",
        action="store_true",
        help="For `env add`: mark the environment undeletable (protected)",
    )
    p_env.add_argument(
        "--default",
        dest="make_default",
        action="store_true",
        help="For `env add`: make the new environment the configured default_env",
    )
    p_env.add_argument("--profile", default=None, help="For `env add`: desktop profile name")
    p_env.add_argument(
        "--daemon-port", type=int, default=None, help="For `env add`: daemon port override"
    )
    p_env.add_argument(
        "--vnc-port", type=int, default=None, help="For `env add`: VNC port override"
    )
    p_env.add_argument(
        "--gpu-mode", choices=VALID_GPU_MODES, default=None, help="For `env add`: GPU mode"
    )

    # ghostdesk mcp-stdio
    p_stdio = sub.add_parser("mcp-stdio", help="Run local Stdio JSON-RPC 2.0 MCP server")
    p_stdio.add_argument("--env", default="", help="Bound environment name (default: the configured default env)")

    # ghostdesk profile {list,create,clean-locks}
    p_prof = sub.add_parser("profile", help="Manage isolated browser/desktop profiles and Singleton locks")
    p_prof.add_argument("action", choices=("list", "create", "clean-locks"))
    p_prof.add_argument("name", nargs="?", default="default", help="Profile name")
    p_prof.add_argument("--proxy", default=None, help="HTTP/SOCKS5 proxy URL")
    p_prof.add_argument("--tz", default=None, help="Timezone e.g. Asia/Shanghai")
    p_prof.add_argument("--lang", default=None, help="Locale e.g. zh_CN.UTF-8")
    p_prof.add_argument("--resolution", default=None, help="Screen resolution e.g. 1920x1080")
    p_prof.add_argument(
        "--terminate",
        action="store_true",
        help="Gracefully terminate active PIDs owning this profile before lock cleanup",
    )

    # ghostdesk snapshot {list,create,rollback,clone,delete}
    p_snap = sub.add_parser("snapshot", help="Manage atomic profile snapshots and cloning")
    p_snap.add_argument("action", choices=("list", "create", "rollback", "clone", "delete"))
    p_snap.add_argument("profile", nargs="?", default="default", help="Source/target profile name")
    p_snap.add_argument("snapshot", nargs="?", default="", help="Snapshot name (or destination profile for clone)")
    p_snap.add_argument("--overwrite", action="store_true", help="Overwrite destination profile on clone")

    # ghostdesk cred {list,save,apply,update,delete}
    p_cred = sub.add_parser("cred", help="Manage cross-env reusable browser login credentials")
    p_cred.add_argument("action", choices=("list", "save", "apply", "update", "delete"))
    p_cred.add_argument("cred_id", nargs="?", default="", help="Credential ID (for apply/update/delete)")
    p_cred.add_argument("--env", default="", help="Target environment (for save/apply; default: the configured default env)")
    p_cred.add_argument("--id", dest="cred_id_opt", default="", help="Credential ID (optional alternative to positional)")
    p_cred.add_argument("--title", default=None, help="Human-readable credential title")
    p_cred.add_argument("--site", default=None, help="Site URL")
    p_cred.add_argument("--account", default=None, help="Account/username label")
    p_cred.add_argument("--domains", default=None, help="Comma-separated domains")
    p_cred.add_argument("--all-domains", action="store_true", help="Capture all domains in browser profile")
    p_cred.add_argument("--no-local-storage", action="store_true", help="Skip localStorage extraction")
    p_cred.add_argument("--include-session-storage", action="store_true", help="Also capture sessionStorage")
    p_cred.add_argument("--tags", default=None, help="Comma-separated tags")
    p_cred.add_argument("--notes", default=None, help="Notes")
    p_cred.add_argument("--query", default="", help="Search query (for list)")
    p_cred.add_argument("--tag", default="", help="Tag filter (for list)")
    p_cred.add_argument("--url", default="", help="Override URL to open after apply")
    p_cred.add_argument("--no-open", action="store_true", help="Do not navigate to site after apply")
    p_cred.add_argument("--clear-existing", action="store_true", help="Clear existing matching cookies before apply")

    # ghostdesk doctor
    p_doc = sub.add_parser("doctor", help="Run comprehensive host & sandbox readiness diagnostics")
    p_doc.add_argument("--driver", choices=VALID_RUNTIME_DRIVERS, default=None)
    p_doc.add_argument("--env", default="", help="Target environment name (default: the configured default env)")

    # ghostdesk agent-run
    p_agent = sub.add_parser("agent-run", help="Run an OpenAI-compatible Multimodal/LLM Agent via OAuth 2.1 MCP")
    p_agent.add_argument("--prompt", required=True, help="Task instruction for the autonomous agent")
    p_agent.add_argument("--api-base", required=True, help="OpenAI-compatible API base URL (e.g. https://.../api/v1)")
    p_agent.add_argument("--api-key", default="", help="API key (or set OPENAI_API_KEY)")
    p_agent.add_argument("--model", default="qwen", help="Model name (default: qwen)")
    p_agent.add_argument("--env", default="", help="Target environment (default: the configured default env)")
    p_agent.add_argument("--agent-name", default="cli-agent-run", help="Stable agent identity recorded on the env lock (default: cli-agent-run)")
    p_agent.add_argument("--purpose", default="", help="Human-readable lock purpose (default: 'CLI agent run: <prompt>')")
    p_agent.add_argument("--gateway-url", default="", help="Override gateway URL")
    p_agent.add_argument("--max-steps", type=int, default=30, help="Max agent turns (default: 30)")
    p_agent.add_argument("--lock-ttl", type=int, default=86400, help="Env lock lifetime in seconds for this run (default: 86400)")
    p_agent.add_argument("--no-multimodal", action="store_true", help="Disable VLM image_url injection")
    p_agent.add_argument("--output-json", default="", help="Optional path to save full execution transcript JSON")

    return parser


def _cli_delete_residual_workspace(
    cfg: Any,
    name: str,
    *,
    confirm: str,
    claim_token: str | None = None,
) -> dict[str, Any] | None:
    """Workspace-cleanup retry for an env whose config entry is already gone (R19).

    A CLI `env delete` that fails in `remove_env_workspace` *after*
    `cfg.delete_env` has succeeded used to be unretryable: the config
    row is gone, so a rerun hit `unknown_env` and the workspace under
    `state_dir/envs/<name>` was orphaned. This retry path claims the
    env name again (`begin_delete`, rotation only with a matching
    `claim_token` -- or fresh after `env unlock <env> --force` cleared
    the retained claim), then re-runs the shared `remove_env_workspace`
    purge step and clears its own claim. Returns `None` when there is
    no residual env directory at all (genuine unknown env).
    """
    from . import env_lock

    # R20 path-traversal guard: never splice an unvalidated name into
    # `state_dir/envs/<name>` below (name=".." would resolve env_root to
    # state_dir itself and rmtree the shared default workspace).
    if not ENV_NAME_RE.fullmatch(name):
        return {
            "ok": False,
            "env": name,
            "error": "invalid_env_name",
            "hint": "Environment names must match [a-z0-9][a-z0-9_-]{0,31}; refusing to build a workspace path from an invalid name.",
        }
    if confirm != name:
        return {
            "ok": False,
            "env": name,
            "error": "confirm_mismatch",
            "hint": "Pass --confirm <env> with exactly the same name.",
        }
    env_root = cfg.state_dir / "envs" / name
    ws = env_root / "workspace"
    if not env_root.exists():
        return None
    begin_res = env_lock.begin_delete(
        cfg, name, "local-stdio", claim_token=claim_token or None
    )
    if not begin_res.get("ok"):
        return {
            "ok": False,
            "env": name,
            "error": str(begin_res.get("error") or "env_locked"),
            "locked_by": begin_res.get("locked_by"),
            "detail": begin_res.get("detail"),
            "config_deleted": True,
            "workspace_cleanup_retry": True,
            "hint": (
                str(begin_res.get("hint") or "")
                or (
                    "A claim/lock still occupies this env name; release it with "
                    f"`ghostdesk env unlock {name} --force`, then retry the delete."
                )
            ),
        }
    token = str(begin_res.get("claim_token") or "")
    out: dict[str, Any] = {
        "env": name,
        "lock_mode": "claim",
        "config_deleted": True,
        "workspace_cleanup_retry": True,
    }
    env_obj = SandboxEnvConfig(
        name=name,
        workspace_dir=ws,
        profile=name,
        daemon_token=cfg.daemon_token,
    )
    try:
        out.update(remove_env_workspace(cfg, env_obj))
    except Exception as exc:
        # Retain the claim (returning its token) so this cleanup stays
        # retryable instead of stranding the workspace with no handle.
        out.update(
            {
                "ok": False,
                "error": "env_workspace_remove_failed",
                "detail": _scrub_token_text(str(exc), token, cfg.daemon_token)[:300],
                "claim_token": token or None,
                "claim_released": False,
                "lock_released": False,
                "hint": (
                    "Workspace cleanup failed again; the claim was retained. Retry with "
                    "`ghostdesk env delete <env> --confirm <env> --claim-token=<claim_token>` "
                    f"after fixing the workspace issue, or `ghostdesk env unlock {name} --force` "
                    "then retry the delete."
                ),
            }
        )
        return out
    cleared = (
        env_lock.clear_delete_claim(cfg, name, "local-stdio", token)
        if token
        else {"released": False}
    )
    out.update(
        {
            "ok": True,
            "deleted": True,
            "claim_released": bool(cleared.get("released")),
            "lock_released": bool(cleared.get("released")),
        }
    )
    return out


def _resolve_driver_for_env(
    cfg: Any, override: str | None, env_name: str | None
) -> Any:
    """Call `resolve_driver(..., env_name=...)`, tolerating 2-arg test/legacy stubs."""
    import inspect

    try:
        params = inspect.signature(resolve_driver).parameters
    except (TypeError, ValueError):
        params = {}
    accepts_env_name = "env_name" in params or any(
        p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()
    )
    if accepts_env_name:
        return resolve_driver(cfg, override=override, env_name=env_name)
    return resolve_driver(cfg, override=override)


def _env_arg(cfg: Any, raw: str | None) -> str:
    """Resolve an optional `--env` argument to a concrete environment name.

    An omitted `--env` lands on the configured default environment; no
    environment named `default` is invented on the way.
    """
    name = str(raw or "").strip().lower()
    return name or str(getattr(cfg, "default_env", "") or "")


def _handle_up(cfg: Any, args: argparse.Namespace) -> int:
    if args.driver:
        cfg.runtime_driver = args.driver
    env_name = _env_arg(cfg, args.env)
    if args.gpu:
        cfg.gpu_mode = args.gpu
        env = cfg.ensure_env(env_name)
        env.gpu_mode = args.gpu
    if args.port:
        cfg.gateway_port = args.port
    drv = _resolve_driver_for_env(cfg, args.driver, env_name)
    result = drv.up(env_name=env_name)
    _print_json(result)
    return 0 if result.get("ok") else 1


def _handle_down(cfg: Any, args: argparse.Namespace) -> int:
    env_name = _env_arg(cfg, args.env)
    drv = _resolve_driver_for_env(cfg, args.driver, env_name)
    result = drv.down(env_name=env_name)
    _print_json(result)
    return 0 if result.get("ok") else 1


def _handle_status(cfg: Any, args: argparse.Namespace) -> int:
    env_name = _env_arg(cfg, args.env)
    drv = _resolve_driver_for_env(cfg, args.driver, env_name)
    _print_json(drv.status(env_name=env_name))
    return 0


def _handle_gateway(cfg: Any, args: argparse.Namespace) -> int:
    host = args.host or cfg.gateway_host
    port = args.port or cfg.gateway_port
    # Explicit CLI flags win; otherwise fall back to the persisted config
    # (`gateway_ssl_certfile` / `gateway_ssl_keyfile`), so a host serving
    # direct HTTPS does not need the flags on every start.
    ssl_certfile = getattr(args, "ssl_certfile", None) or str(
        getattr(cfg, "gateway_ssl_certfile", "") or ""
    )
    ssl_keyfile = getattr(args, "ssl_keyfile", None) or str(
        getattr(cfg, "gateway_ssl_keyfile", "") or ""
    )
    if bool(ssl_certfile) != bool(ssl_keyfile):
        print(
            "--ssl-certfile and --ssl-keyfile must be given together "
            "(or set gateway_ssl_certfile / gateway_ssl_keyfile in config.toml)",
            file=sys.stderr,
        )
        return 1
    cfg.gateway_host = host
    cfg.gateway_port = port
    scheme = "https" if ssl_certfile else "http"
    app = create_gateway_app(cfg)
    print(f"GhostDesk gateway listening on {scheme}://{host}:{port}")
    print(
        f"  Web Console: {scheme}://{host}:{port}/ui "
        "(run `ghostdesk ui` on the host for the one-time bootstrap URL; "
        "bootstrap token expires in 600s, then a 12h HttpOnly session cookie)"
    )
    print(f"  MCP endpoint: {scheme}://{host}:{port}/mcp")
    uvicorn_kwargs: dict[str, Any] = {
        "host": host,
        "port": port,
        "log_level": "info",
        # Tailscale Funnel terminates TLS itself and proxies to the gateway
        # over loopback, so X-Forwarded-Proto/Host/For from 127.0.0.1 are
        # trustworthy; nothing else may spoof them.
        "proxy_headers": True,
        "forwarded_allow_ips": "127.0.0.1",
    }
    if ssl_certfile:
        uvicorn_kwargs["ssl_certfile"] = ssl_certfile
    if ssl_keyfile:
        uvicorn_kwargs["ssl_keyfile"] = ssl_keyfile
    uvicorn.run(app, **uvicorn_kwargs)
    return 0


def _print_key_report(payload: dict[str, Any]) -> None:
    _print_json(payload)


def _handle_api_key(cfg: Any, args: argparse.Namespace) -> int:
    """`ghostdesk api-key {create,list,revoke,rotate}`.

    Private keys are written to the operator's home (0600) and are never
    part of the registry or of any config file.
    """
    from . import api_keys

    action = getattr(args, "api_key_action", "") or ""
    store = api_keys.ApiKeyStore(cfg.state_dir)
    keys_dir = str(getattr(args, "keys_dir", "") or "").strip() or None

    if action == "create":
        allowed = _parse_env_list(str(getattr(args, "allowed_envs", "") or "")) or [
            api_keys.ALL_ENVS
        ]
        label = str(getattr(args, "label", "") or "").strip()
        priv, pub_b64 = api_keys.generate_keypair()
        key_id = api_keys.make_key_id(pub_b64, label)
        key_path = str(getattr(args, "key_out", "") or "").strip()
        target = (
            Path(key_path).expanduser()
            if key_path
            else api_keys.default_private_key_path(key_id, keys_dir)
        )
        api_keys.write_private(target, priv)
        record = store.add_key(key_id, pub_b64, allowed_envs=allowed, label=label)
        _print_key_report(
            {
                "ok": True,
                "key_id": record.id,
                "private_key_path": str(target),
                "public_key": record.public_key,
                "allowed_envs": list(record.allowed_envs),
                "label": record.label,
                "created_at": record.created_at,
                "usage": (
                    "Sign requests with headers X-Client-Id / X-Timestamp / X-Nonce / X-Sig "
                    "(see ghostdesk.api_client.GhostDeskClient)"
                ),
            }
        )
        return 0

    if action == "list":
        records = store.list_keys()
        _print_key_report(
            {
                "ok": True,
                "registry": str(store.path),
                "count": len(records),
                "keys": [r.to_dict() for r in records],
            }
        )
        return 0

    if action == "revoke":
        key_id = str(getattr(args, "key_id", "") or "").strip()
        if not key_id:
            print("revoke requires a key id", file=sys.stderr)
            return 1
        if not store.revoke_key(key_id):
            _print_key_report({"ok": False, "error": "unknown_key", "key_id": key_id})
            return 1
        _print_key_report({"ok": True, "key_id": key_id, "enabled": False})
        return 0

    if action == "rotate":
        key_id = str(getattr(args, "key_id", "") or "").strip()
        if not key_id:
            print("rotate requires a key id", file=sys.stderr)
            return 1
        try:
            record, priv = store.rotate_key(key_id)
        except KeyError:
            _print_key_report({"ok": False, "error": "unknown_key", "key_id": key_id})
            return 1
        key_path = str(getattr(args, "key_out", "") or "").strip()
        target = (
            Path(key_path).expanduser()
            if key_path
            else api_keys.default_private_key_path(record.id, keys_dir)
        )
        api_keys.write_private(target, priv)
        _print_key_report(
            {
                "ok": True,
                "old_key_id": key_id,
                "old_enabled": False,
                "key_id": record.id,
                "private_key_path": str(target),
                "public_key": record.public_key,
                "allowed_envs": list(record.allowed_envs),
                "label": record.label,
                "created_at": record.created_at,
            }
        )
        return 0

    print(f"unknown api-key action: {action}", file=sys.stderr)
    return 1


def _handle_tunnel(cfg: Any, args: argparse.Namespace) -> int:
    action = args.tunnel_action
    if action == "config":
        return tunnel.configure_tunnel(
            cfg,
            mode=args.mode,
            hostname=args.hostname,
            name=args.name,
            protocol=args.protocol,
            proxy=args.proxy,
        )
    if action == "cf-install":
        return tunnel.cf_install(cfg, proxy=args.proxy or "")
    if action == "cf-login":
        return tunnel.cf_login(cfg, force=bool(args.force))
    if action == "cf-setup":
        return tunnel.cf_setup(
            cfg,
            hostname=args.hostname,
            name=args.name,
            protocol=args.protocol,
            skip_dns=bool(args.skip_dns),
        )
    if action == "cf-quick":
        return tunnel.cf_quick(cfg, protocol=args.protocol)
    if action == "ts-install":
        return tunnel.ts_install(cfg, proxy=args.proxy or "")
    if action == "ts-up":
        return tunnel.ts_up(cfg, hostname=args.hostname or tunnel.DEFAULT_HOSTNAME, proxy=args.proxy or "")
    if action == "ts-serve":
        return tunnel.ts_serve(cfg, port=int(args.port or 0))
    if action == "status":
        return tunnel.tunnel_status(cfg)
    if action == "uninstall":
        target = getattr(args, "target", "all") or "all"
        if target == "all":
            # Backward-compatible single-argument call for existing callers.
            return tunnel.tunnel_uninstall(cfg)
        return tunnel.tunnel_uninstall(cfg, target=target)
    return 1


def _handle_ui(cfg: Any, args: argparse.Namespace) -> int:
    host = args.host or cfg.gateway_host
    port = args.port or cfg.gateway_port
    env_name = _env_arg(cfg, args.env)
    try:
        token = oauth.create_ui_bootstrap_token(cfg, env_name=env_name, ttl=args.ttl)
    except ValueError as exc:
        # R19: unknown --env is refused, never auto-created.
        _print_json(
            {
                "ok": False,
                "error": "unknown_env",
                "env": env_name,
                "detail": str(exc),
                "hint": "Create the environment first (MCP env_create tool), then retry.",
            }
        )
        return 1
    url = f"http://{host}:{port}/ui?token={token}"
    if args.json:
        _print_json({"env": env_name, "url": url, "expires_in": args.ttl})
    else:
        sys.stdout.write(url + "\n")
        sys.stdout.flush()
    return 0


def _handle_mcp_client(cfg: Any, args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if args.action == "create":
        allowed = _parse_env_list(args.allow_env) or None
        redirect_uris = [u.strip() for u in (getattr(args, "redirect_uri", None) or []) if u.strip()]
        try:
            cid, secret = oauth.create_client(
                cfg,
                label=args.label,
                allowed_envs=allowed,
                redirect_uris=redirect_uris or None,
            )
        except ValueError as exc:
            _print_json(
                {
                    "ok": False,
                    "error": "invalid_redirect_uri",
                    "detail": str(exc),
                    "hint": "Wildcards are only allowed as an https://host/path/* prefix pattern.",
                }
            )
            return 1
        _print_json(
            {
                "client_id": cid,
                "client_secret": secret,
                "label": args.label,
                "allowed_envs": allowed if allowed is not None else ["*"],
                "redirect_uris": redirect_uris,
                "mcp_endpoint": f"http://{cfg.gateway_host}:{cfg.gateway_port}/mcp",
                "token_endpoint": f"http://{cfg.gateway_host}:{cfg.gateway_port}/oauth/token",
                "note": "client_secret is shown ONLY once and stored solely as a salted SHA-256 hash.",
            }
        )
        return 0
    if args.action == "list":
        _print_json({"clients": oauth.list_clients(cfg, include_disabled=bool(args.all))})
        return 0
    if args.action in ("revoke", "delete"):
        cid = (args.client_id or args.target_id).strip()
        if not cid:
            parser.error(f"mcp-client {args.action} requires --client-id <ID> or positional <ID>")
        if args.action == "revoke":
            done = oauth.revoke_client(cfg, cid)
            _print_json({"client_id": cid, "revoked": done})
            return 0 if done else 1
        done = oauth.delete_client(cfg, cid)
        _print_json({"client_id": cid, "deleted": done})
        return 0 if done else 1
    if args.action == "prune":
        _print_json({"pruned": oauth.prune_disabled_clients(cfg)})
        return 0
    return 1


def _handle_env_list(cfg: Any, env_lock_mod: Any) -> int:
    locks = {
        item["env"]: {
            key: item.get(key)
            for key in ("agent_name", "purpose", "acquired_at", "expires_at")
        }
        for item in env_lock_mod.list_locks(cfg)
    }
    envs = [
        {
            "name": env.name,
            "enabled": env.enabled,
            "profile": env.profile,
            "backend": str(getattr(env, "backend", "sandbox") or "sandbox"),
            "display": str(getattr(env, "display", "") or ""),
            "wayland_display": str(getattr(env, "wayland_display", "") or ""),
            "xdg_runtime_dir": str(getattr(env, "xdg_runtime_dir", "") or ""),
            "vnc_backend": str(getattr(env, "vnc_backend", "") or ""),
            "protected": bool(getattr(env, "protected", False)),
            "gpu_mode": env.gpu_mode,
            "daemon_endpoint": f"{env.daemon_host}:{env.daemon_port}",
            "vnc_port": env.vnc_port,
            "lock": locks.get(env.name),
        }
        for env in sorted(cfg.envs.values(), key=lambda e: e.name)
    ]
    _print_json(
        {
            "environments": envs,
            "count": len(envs),
            "default_env": cfg.default_env,
        }
    )
    return 0


def _handle_env_stop(
    cfg: Any,
    args: argparse.Namespace,
    name: str,
    target: SandboxEnvConfig,
    env_lock_mod: Any,
) -> int:
    # R19 semantics, aligned with MCP env_stop where the CLI's
    # host-fallback identity allows:
    # - A real env lock (non-claim) held and no --force ->
    #   structured refusal; the container is NOT stopped.
    # - No real lock -> claim placeholder (operation="stop"),
    #   exactly like MCP: down runs under the claim; success
    #   clears it, a returned failure retains it and returns its
    #   claim_token for a `--claim-token` retry.
    # - --force -> stop and force-release whatever row exists.
    cli_client_id = "local-stdio"
    drv = _resolve_driver_for_env(cfg, args.driver, name)
    row_before = env_lock_mod.get_lock(cfg, name)
    was_locked_before = row_before is not None
    was_real_lock = was_locked_before and not env_lock_mod.is_claim(row_before)
    if was_real_lock and not args.force:
        foreign = str(row_before["client_id"]) != cli_client_id  # type: ignore[index]
        _print_json(
            {
                "ok": False,
                "env": name,
                "error": "env_locked" if foreign else "lock_token_required",
                "locked_by": env_lock_mod.public_lock(row_before),
                "driver": drv.driver_name,
                "down": None,
                "force": False,
                "lock_mode": "held",
                "lock_released": False,
                "was_locked": True,
                "lock_retained": True,
                "claim_token": None,
                "hint": (
                    "Environment is locked by a real env lock; the container was NOT "
                    "stopped. Wait for the holder to env_unlock/env_stop with its "
                    "lock_token, or run "
                    f"`ghostdesk env stop {name} --force` as the host operator override."
                ),
            }
        )
        return 1
    if args.keep_lock and not args.force:
        _print_json(
            {
                "ok": False,
                "env": name,
                "error": "keep_lock_requires_force",
                "hint": (
                    "--keep-lock only applies to `env stop --force` (stopping a "
                    "container while retaining the holder's real env lock); an "
                    "unlocked env has no lock to retain."
                ),
            }
        )
        return 1
    if args.force:
        res = drv.down(name)
        lock_res: dict[str, Any] = {
            "released": False,
            "was_locked": was_locked_before,
        }
        if res.get("ok"):
            if args.keep_lock:
                # Default口径 (plan.md §1.3) is to release the lock once
                # the container stopped; --keep-lock preserves it.
                lock_res = {"released": False, "was_locked": was_locked_before}
            else:
                lock_res = env_lock_mod.release(cfg, name, force=True)
        lock_released = bool(lock_res.get("released"))
        out_force: dict[str, Any] = {
            "ok": bool(res.get("ok")),
            "env": name,
            "driver": drv.driver_name,
            "down": res,
            "force": True,
            "keep_lock": bool(args.keep_lock),
            "lock_mode": "force",
            "lock_released": lock_released,
            "was_locked": bool(lock_res.get("was_locked", was_locked_before)),
            "lock_retained": bool(was_real_lock and not lock_released),
            "claim_token": None,
        }
        _print_json(out_force)
        return 0 if out_force["ok"] else 1
    begin_res = env_lock_mod.begin_delete(
        cfg,
        name,
        cli_client_id,
        operation="stop",
        agent_name="env_stop",
        purpose="stop-claim",
        claim_token=(args.claim_token or None),
    )
    if not begin_res.get("ok"):
        _print_json(
            {
                "ok": False,
                "env": name,
                "error": str(begin_res.get("error") or "env_locked"),
                "locked_by": begin_res.get("locked_by"),
                "detail": begin_res.get("detail"),
                "driver": drv.driver_name,
                "down": None,
                "force": False,
                "lock_mode": "claim",
                "lock_released": False,
                "was_locked": was_locked_before,
                "lock_retained": was_locked_before,
                "claim_token": None,
                "hint": (
                    str(begin_res.get("hint") or "")
                    or "The stop claim was refused; no container stop was executed."
                ),
            }
        )
        return 1
    claim_token = str(begin_res.get("claim_token") or "")
    try:
        res = drv.down(name)
    except Exception as exc:
        # MCP口径: a raising down clears our own claim (token dead)
        # and answers a structured failure; retry needs no token.
        cleared_exc = (
            env_lock_mod.clear_delete_claim(cfg, name, cli_client_id, claim_token)
            if claim_token
            else {"released": False}
        )
        detail = _scrub_token_text(str(exc), claim_token, target.daemon_token, cfg.daemon_token)[:300]
        _print_json(
            {
                "ok": False,
                "env": name,
                "error": "env_stop_failed",
                "detail": detail,
                "driver": drv.driver_name,
                "down": {"ok": False, "error": detail},
                "force": False,
                "lock_mode": "claim",
                "lock_released": False,
                "was_locked": was_locked_before,
                "lock_retained": False,
                "claim_released": bool(cleared_exc.get("released")),
                "claim_token": None,
                "hint": "driver.down raised; the stop-claim was cleared, retry `env stop`.",
            }
        )
        return 1
    claim_released = False
    if res.get("ok") and claim_token:
        cleared = env_lock_mod.clear_delete_claim(cfg, name, cli_client_id, claim_token)
        claim_released = bool(cleared.get("released"))
    stopped_ok = bool(res.get("ok"))
    out = {
        "ok": stopped_ok,
        "env": name,
        "driver": drv.driver_name,
        "down": res,
        "force": False,
        "lock_mode": "claim",
        "lock_released": claim_released,
        "was_locked": was_locked_before,
        "lock_retained": bool(was_locked_before and not claim_released),
        "claim_released": claim_released,
        # Retained-claim failure: return the live claim_token once
        # (operator stdout) so the retry can present --claim-token.
        "claim_token": claim_token if (claim_token and not stopped_ok and not claim_released) else None,
    }
    if not stopped_ok:
        out["hint"] = (
            "Container stop failed; the stop-claim was retained. Retry with "
            f"`ghostdesk env stop {name} --claim-token=<claim_token from this response>`, "
            f"or `ghostdesk env unlock {name} --force` first."
        )
    _print_json(out)
    return 0 if out["ok"] else 1


def _handle_env_delete(
    cfg: Any,
    args: argparse.Namespace,
    name: str,
    target: SandboxEnvConfig,
    env_lock_mod: Any,
) -> int:
    if args.confirm != name:
        _print_json(
            {
                "ok": False,
                "env": name,
                "error": "confirm_mismatch",
                "hint": "Pass --confirm <env> with exactly the same name.",
            }
        )
        return 1
    if bool(getattr(target, "protected", False)):
        _print_json(
            {
                "ok": False,
                "env": name,
                "error": "cannot_delete_protected_env",
                "hint": (
                    f"Environment {name!r} is protected and cannot be deleted."
                ),
            }
        )
        return 1

    async def _delete() -> dict[str, Any]:
        # R16: claim the env BEFORE purging, exactly like MCP env_delete.
        cli_client_id = "local-stdio"
        pre_lock = env_lock_mod.get_lock(cfg, name)
        was_locked = pre_lock is not None and not env_lock_mod.is_claim(pre_lock)
        begin_res = env_lock_mod.begin_delete(
            cfg, name, cli_client_id, claim_token=(args.claim_token or None)
        )
        if not begin_res.get("ok"):
            return {
                "ok": False,
                "env": name,
                "error": str(begin_res.get("error") or "env_locked"),
                "locked_by": begin_res.get("locked_by"),
                "detail": begin_res.get("detail"),
                "hint": (
                    str(begin_res.get("hint") or "")
                    or (
                        "Environment is locked by another client; the delete "
                        "claim was refused and no purge was executed. Wait for "
                        "the holder to unlock, or run "
                        f"`ghostdesk env unlock {name} --force` first."
                    )
                ),
            }
        lock_mode = str(begin_res.get("mode") or "claim")
        claim_token = str(begin_res.get("claim_token") or "")
        retain_claim = False
        out: dict[str, Any] = {
            "env": name,
            "lock_mode": lock_mode,
            "was_locked": bool(was_locked),
        }
        try:
            drv = _resolve_driver_for_env(cfg, args.driver, name) if args.driver else None
            try:
                purge = await purge_env_runtime(cfg, target, driver=drv)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                out["ok"] = False
                out["error"] = "env_stop_failed"
                out["detail"] = _scrub_token_text(
                    str(exc), claim_token, target.daemon_token, cfg.daemon_token
                )[:300]
                return out
            out.update(purge)
            if not purge.get("down_ok"):
                out["ok"] = False
                out["error"] = "env_stop_failed"
                return out
            if not purge.get("remove_ok", True):
                out["ok"] = False
                out["error"] = "env_remove_failed"
                return out
            if lock_mode == "held":
                lock_res = env_lock_mod.release(cfg, name, force=True)
                out["lock_released"] = bool(lock_res.get("released"))
            try:
                out["config_deleted"] = cfg.delete_env(name)
            except Exception as exc:
                out["ok"] = False
                out["error"] = _scrub_token_text(
                    str(exc), claim_token, target.daemon_token, cfg.daemon_token
                )
                return out
            try:
                out.update(remove_env_workspace(cfg, target))
            except Exception as exc:
                out["ok"] = False
                out["error"] = "env_workspace_remove_failed"
                out["detail"] = _scrub_token_text(
                    str(exc), claim_token, target.daemon_token, cfg.daemon_token
                )[:300]
                if lock_mode == "claim":
                    retain_claim = True
                    out["claim_token"] = claim_token or None
                    out["claim_retained"] = True
                    out["hint"] = (
                        "Config already deleted; workspace cleanup failed and the "
                        "delete claim was retained. Fix the workspace issue, then retry "
                        f"`ghostdesk env delete {name} --confirm {name} --claim-token=<claim_token>`; "
                        f"or `ghostdesk env unlock {name} --force` then retry the delete."
                    )
                return out
            profile_dir = (cfg.profiles_dir / target.profile) if cfg.profiles_dir else None
            out["profile_preserved"] = str(profile_dir) if profile_dir else None
            out["snapshots_preserved"] = (
                str(cfg.profiles_dir / ".snapshots" / target.profile)
                if cfg.profiles_dir
                else None
            )
            out["ok"] = True
            out["deleted"] = True
            return out
        finally:
            if lock_mode == "claim" and claim_token and retain_claim:
                out["claim_released"] = False
                out["lock_released"] = False
            elif lock_mode == "claim" and claim_token:
                cleared = env_lock_mod.clear_delete_claim(
                    cfg, name, cli_client_id, claim_token
                )
                out["claim_released"] = bool(cleared.get("released"))
                out["lock_released"] = bool(cleared.get("released"))

    res = asyncio.run(_delete())
    _print_json(res)
    return 0 if res.get("ok") else 1


def _handle_env_add(
    cfg: Any,
    args: argparse.Namespace,
    name: str,
) -> int:
    if not ENV_NAME_RE.fullmatch(name):
        _print_json(
            {
                "ok": False,
                "env": name,
                "error": "invalid_env_name",
                "hint": "Environment names must match [a-z0-9][a-z0-9_-]{0,31}.",
            }
        )
        return 1
    backend = str(getattr(args, "backend", None) or "sandbox").strip().lower()
    if backend not in VALID_ENV_BACKENDS:
        _print_json(
            {
                "ok": False,
                "env": name,
                "error": "invalid_backend",
                "hint": f"backend must be one of {VALID_ENV_BACKENDS}",
            }
        )
        return 1
    with cfg.locked():
        cfg.reload()
        if name in cfg.envs:
            _print_json(
                {
                    "ok": False,
                    "env": name,
                    "error": "env_exists",
                    "hint": f"Environment {name!r} already exists; delete it first or use another name.",
                }
            )
            return 1
        from ..text_sanitize import validate_slug  # noqa: PLC0415

        try:
            profile = validate_slug(
                str(getattr(args, "profile", None) or name).strip() or name,
                kind="profile",
            )
        except ValueError as exc:
            _print_json(
                {
                    "ok": False,
                    "env": name,
                    "error": "invalid_profile",
                    "hint": str(exc),
                }
            )
            return 1
        daemon_port = getattr(args, "daemon_port", None)
        vnc_port = getattr(args, "vnc_port", None)
        if daemon_port is None or vnc_port is None:
            auto_daemon, auto_vnc = cfg.allocate_ports()
            daemon_port = daemon_port or auto_daemon
            vnc_port = vnc_port or auto_vnc
        for port in (int(daemon_port), int(vnc_port)):
            if not (1024 <= port <= 65535):
                _print_json(
                    {
                        "ok": False,
                        "env": name,
                        "error": "invalid_port",
                        "hint": f"Port {port} out of range",
                    }
                )
                return 1
        workspace_raw = str(getattr(args, "workspace", None) or "").strip()
        if workspace_raw:
            workspace_dir = Path(workspace_raw).expanduser().resolve()
        elif backend in ("host_x11", "host_wayland"):
            workspace_dir = Path.home()
        else:
            workspace_dir = cfg.state_dir / "envs" / name / "workspace"
        if backend == "sandbox":
            workspace_dir.mkdir(parents=True, exist_ok=True)
        gpu_mode = getattr(args, "gpu_mode", None) or (
            "cpu" if backend in ("host_x11", "host_wayland") else cfg.gpu_mode
        )
        env = SandboxEnvConfig(
            name=name,
            enabled=True,
            profile=profile,
            backend=backend,
            display=str(getattr(args, "display", None) or "").strip(),
            wayland_display=str(getattr(args, "wayland_display", None) or "").strip(),
            xdg_runtime_dir=str(getattr(args, "xdg_runtime_dir", None) or "").strip(),
            xauthority=str(getattr(args, "xauthority", None) or "").strip(),
            vnc_backend=str(getattr(args, "vnc_backend", None) or "").strip(),
            vnc_command=str(getattr(args, "vnc_command", None) or "").strip(),
            protected=bool(getattr(args, "protected", False)),
            workspace_dir=workspace_dir,
            daemon_host=cfg.daemon_host,
            daemon_port=int(daemon_port),
            daemon_token=cfg.daemon_token,
            vnc_host=cfg.vnc_host,
            vnc_port=int(vnc_port),
            gpu_mode=gpu_mode,
            resolution=cfg.resolution,
            lang=cfg.lang,
            tz=cfg.tz,
        )
        if env.profile:
            if cfg.profiles_dir is not None:
                profiles_root = cfg.profiles_dir.resolve()
                candidate = (profiles_root / env.profile).resolve()
                if candidate != profiles_root and candidate.is_relative_to(profiles_root):
                    candidate.mkdir(parents=True, exist_ok=True)
        cfg.envs[name] = env
        if bool(getattr(args, "make_default", False)) or cfg.default_env not in cfg.envs:
            cfg.default_env = name
        saved_path = cfg.save()
    env_out = {
        "name": env.name,
        "enabled": env.enabled,
        "profile": env.profile,
        "backend": env.backend,
        "display": env.display,
        "wayland_display": env.wayland_display,
        "xdg_runtime_dir": env.xdg_runtime_dir,
        "xauthority": env.xauthority,
        "vnc_backend": env.vnc_backend,
        "vnc_command": env.vnc_command,
        "protected": env.protected,
        "workspace_dir": str(env.workspace_dir) if env.workspace_dir else "",
        "daemon_port": env.daemon_port,
        "vnc_port": env.vnc_port,
        "gpu_mode": env.gpu_mode,
    }
    _print_json(
        {
            "ok": True,
            "created": True,
            "env": env_out,
            "default_env": cfg.default_env,
            "config_path": str(saved_path),
        }
    )
    return 0


def _handle_config(cfg: Any, args: argparse.Namespace) -> int:
    action = getattr(args, "config_action", None) or getattr(args, "action", "path")
    if action == "show":
        payload: dict[str, Any] = {
            "config_path": str(cfg._config_target()),
            "state_dir": str(cfg.state_dir),
            "workspace_dir": str(cfg.workspace_dir) if cfg.workspace_dir else "",
            "project_root": str(cfg.project_root),
            "gateway_host": cfg.gateway_host,
            "gateway_port": cfg.gateway_port,
            "default_env": cfg.default_env,
            "runtime_driver": cfg.runtime_driver,
            "gpu_mode": cfg.gpu_mode,
            "envs": {
                name: {
                    k: v
                    for k, v in env.to_dict().items()
                    if k != "daemon_token"
                }
                for name, env in sorted(cfg.envs.items())
            },
        }
        _print_json(payload)
        return 0
    path = resolve_config_path(getattr(args, "config", None))
    if getattr(args, "json", False):
        _print_json({"config_path": str(path)})
    else:
        sys.stdout.write(str(path) + "\n")
        sys.stdout.flush()
    return 0


def _handle_env(cfg: Any, args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    from . import env_lock

    action = args.action
    name = (args.name or "").strip().lower()
    if action == "list":
        return _handle_env_list(cfg, env_lock)

    if not name:
        parser.error(f"env {action} requires an environment name")

    if action == "add":
        return _handle_env_add(cfg, args, name)

    # R20 path-traversal guard (stop/delete): validate the name before
    # any lookup or `state_dir/envs/<name>` path splice.
    if action in ("stop", "delete") and not ENV_NAME_RE.fullmatch(name):
        _print_json(
            {
                "ok": False,
                "env": name,
                "error": "invalid_env_name",
                "hint": "Environment names must match [a-z0-9][a-z0-9_-]{0,31}; refusing to act on an invalid name.",
            }
        )
        return 1

    if action == "unlock":
        if not args.force:
            _print_json(
                {
                    "ok": False,
                    "env": name,
                    "error": "force_required",
                    "hint": (
                        "Lock tokens are only held by the MCP client that acquired them; "
                        "run `ghostdesk env unlock <env> --force` for a host-side override."
                    ),
                }
            )
            return 1
        res = env_lock.release(cfg, name, force=True)
        _print_json(res)
        return 0 if res.get("ok") else 1

    target = cfg.get_env(name)
    if target is None:
        if action == "delete":
            residual = _cli_delete_residual_workspace(
                cfg,
                name,
                confirm=args.confirm,
                claim_token=(args.claim_token or None),
            )
            if residual is not None:
                _print_json(residual)
                return 0 if residual.get("ok") else 1
        _print_json({"ok": False, "env": name, "error": "unknown_env"})
        return 1

    if action == "stop":
        return _handle_env_stop(cfg, args, name, target, env_lock)
    if action == "delete":
        return _handle_env_delete(cfg, args, name, target, env_lock)
    return 1


def _handle_mcp_stdio(cfg: Any, args: argparse.Namespace) -> int:
    asyncio.run(run_stdio_server(cfg, env_name=_env_arg(cfg, args.env)))
    return 0


def _handle_profile(cfg: Any, args: argparse.Namespace) -> int:
    pm = ProfileManager(cfg)
    if args.action == "list":
        _print_json({"profiles": pm.list_profiles()})
        return 0
    if args.action == "create":
        meta = pm.ensure_profile(
            args.name,
            proxy=args.proxy,
            tz=args.tz or cfg.tz,
            lang=args.lang or cfg.lang,
            resolution=args.resolution or cfg.resolution,
        )
        _print_json(meta)
        return 0
    if args.action == "clean-locks":
        res = pm.clean_singleton_locks(args.name, terminate_active=args.terminate)
        _print_json(res)
        return 0 if res.get("cleared") else 1
    return 1


def _handle_snapshot(cfg: Any, args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    pm = ProfileManager(cfg)
    if args.action == "list":
        _print_json({"profile": args.profile, "snapshots": pm.list_snapshots(args.profile)})
        return 0
    if args.action == "create":
        if not args.snapshot:
            parser.error("snapshot create requires <profile> <snapshot>")
        _print_json(pm.create_snapshot(args.profile, args.snapshot))
        return 0
    if args.action == "rollback":
        if not args.snapshot:
            parser.error("snapshot rollback requires <profile> <snapshot>")
        _print_json(pm.rollback_snapshot(args.profile, args.snapshot))
        return 0
    if args.action == "clone":
        if not args.snapshot:
            parser.error("snapshot clone requires <src_profile> <dst_profile>")
        _print_json(pm.clone_profile(args.profile, args.snapshot, overwrite=args.overwrite))
        return 0
    if args.action == "delete":
        if not args.snapshot:
            parser.error("snapshot delete requires <profile> <snapshot>")
        deleted = pm.delete_snapshot(args.profile, args.snapshot)
        _print_json({"profile": args.profile, "snapshot": args.snapshot, "deleted": deleted})
        return 0 if deleted else 1
    return 1


def _handle_cred(cfg: Any, args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    import httpx
    from ..domain_utils import extract_host
    from . import credentials as _credentials
    from .network_guard import NetworkGuard

    action = str(args.action or "list").strip().lower()
    cred_id = str(args.cred_id_opt or args.cred_id or "").strip()

    if action == "list":
        items = _credentials.list_credentials(
            cfg,
            query=(args.query or None),
            site=args.site,
            account=args.account,
            tag=(args.tag or None),
        )
        _print_json({"ok": True, "count": len(items), "credentials": items})
        return 0

    if action == "update":
        if not cred_id:
            parser.error("cred update requires <cred_id>")
        updated = _credentials.update_credential(
            cfg,
            cred_id,
            title=args.title,
            site=args.site,
            account=args.account,
            domains=args.domains,
            tags=args.tags,
            notes=args.notes,
        )
        if updated is None:
            _print_json({"ok": False, "error": f"Credential {cred_id!r} not found"})
            return 1
        _print_json({"ok": True, "credential": updated})
        return 0

    if action == "delete":
        if not cred_id:
            parser.error("cred delete requires <cred_id>")
        deleted = _credentials.delete_credential(cfg, cred_id)
        _print_json({"ok": deleted, "deleted": deleted, "credential_id": cred_id})
        return 0 if deleted else 1

    cred_env_name = _env_arg(cfg, args.env)
    target_env = cfg.get_env(cred_env_name)
    if target_env is None:
        _print_json({"ok": False, "env": cred_env_name, "error": "unknown_env"})
        return 1

    headers = {"X-GhostDesk-Token": target_env.daemon_token}
    guard = NetworkGuard.from_config(cfg)

    if action == "save":
        if args.site:
            ok, reason = guard.validate_url(args.site)
            if not ok:
                _print_json({"ok": False, "error": f"NetworkGuard blocked site: {reason}"})
                return 1
        export_body = {
            "site": args.site,
            "domains": args.domains,
            "include_all_domains": bool(args.all_domains),
            "include_local_storage": not bool(args.no_local_storage),
            "include_session_storage": bool(args.include_session_storage),
            "start_browser_if_stopped": True,
        }
        try:
            resp = httpx.post(
                f"{target_env.daemon_base_url}/ui/auth/export",
                json=export_body,
                headers=headers,
                timeout=30.0,
            )
            res = resp.json()
        except Exception as exc:
            _print_json(
                {
                    "ok": False,
                    "env": target_env.name,
                    "error": _scrub_token_text(str(exc), target_env.daemon_token),
                }
            )
            return 1
        if resp.status_code >= 400 or not res.get("ok"):
            _print_json(
                {
                    "ok": False,
                    "env": target_env.name,
                    "error": _scrub_token_text(res.get("error") or resp.text, target_env.daemon_token),
                }
            )
            return 1
        eff_site = str(args.site or res.get("site") or "").strip()
        eff_domains = args.domains if args.domains is not None else res.get("domains")
        raw_title = str(args.title or "").strip()
        if not raw_title and not cred_id:
            raw_title = (
                str(res.get("active_title") or "").strip()
                or extract_host(eff_site)
                or (eff_domains[0] if isinstance(eff_domains, list) and eff_domains else "")
                or "Browser Credential"
            )
        saved = _credentials.save_credential(
            cfg,
            title=raw_title or None,
            site=eff_site or None,
            payload=res["payload"],
            account=args.account,
            domains=eff_domains,
            tags=args.tags,
            notes=args.notes,
            source_env=target_env.name,
            credential_id=cred_id or None,
        )
        _print_json({"ok": True, "env": target_env.name, "credential": saved, "warnings": res.get("warnings") or []})
        return 0

    if action == "apply":
        if not cred_id:
            parser.error("cred apply requires <cred_id>")
        loaded = _credentials.get_credential_with_payload(cfg, cred_id)
        if loaded is None:
            _print_json({"ok": False, "error": f"Credential {cred_id!r} not found"})
            return 1
        meta, payload = loaded
        open_site = not bool(args.no_open)
        explicit_url = str(args.url or "").strip() or None
        target_url = explicit_url or str(meta.get("site") or "").strip()
        if open_site and target_url:
            ok, reason = guard.validate_url(target_url)
            if not ok:
                _print_json({"ok": False, "error": f"NetworkGuard blocked URL: {reason}"})
                return 1
        for entry in payload.get("origins") or []:
            if isinstance(entry, dict) and entry.get("origin"):
                ok, reason = guard.validate_url(str(entry["origin"]))
                if not ok:
                    _print_json({"ok": False, "error": f"NetworkGuard blocked origin: {reason}"})
                    return 1
        try:
            resp = httpx.post(
                f"{target_env.daemon_base_url}/ui/auth/import",
                json={
                    "payload": payload,
                    "site": meta.get("site"),
                    "url": explicit_url,
                    "open_site": open_site,
                    "clear_existing": bool(args.clear_existing),
                    "wait_until": "settled",
                },
                headers=headers,
                timeout=45.0,
            )
            res = resp.json()
        except Exception as exc:
            _print_json(
                {
                    "ok": False,
                    "env": target_env.name,
                    "error": _scrub_token_text(str(exc), target_env.daemon_token),
                }
            )
            return 1
        if resp.status_code >= 400 or not res.get("ok"):
            _print_json(
                {
                    "ok": False,
                    "env": target_env.name,
                    "error": _scrub_token_text(res.get("error") or resp.text, target_env.daemon_token),
                }
            )
            return 1
        updated_meta = _credentials.mark_credential_used(cfg, cred_id) or meta
        _print_json(
            {
                "ok": True,
                "env": target_env.name,
                "credential": updated_meta,
                "cookies_applied": int(res.get("cookies_applied") or 0),
                "cookies_failed": int(res.get("cookies_failed") or 0),
                "storage_origins_applied": list(res.get("storage_origins_applied") or []),
                "opened_url": res.get("opened_url"),
                "warnings": list(res.get("warnings") or []),
            }
        )
        return 0
    return 1


def _handle_doctor(cfg: Any, args: argparse.Namespace) -> int:
    env_name = _env_arg(cfg, args.env)
    drv = _resolve_driver_for_env(cfg, args.driver, env_name) if args.driver else None
    report = run_system_doctor(cfg, env_name=env_name, driver=drv)
    _print_json(report)
    return 0 if report.get("ok") else 1


def _handle_agent_run(cfg: Any, args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    import os as _os
    from pathlib import Path as _Path
    from .agent_runner import GhostDeskAgentRunner, redact_sensitive_data

    api_key = args.api_key or _os.environ.get("OPENAI_API_KEY", "")
    if not api_key:
        parser.error("agent-run requires --api-key or OPENAI_API_KEY")
    gw_url = args.gateway_url or f"http://{cfg.gateway_host}:{cfg.gateway_port}"
    env_name = _env_arg(cfg, args.env)
    agent_name = str(args.agent_name or "").strip() or "cli-agent-run"
    purpose = str(args.purpose or "").strip() or f"CLI agent run: {args.prompt[:160]}"
    try:
        cid, csec = oauth.create_client(
            cfg, label="cli-agent-run", allowed_envs=[env_name]
        )
    except ValueError as exc:
        # Redirect-pattern validation is the only ValueError `create_client`
        # raises; surface it instead of a traceback.
        _print_json(
            {
                "ok": False,
                "error": "invalid_redirect_uri",
                "detail": str(exc),
                "hint": "Wildcards are only allowed as an https://host/path/* prefix pattern.",
            }
        )
        return 1

    async def _run_cli_agent():
        runner = GhostDeskAgentRunner(
            gateway_url=gw_url,
            client_id=cid,
            client_secret=csec,
            llm_base_url=args.api_base,
            llm_api_key=api_key,
            model=args.model,
            max_steps=args.max_steps,
            max_images_in_context=0 if args.no_multimodal else 2,
            transcript_path=args.output_json or None,
            env_name=env_name,
            agent_name=agent_name,
            purpose=purpose,
            lock_ttl=int(getattr(args, "lock_ttl", 86400) or 86400),
        )
        try:
            return await runner.run(args.prompt)
        finally:
            await runner.aclose()

    try:
        res = asyncio.run(_run_cli_agent())
    finally:
        try:
            oauth.delete_client(cfg, cid)
        except Exception:
            pass
    payload = res.to_dict()
    if args.output_json:
        _Path(args.output_json).write_text(
            json.dumps(redact_sensitive_data(payload), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    _print_json(payload)
    return 0 if res.ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(_rewrite_claim_token_argv(argv))
    cfg = load_config(args.config)

    handlers = {
        "up": lambda: _handle_up(cfg, args),
        "down": lambda: _handle_down(cfg, args),
        "status": lambda: _handle_status(cfg, args),
        "gateway": lambda: _handle_gateway(cfg, args),
        "api-key": lambda: _handle_api_key(cfg, args),
        "tunnel": lambda: _handle_tunnel(cfg, args),
        "ui": lambda: _handle_ui(cfg, args),
        "mcp-client": lambda: _handle_mcp_client(cfg, args, parser),
        "config": lambda: _handle_config(cfg, args),
        "env": lambda: _handle_env(cfg, args, parser),
        "mcp-stdio": lambda: _handle_mcp_stdio(cfg, args),
        "profile": lambda: _handle_profile(cfg, args),
        "snapshot": lambda: _handle_snapshot(cfg, args, parser),
        "cred": lambda: _handle_cred(cfg, args, parser),
        "doctor": lambda: _handle_doctor(cfg, args),
        "agent-run": lambda: _handle_agent_run(cfg, args, parser),
    }
    handler = handlers.get(args.subcommand)
    return handler() if handler is not None else 1


if __name__ == "__main__":
    raise SystemExit(main())
