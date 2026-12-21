"""MCP `env_*` management tool handlers (split from `mcp_tools`).

Handlers extracted verbatim from `_dispatch_mcp_tool_inner`; `mcp_tools`
dispatches to them. Lock/workspace/purge helpers live here too and call
the public `env_lock` API (`_env_lock`) — no lock logic is copied.
Patch-sensitive seams stay with the caller: `mcp_tools` passes its
current `ENV_SELECT_PROBE_*` globals and `purge_env_runtime` /
`remove_env_workspace` globals at call time, so monkeypatching
`ghostdesk.host.mcp_tools.<name>` keeps working.
"""

from __future__ import annotations

import asyncio
import shutil
import time
from pathlib import Path
from typing import Any

from . import env_lock as _env_lock
from . import oauth as _oauth
from .config import GhostDeskConfig, SandboxEnvConfig
from .mcp_format import _scrub_token_text, _text_block
from .mcp_schemas import _int_arg

# env_select post-start health probe retry (parameterizable for tests):
# probe immediately, then back off 0.5s -> 1s -> 2s -> 2s ... until the
# ~25s total window closes; the first successful probe stops the loop.
ENV_SELECT_PROBE_TIMEOUT_SEC = 2.5
ENV_SELECT_PROBE_TOTAL_SEC = 25.0
ENV_SELECT_PROBE_INITIAL_DELAY_SEC = 0.5
ENV_SELECT_PROBE_MAX_DELAY_SEC = 2.0


# ---------------------------------------------------------------------------
# Environment lock helpers (module 1: multi-agent env governance)
# ---------------------------------------------------------------------------


def _caller_client_id(client_id: str | None) -> str:
    return str(client_id or "local-stdio")


def _env_locked_block(
    env_name: str,
    row: dict[str, Any] | None,
    *,
    detail: str = "lock_held",
    hint: str | None = None,
) -> dict[str, Any]:
    return _text_block(
        {
            "error": "env_locked",
            "env": env_name,
            "locked_by": _env_lock.public_lock(row),
            "detail": detail,
            "hint": (
                hint
                if isinstance(hint, str) and hint
                else (
                    "Another MCP client holds the exclusive lock. Wait until it calls env_unlock/env_stop, "
                    f"or ask the host operator to run `ghostdesk env unlock {env_name} --force`."
                )
            ),
        },
        is_error=True,
    )


def _env_lock_gate(
    cfg: GhostDeskConfig,
    env_name: str,
    client_id: str,
) -> dict[str, Any] | None:
    """Block every non-env-management tool unless the caller holds the env lock.

    Identity model (deliberate, kept in R14): the gate is keyed solely on
    the lock row's `client_id` versus the caller's `client_id` (the identity
    resolved from the verified Bearer token at the gateway, or
    `local-stdio` for the stdio server). It does NOT re-verify the
    one-time `lock_token` on every tool call. This rests on the plan's
    identity boundary of one independent MCP client per agent: the
    `client_id` itself is the agent identity, and presenting a valid
    Bearer for that same client is the credential, so a lock token check
    per call would add no separation between distinct agents. The
    `lock_token` remains the credential for lock lifecycle operations
    that must prove holder handover (`env_unlock`, renewal, held-mode
    `env_stop`/`env_delete`).

    Residual TOCTOU window: the check here and the subsequent daemon
    dispatch are not atomic. Between the gate passing and the action
    executing, the lock can expire, be released (holder `env_unlock` /
    successful `env_stop`), or be replaced by a stop/delete claim, and
    the in-flight call still runs against the env. Likewise a foreign
    acquire cannot begin until the row is actually released/expired, so
    the exposure is bounded to calls already in flight at handover, not
    to new calls after it (those re-run this gate). Closing the window
    would require holding the env-lock DB transaction across the awaited
    daemon round-trip, which would serialize all env-lock writers for the
    duration of every tool call; the accepted residual is documented here
    rather than silently assumed away.
    """
    row = _env_lock.get_lock(cfg, env_name)
    if row is None:
        return _text_block(
            {
                "error": "env_not_locked",
                "env": env_name,
                "hint": (
                    "Call env_select(env=..., agent_name=..., purpose=...) first to take the exclusive "
                    "lock and obtain a Bearer token for this environment."
                ),
            },
            is_error=True,
        )
    # A claim row (`is_claim=1`: env mid stop/delete) is never a usable
    # holder credential — not even for the claiming client itself, which
    # must not borrow its own stop/delete claim to bypass env_select.
    # Judged solely by the dedicated `is_claim` column (display fields are
    # human-readable only); semantics match a foreign lock (`env_locked`).
    if _env_lock.is_claim(row):
        return _env_locked_block(env_name, row)
    if str(row["client_id"]) != client_id:
        return _env_locked_block(env_name, row)
    return None


def _resolve_env_by_lock_token(
    cfg: GhostDeskConfig,
    lock_token: str,
    *,
    client_id: str | None = None,
) -> tuple[SandboxEnvConfig | None, dict[str, Any] | None]:
    """Resolve and authorize target environment directly from `lock_token`."""
    cid = _caller_client_id(client_id)
    tok = str(lock_token or "").strip()
    if not tok:
        return None, _text_block(
            {
                "error": "lock_token_required",
                "hint": (
                    "Call env_select(env=..., agent_name=..., purpose=...) first and pass "
                    "the returned lock_token on desktop/GUI/browser/locked tool calls "
                    "(`terminal_exec` is lock-free and does not require a lock_token)."
                ),
            },
            is_error=True,
        )
    row = _env_lock.get_lock_by_token(cfg, tok)
    if row is None:
        return None, _text_block(
            {
                "error": "invalid_lock_token",
                "hint": "Lock token is invalid or expired; call env_select(...) to acquire a fresh lock_token.",
            },
            is_error=True,
        )
    target_name = str(row["env"])
    if _env_lock.is_claim(row):
        return None, _env_locked_block(target_name, row)
    if str(row["client_id"]) != cid:
        return None, _text_block(
            {
                "error": "lock_not_owned",
                "hint": "This lock_token belongs to another MCP client.",
            },
            is_error=True,
        )
    denied = _env_access_denied_block(cfg, client_id, target_name)
    if denied is not None:
        return None, denied

    target = cfg.get_env(target_name)
    if target is None or not target.enabled:
        _try_reload_cfg(cfg)
        target = cfg.get_env(target_name)
    if target is None or not target.enabled:
        return None, _text_block(
            {"error": f"Environment {target_name!r} is unavailable or disabled"},
            is_error=True,
        )
    return target, None


def _resolve_env_for_lock_free_tool(
    cfg: GhostDeskConfig,
    env_name: str | None,
    *,
    client_id: str | None = None,
) -> tuple[SandboxEnvConfig | None, dict[str, Any] | None]:
    """Resolve a target env for lock-free tools (e.g. `terminal_exec`).

    Never acquires/requires an `env_lock` row and ignores a foreign holder's
    desktop lock; it only enforces existence/enabled state, the caller's
    OAuth `allowed_envs`, and refuses envs with an active stop/delete claim.
    """
    raw_name = str(env_name or "").strip().lower()
    explicit = bool(raw_name)
    name = raw_name or str(getattr(cfg, "default_env", "") or "").strip().lower()
    if not name or (not explicit and name and cfg.get_env(name) is None and cfg.envs):
        name = str(next(iter(cfg.envs))) if cfg.envs else ""
    if not name:
        return None, _text_block(
            {
                "error": "env_not_found",
                "detail": "No target environment is configured.",
                "hint": "Use env_list to see available environments or env_create to add one.",
            },
            is_error=True,
        )
    target = cfg.get_env(name)
    if target is None or not target.enabled:
        _try_reload_cfg(cfg)
        target = cfg.get_env(name)
    if target is None:
        return None, _text_block(
            {
                "error": "env_not_found",
                "detail": f"Unknown environment {name!r}",
                "env": name,
                "hint": "Use env_list to see available environments or env_create to add one.",
            },
            is_error=True,
        )
    if not target.enabled:
        return None, _text_block(
            {
                "error": "env_disabled",
                "detail": f"Environment {name!r} is disabled",
                "env": name,
                "hint": "Use env_list to see available environments or env_create to add one.",
            },
            is_error=True,
        )
    denied = _env_access_denied_block(cfg, client_id, name)
    if denied is not None:
        return None, denied
    row = _env_lock.get_lock(cfg, name)
    if row is not None and _env_lock.is_claim(row):
        return None, _env_locked_block(name, row)
    return target, None


def _lock_payload(lock_res: dict[str, Any]) -> dict[str, Any]:
    return {
        "lock_token": lock_res.get("lock_token"),
        "lock_expires_in": lock_res.get("expires_in"),
        "lock_renewed": bool(lock_res.get("renewed")),
        "lock": lock_res.get("lock"),
    }


def _resolve_env_driver(cfg: GhostDeskConfig, env_name: str | None = None) -> Any:
    """Resolve the driver for `env_name` (host_x11 -> `HostX11Driver`).

    Calls `resolve_driver(cfg, env_name=...)` and tolerates 2-arg stubs
    (legacy callers / tests) that only accept `(cfg, override)`.
    """
    import inspect

    from .container import resolve_driver  # local import to avoid import cycle

    try:
        params = inspect.signature(resolve_driver).parameters
    except (TypeError, ValueError):
        params = {}
    accepts_env_name = "env_name" in params or any(
        p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()
    )
    if accepts_env_name:
        return resolve_driver(cfg, env_name=env_name)
    return resolve_driver(cfg)


def _client_allowed_profiles(
    cfg: GhostDeskConfig, client_id: str | None
) -> set[str] | None:
    """Profiles a client may touch, or ``None`` when unrestricted (stdio/``*``).

    Shared by `profile_list` filtering, the `env_create` profile-hijack
    gate and the `session_snapshot` gate (single口径, R16): the profiles
    used by envs in the client's `allowed_envs`. There is no synthetic
    default profile any more: only envs registered in `cfg.envs` count.
    """
    allowed = _oauth.client_allowed_envs(cfg, client_id)
    if allowed is None or _oauth.ALL_ENVS in allowed:
        return None
    profiles = {
        str(item.profile) for item in cfg.envs.values() if item.name in allowed
    }
    return profiles


def _profile_occupancy(
    cfg: GhostDeskConfig,
    target_profile: str,
    *,
    exclude_env_name: str | None = None,
) -> tuple[list[str], bool, bool]:
    """Occupancy of one profile name: ``(occupants, disk_orphan, exists)``.

    Occupants are every registered env using the profile (optionally
    excluding one env name, for `env_create`'s brand-new-env check).
    `disk_orphan` is a non-empty on-disk
    profile dir with no occupant (env_delete preserves profiles, so a
    deleted env leaves its login-state dir behind); an uninspectable
    dir fails closed as an orphan. `exists` is whether the profile dir
    itself is present. This is the single occupancy判定 shared by the
    `env_create` hijack gate and `session_snapshot` (R15/R16).
    """
    occupants = sorted(
        item.name
        for item in cfg.envs.values()
        if item.name != exclude_env_name and str(item.profile) == target_profile
    )
    # No synthetic-default occupant any more: `cfg.envs` is the single source
    # of truth, a non-materialised env simply does not exist.
    # R23: a target that is not a single path component (contains `/`
    # or `\`, or is `.`/`..`/empty) is never a legitimate profile name:
    # `profiles_dir / target_profile` would escape the profiles root.
    # Fail closed instead of skipping the disk check (the old guard
    # returned no occupants / no orphan, so the `env_create` hijack
    # gate waved e.g. "../x" through to `create_env`'s mkdir): report
    # it as occupied/orphaned so every gate refuses it. The sentinel
    # occupant only marks "occupied"; no caller exposes the list.
    if (
        not target_profile
        or target_profile in (".", "..")
        or "/" in target_profile
        or "\\" in target_profile
    ):
        return (occupants or ["\x00invalid-profile"], True, False)
    disk_orphan = False
    exists = False
    if cfg.profiles_dir is not None:
        profile_dir = cfg.profiles_dir / target_profile
        try:
            exists = profile_dir.is_dir()
            if exists and next(profile_dir.iterdir(), None) is not None:
                disk_orphan = not occupants
        except OSError:
            # Uninspectable dir: fail closed as occupied/orphaned.
            exists = False
            disk_orphan = not occupants
    return occupants, disk_orphan, exists


def _profile_forbidden_block(
    cfg: GhostDeskConfig, client_id: str | None, target_profile: str
) -> dict[str, Any] | None:
    """`session_snapshot` gate: restricted clients only touch their own profiles.

    Unrestricted (stdio/local-stdio or ``*``) clients pass unchanged.
    A restricted target must belong to the profiles used by the
    client's allowed envs (see `_client_allowed_profiles`), must exist
    on disk, and must not be a disk orphan -- a restricted client may
    not snapshot/rollback/clone/delete (or even list) another env's
    profile, an orphaned profile left behind by a deleted env, or a
    not-yet-existing profile name in someone else's name. The refusal
    never names an occupying env (R15口径: `env_list` already hides
    allowed-outside env names from restricted clients).
    """
    allowed_profiles = _client_allowed_profiles(cfg, client_id)
    if allowed_profiles is None:
        return None
    _occupants, disk_orphan, exists = _profile_occupancy(cfg, target_profile)
    if disk_orphan or not exists or target_profile not in allowed_profiles:
        return _text_block(
            {
                "error": "profile_forbidden",
                "profile": target_profile,
                "profile_in_use": True,
                "allowed_envs": _oauth.client_allowed_envs(cfg, client_id),
                "hint": (
                    f"Profile {target_profile!r} is not one of this client's allowed "
                    "environment profiles (or does not exist / is an orphaned on-disk "
                    "profile with no registered environment); snapshot operations on "
                    "another environment's browser state are refused. Use one of your "
                    "own environment profiles, or ask the host operator to grant "
                    "access to the owning environment / transfer ownership of the "
                    "orphaned profile."
                ),
            },
            is_error=True,
        )
    return None


def _clone_dest_forbidden_block(
    cfg: GhostDeskConfig, client_id: str | None, target_profile: str
) -> dict[str, Any] | None:
    """`session_snapshot(action='clone')` destination gate.

    The destination is by design a new profile name, so the source
    gate's exists/allowed-profile rule cannot apply to it directly:
    a restricted clone may create a fresh destination, but must not
    overwrite/hijack an existing foreign profile or a disk orphan.
    Occupancy is judged by the same `_profile_occupancy` helper.
    """
    allowed_profiles = _client_allowed_profiles(cfg, client_id)
    if allowed_profiles is None:
        return None
    occupants, disk_orphan, _exists = _profile_occupancy(cfg, target_profile)
    if disk_orphan or (occupants and target_profile not in allowed_profiles):
        return _text_block(
            {
                "error": "profile_forbidden",
                "profile": target_profile,
                "profile_in_use": True,
                "allowed_envs": _oauth.client_allowed_envs(cfg, client_id),
                "hint": (
                    f"Clone destination profile {target_profile!r} is already in use "
                    "by an environment outside this client's allowed_envs, or is an "
                    "orphaned on-disk profile; cloning into it would mount/overwrite "
                    "that profile's browser state. Pick a fresh destination profile "
                    "name, or ask the host operator to transfer ownership."
                ),
            },
            is_error=True,
        )
    return None


def _env_access_denied_block(
    cfg: GhostDeskConfig,
    client_id: str | None,
    env_name: str,
) -> dict[str, Any] | None:
    allowed = _oauth.client_allowed_envs(cfg, client_id)
    if allowed is None or _oauth.ALL_ENVS in allowed or env_name in allowed:
        return None
    return _text_block(
        {
            "error": "env_not_allowed",
            "env": env_name,
            "allowed_envs": allowed,
            "hint": (
                "This MCP client is not permitted to access that environment; use an allowed "
                "env, create a new env with env_create, or ask the host operator to grant "
                "this client the environment in allowed_envs."
            ),
        },
        is_error=True,
    )


def _verify_env_lock_atomically(
    cfg: GhostDeskConfig,
    env_name: str,
    client_id: str,
    lock_token: str,
) -> dict[str, Any]:
    """Re-verify lock ownership atomically via the public env_lock API.

    Delegates to `env_lock.verify_lock_holder` (BEGIN IMMEDIATE, expired-row
    purge + re-read under the write lock); return/error semantics are
    unchanged from the former bare-SQL path here.
    """
    return _env_lock.verify_lock_holder(cfg, env_name, client_id, lock_token)


def _reload_cfg_before_mutation(cfg: GhostDeskConfig) -> dict[str, Any] | None:
    """Reload disk config before a mutating op; returns an error payload or None.

    Prevents a long-lived gateway's stale in-memory `cfg` from resurrecting
    environments a host CLI invocation already deleted from disk (or losing
    other externally-saved global fields) on the next `cfg.save()`.
    """
    try:
        cfg.reload()
    except Exception as exc:  # fail closed: never overwrite disk from stale memory
        return {
            "error": "config_reload_failed",
            "detail": _scrub_token_text(str(exc))[:300],
            "hint": "On-disk config could not be reloaded; refusing to mutate from stale in-memory config. Fix config.toml, then retry.",
        }
    return None


def _try_reload_cfg(cfg: GhostDeskConfig) -> bool:
    """Best-effort disk reload for read-only env-management entry points.

    Returns True on success (or missing file no-op). On failure the caller
    keeps the current in-memory config, i.e. never worse than not reloading.
    """
    try:
        cfg.reload()
    except Exception:
        return False
    return True


def _removable_env_workspace(cfg: GhostDeskConfig, env: SandboxEnvConfig) -> Path | None:
    """Only remove workspaces that live under `state_dir/envs/<name>` (never the shared default one).

    R20 strict parent check (mirrors the chrome-policies guard in
    `remove_env_workspace`): `base` must be exactly one component below the
    resolved `state_dir/envs` root. A hand-written config env named e.g.
    `".."` or `"../x"` resolves `base` to `state_dir` itself (or elsewhere
    outside `envs/`), where the old `ws == base or base in ws.parents` test
    would happily match the shared default workspace — the strict parent
    equality refuses every such traversed name (workspace kept, reported
    through the existing skipped/not-removable path).
    """
    if env.workspace_dir is None:
        return None
    try:
        ws = Path(env.workspace_dir).resolve()
        envs_root = (cfg.state_dir / "envs").resolve()
        base = (cfg.state_dir / "envs" / env.name).resolve()
    except OSError:
        return None
    if base.parent != envs_root:
        return None
    if ws == base or base in ws.parents:
        return ws
    return None


def remove_env_workspace(cfg: GhostDeskConfig, env: SandboxEnvConfig) -> dict[str, Any]:
    ws = _removable_env_workspace(cfg, env)
    # Per-env chrome-policies live at state_dir/envs/<env>/chrome-policies
    # (sibling of the workspace, see container.chrome_policy_host_dir): the
    # workspace rmtree alone would leave them behind on env_delete. Remove
    # that env-exclusive dir too, validated to sit exactly under
    # state_dir/envs/<env>/ -- never profiles/ or its .snapshots.
    chrome_dir: Path | None = None
    try:
        candidate = (cfg.state_dir / "envs" / env.name / "chrome-policies").resolve()
        envs_root = (cfg.state_dir / "envs").resolve()
        # Exactly state_dir/envs/<one env component>/chrome-policies: a
        # traversed env name resolving elsewhere under state_dir is refused.
        if candidate.name == "chrome-policies" and candidate.parent.parent == envs_root:
            chrome_dir = candidate
    except OSError:
        chrome_dir = None
    # R16: converge rmtree failures instead of silently swallowing them
    # with `ignore_errors=True`. Both removals are attempted (errors
    # collected), then any target path that still exists raises OSError
    # so the caller's compensation path (env_delete's structured
    # env_workspace_remove_failed + R15 claim/allowed handling, CLI
    # delete) can perceive the failure instead of reporting success.
    pending: list[Path] = []
    chrome_removed = False
    if chrome_dir is not None and chrome_dir.exists():
        try:
            shutil.rmtree(chrome_dir, ignore_errors=True)
        except Exception:
            pass  # converged below by the still-exists check
        chrome_removed = not chrome_dir.exists()
        if chrome_dir.exists():
            pending.append(chrome_dir)
    if ws is None:
        if pending:
            raise OSError(
                "workspace removal incomplete: "
                + ", ".join(f"{p} still exists" for p in pending)
            )
        return {
            "workspace_removed": False,
            "workspace_skipped": "workspace is outside state_dir/envs/<name>",
            "workspace": str(env.workspace_dir) if env.workspace_dir else None,
            "chrome_policies": str(chrome_dir) if chrome_dir is not None else None,
            "chrome_policies_removed": chrome_removed,
        }
    if not ws.exists():
        if pending:
            raise OSError(
                "workspace removal incomplete: "
                + ", ".join(f"{p} still exists" for p in pending)
            )
        return {
            "workspace_removed": False,
            "workspace": str(ws),
            "workspace_skipped": "absent",
            "chrome_policies": str(chrome_dir) if chrome_dir is not None else None,
            "chrome_policies_removed": chrome_removed,
        }
    try:
        shutil.rmtree(ws, ignore_errors=True)
    except Exception:
        pass  # converged below by the still-exists check
    if ws.exists():
        pending.append(ws)
    if pending:
        raise OSError(
            "workspace removal incomplete: "
            + ", ".join(f"{p} still exists" for p in pending)
        )
    return {
        "workspace_removed": True,
        "workspace": str(ws),
        "chrome_policies": str(chrome_dir) if chrome_dir is not None else None,
        "chrome_policies_removed": chrome_removed,
    }


async def purge_env_runtime(
    cfg: GhostDeskConfig,
    env: SandboxEnvConfig,
    driver: Any | None = None,
) -> dict[str, Any]:
    """Stop the container, remove its runtime unit, then revoke its OAuth/UI credentials."""
    active_driver = driver or _resolve_env_driver(cfg, env.name)
    down_res = await asyncio.to_thread(active_driver.down, env.name)
    out: dict[str, Any] = {
        "driver": active_driver.driver_name,
        "down": down_res,
        "down_ok": bool(down_res.get("ok")),
    }
    if not out["down_ok"]:
        return out
    remove_res = await asyncio.to_thread(active_driver.remove, env.name)
    out["remove"] = remove_res
    out["remove_ok"] = bool(remove_res.get("ok", True))
    if not out["remove_ok"]:
        return out
    out["revoked"] = _oauth.revoke_env_credentials(cfg, env.name)
    return out


async def handle_env_list(
    cfg: GhostDeskConfig, *, env_name: str, client_id: str | None = None
) -> dict[str, Any]:
    from .container import _probe_daemon_health  # noqa: PLC0415

    # Read-only entry: refresh from disk once so externally added/deleted
    # envs are reflected; reload failure falls back to in-memory cfg.
    _try_reload_cfg(cfg)
    # Global clients carry `env == ""` on their token; the reported "current"
    # env then falls back to the configured default so driver lookups stay sane.
    current = str(env_name or "").strip() or str(getattr(cfg, "default_env", "") or "")
    allowed = _oauth.client_allowed_envs(cfg, client_id)
    allowed_set = None if allowed is None else set(allowed)
    locks = {
        item["env"]: {
            key: item[key]
            for key in ("agent_name", "purpose", "acquired_at", "expires_at")
        }
        for item in _env_lock.list_locks(cfg)
    }
    envs_out: list[dict[str, Any]] = []
    clients = _oauth.list_clients(cfg)

    def _binds(client: dict[str, Any], name: str) -> bool:
        allowed_envs = client.get("allowed_envs") or []
        return _oauth.ALL_ENVS in allowed_envs or name in allowed_envs

    for name, item in sorted(cfg.envs.items()):
        if (
            allowed_set is not None
            and _oauth.ALL_ENVS not in allowed_set
            and name not in allowed_set
        ):
            continue
        # Sync httpx probe must not block the event loop (one per visible env).
        health = await asyncio.to_thread(_probe_daemon_health, item, timeout=1.0)
        envs_out.append(
            {
                "name": name,
                "profile": item.profile,
                "enabled": item.enabled,
                "backend": str(getattr(item, "backend", "sandbox") or "sandbox"),
                "display": str(getattr(item, "display", "") or ""),
                "wayland_display": str(getattr(item, "wayland_display", "") or ""),
                "xdg_runtime_dir": str(getattr(item, "xdg_runtime_dir", "") or ""),
                "vnc_backend": str(getattr(item, "vnc_backend", "") or ""),
                "protected": bool(getattr(item, "protected", False)),
                "runtime_driver": _resolve_env_driver(cfg, name).driver_name,
                "gpu_mode": item.gpu_mode,
                "resolution": item.resolution,
                "daemon_endpoint": f"{item.daemon_host}:{item.daemon_port}",
                "vnc_port": item.vnc_port,
                "daemon_online": health is not None,
                "chrome_running": bool(health.get("chrome_running")) if health else None,
                "control_mode": health.get("control_mode") if health else None,
                "clients_bound": sum(1 for c in clients if _binds(c, name)),
                "is_current": name == current,
                "allow_js_eval": True,  # deprecated恒true: no JS gate (see config.py)
                "lock": locks.get(name),
            }
        )
    return _text_block(
        {
            "environments": envs_out,
            "count": len(envs_out),
            "current_env": current,
            "allowed_envs": allowed,
            "runtime_driver": _resolve_env_driver(cfg, current or None).driver_name,
        }
    )


async def handle_env_create(
    cfg: GhostDeskConfig, args: dict[str, Any], *, client_id: str | None = None
) -> dict[str, Any]:
    cid = _caller_client_id(client_id)

    name = str(args.get("name") or "").strip().lower()
    if not name:
        return _text_block({"error": "name is required"}, is_error=True)
    agent_name = str(args.get("agent_name") or "").strip()
    purpose = str(args.get("purpose") or "").strip()
    if bool(agent_name) != bool(purpose):
        return _text_block(
            {
                "error": "agent_name and purpose must be provided together when pre-locking a new environment",
            },
            is_error=True,
        )
    supplied_lock_token = str(args.get("lock_token") or "")
    # Pre-lock TTL (R16): same clamp口径 as env_select (default
    # DEFAULT_LOCK_TTL, floor 30, ceiling MAX_LOCK_TTL=86400); only
    # consumed when agent_name+purpose actually pre-lock below.
    lock_ttl = _int_arg(args, "lock_ttl", _env_lock.DEFAULT_LOCK_TTL)
    lock_ttl = max(30, min(lock_ttl, _env_lock.MAX_LOCK_TTL))

    with cfg.locked():  # R17: reload -> gates -> create_env/rewrite(save) in one exclusive section (sync only; driver.up await stays outside)
        # Mutating op: reload disk config first so a CLI-side env deletion /
        # global-field change is honoured instead of resurrected by save().
        reload_err = _reload_cfg_before_mutation(cfg)
        if reload_err is not None:
            return _text_block(reload_err, is_error=True)

        # --- Privilege gate for pre-existing envs: BEFORE any mutation ---
        # `cfg.get_env` mirrors `create_env` existence semantics (incl. the
        # auto-materialized default env). A caller outside `allowed_envs`
        # (stdio/local-stdio exempt, via `_env_access_denied_block`) must not
        # touch an existing env at all: no `add_allowed_env` self-grant, no
        # no lock, no start.
        pre_existing = cfg.get_env(name)
        pre_lock = _env_lock.get_lock(cfg, name)
        if pre_existing is not None:
            denied = _env_access_denied_block(cfg, client_id, name)
            if denied is not None:
                return denied
        elif pre_existing is None:
            # --- Profile-hijack gate for brand-new envs (R14, orphan R15) ---
            # Only pre-existing envs were gated on `allowed_envs` above; a
            # fresh env could previously bind ANY existing profile (e.g. a
            # restricted client with allowed=["sandbox-a"] creating
            # name="pwn", profile="default"), mounting another env's Chrome
            # login-state directory into a container the caller controls.
            # The target profile is the explicit `profile` argument, or the
            # profile derived from the new env name (`create_env` defaults
            # profile=name) when the argument is omitted — both are checked
            # the same way. Occupants are: every registered env using the
            # profile, the synthetic default env (see below), and — when
            # none of those use it — a disk orphan: `profiles_dir/<profile>`
            # already exists and is non-empty (env_delete deliberately
            # preserves profiles, so a deleted env leaves its login-state
            # dir behind with no registered owner). Block unless EVERY
            # occupant is within the caller's `allowed_envs` (an orphan
            # marker is never within allowed_envs, so orphan binding always
            # blocks for restricted clients); a profile that does not exist
            # or is an empty directory, with no occupants, is allowed.
            # Stdio/local-stdio are exempt (`client_allowed_envs` is None /
            # holds "*"), so operator profile reuse is unchanged. The
            # refusal happens before any mutation: no env creation, no
            # save, no `add_allowed_env` grant, no lock, no
            # no start. The refusal never names
            # an occupying env: `env_list` already hides allowed-outside
            # env names from restricted clients, so returning one here
            # would leak them.
            allowed_envs = _oauth.client_allowed_envs(cfg, client_id)
            if allowed_envs is not None and _oauth.ALL_ENVS not in allowed_envs:
                target_profile = str(args.get("profile") or "").strip() or name
                # Shared occupancy判定 (`_profile_occupancy`, R16): every
                # registered env using the profile except the new env
                # itself, the synthetic default env whenever the target
                # is the default profile and it has not been materialized
                # (including when the new env's name IS `default_env`:
                # that new env would be the occupant, so it may only
                # claim the default profile when `default_env` is within
                # the caller's allowed_envs), and the disk-orphan marker
                # for a non-empty profile dir with no occupant.
                occupants, disk_orphan, _exists = _profile_occupancy(
                    cfg, target_profile, exclude_env_name=name
                )
                if disk_orphan or (occupants and not all(o in allowed_envs for o in occupants)):
                    return _text_block(
                        {
                            "error": "profile_forbidden",
                            "env": name,
                            "profile": target_profile,
                            "profile_in_use": True,
                            "allowed_envs": allowed_envs,
                            "hint": (
                                f"Profile {target_profile!r} is already in use (by an "
                                "environment outside this client's allowed_envs, or by an "
                                "orphaned on-disk profile with no registered environment); "
                                "binding it to a new environment would mount that profile's "
                                "browser state into an environment you control. Create the "
                                "env with your own new profile, omit `profile` to derive a "
                                "fresh one from the env name, or ask the host operator to "
                                "grant access to the occupying environment / transfer "
                                "ownership of the orphaned profile."
                            ),
                        },
                        is_error=True,
                    )
        # Never mutate/start an env another agent is holding (also blocks
        # resurrecting a name that still carries a residual foreign lock row).
        if pre_lock is not None and str(pre_lock["client_id"]) != cid:
            return _env_locked_block(name, pre_lock)
        # `allow_js_eval` is deprecated/no-op (R26): accepted for backwards
        # compatibility and落盘 below, but it gates nothing — no lock is
        # required to rewrite the stored field on an existing env.
        try:
            target, created = cfg.create_env(
                name,
                profile=(str(args.get("profile")).strip() or None) if args.get("profile") else None,
                gpu_mode=(str(args.get("gpu_mode")).strip() or None) if args.get("gpu_mode") else None,
                resolution=(str(args.get("resolution")).strip() or None) if args.get("resolution") else None,
                allow_js_eval=bool(args.get("allow_js_eval", False)),
            )
        except Exception as exc:
            return _text_block(
                {"error": _scrub_token_text(str(exc), supplied_lock_token)}, is_error=True
            )

        # Never mutate/start an existing environment that another agent is holding.
        existing_lock = _env_lock.get_lock(cfg, target.name)
        if existing_lock is not None and str(existing_lock["client_id"]) != cid:
            return _env_locked_block(target.name, existing_lock)

        if created:
            # Only brand-new environments auto-grant visibility to their creator
            # (stdio sees all already; `add_allowed_env` is a no-op for it).
            # Existing envs were gated on `allowed_envs` above and are never
            # self-granted anywhere in this handler.
            _oauth.add_allowed_env(cfg, client_id, target.name)

        # Pre-lock BEFORE any existing-env rewrite: if acquisition fails
        # (foreign holder, or same-holder renewal without its token) the call
        # stops here with the existing env's config untouched.
        lock_res: dict[str, Any] | None = None
        if agent_name and purpose:
            lock_res = _env_lock.acquire(
                cfg,
                target.name,
                cid,
                agent_name[:120],
                purpose[:500],
                ttl_sec=lock_ttl,
                lock_token=supplied_lock_token or None,
            )
            if not lock_res.get("ok"):
                return _env_locked_block(
                    target.name,
                    lock_res.get("locked_by"),
                    detail=str(lock_res.get("detail") or "lock_held"),
                )

        if not created and "allow_js_eval" in args:
            # Deprecated/no-op field落盘 (see above): stored for backwards
            # compatibility only; it no longer gates browser_eval anywhere.
            target.allow_js_eval = bool(args.get("allow_js_eval"))
            cfg.save()

    start = bool(args.get("start", True))
    result: dict[str, Any] = {
        "ok": True,
        "created": created,
        "env": target.name,
        "profile": target.profile,
        "gpu_mode": target.gpu_mode,
        "resolution": target.resolution,
        "daemon_endpoint": f"{target.daemon_host}:{target.daemon_port}",
        "vnc_port": target.vnc_port,
        "workspace": str(target.workspace_dir),
        "allow_js_eval": True,  # deprecated恒true: no JS gate (see config.py)
    }
    if lock_res is not None:
        result.update(_lock_payload(lock_res))
    if start:
        driver = _resolve_env_driver(cfg, target.name)
        try:
            up_res = await asyncio.to_thread(driver.up, target.name)
        except Exception as exc:
            # Orphan-lock guard (R14): a raising `driver.up` must not
            # strand a lock this call just acquired until its TTL. A
            # lock newly acquired by THIS call (not a renewal) is
            # released atomically through the ownership-checked public
            # release path; a renewed lock stays with its holder.
            lock_released = False
            if lock_res is not None and not lock_res.get("renewed"):
                released_res = _env_lock.release(
                    cfg,
                    target.name,
                    lock_token=str(lock_res.get("lock_token") or ""),
                    client_id=cid,
                )
                lock_released = bool(released_res.get("released"))
            return _text_block(
                {
                    "ok": False,
                    "error": "env_start_failed",
                    "env": target.name,
                    "created": created,
                    "profile": target.profile,
                    "detail": _scrub_token_text(
                        str(exc), supplied_lock_token, (lock_res or {}).get("lock_token")
                    )[:300],
                    "lock_released": lock_released,
                    "lock_renewed": bool(lock_res.get("renewed")) if lock_res else False,
                    "hint": (
                        "driver.up raised during env_create start; the environment "
                        "config was persisted — retry env_select(start_if_down=true) "
                        "once the driver error is resolved."
                    ),
                },
                is_error=True,
            )
        result["started"] = bool(up_res.get("ok"))
        result["start_result"] = {
            "ok": up_res.get("ok"),
            "service": up_res.get("service"),
            "error": up_res.get("error", ""),
            "daemon_health": up_res.get("daemon_health"),
        }
        if not result["started"]:
            # R17: this is an error response (`is_error=True` below), so
            # it carries no token plaintext. A lock freshly acquired by
            # THIS call is released server-side (mirroring the raising
            # `driver.up` path above and env_select's env_offline
            # path) instead of handing its token back in an error; a
            # renewal stays with the holder, who already presented the
            # token and therefore already has it.
            fresh_released = False
            if lock_res is not None and not lock_res.get("renewed"):
                released_res = _env_lock.release(
                    cfg,
                    target.name,
                    lock_token=str(lock_res.get("lock_token") or ""),
                    client_id=cid,
                )
                fresh_released = bool(released_res.get("released"))
            result.pop("lock_token", None)
            result.pop("lock_expires_in", None)
            result["lock_released"] = fresh_released
            result["start_result"]["error"] = _scrub_token_text(
                result["start_result"].get("error") or "",
                supplied_lock_token,
                (lock_res or {}).get("lock_token"),
            )
            result["hint"] = (
                f"Environment config persisted; retry with env_select(start_if_down=true) "
                f"or inspect driver logs for env {target.name!r}."
            )
            if lock_res is not None:
                result["lock_hint"] = (
                    "The pre-acquired lock was released by this failed start: simply "
                    "retry env_create/env_select with agent_name+purpose once the driver "
                    "error is resolved."
                    if fresh_released
                    else (
                        "Your renewed env lock was kept: retry startup with env_select "
                        "presenting the same lock_token you used to renew it."
                        if lock_res.get("renewed")
                        else "The pre-acquired lock was kept so you can retry startup."
                    )
                )
    result["next_step"] = (
        f"Pass the returned lock_token on desktop/GUI/browser/locked tool calls "
        f"(or call env_select with env={target.name!r}, agent_name, and purpose to acquire/renew a lock_token). "
        f"`terminal_exec` is lock-free and accepts an optional env."
    )
    return _text_block(result, is_error=start and not result.get("started", True))


async def handle_env_select(
    cfg: GhostDeskConfig,
    args: dict[str, Any],
    *,
    env_name: str,
    client_id: str | None = None,
    probe_timeout_sec: float = ENV_SELECT_PROBE_TIMEOUT_SEC,
    probe_total_sec: float = ENV_SELECT_PROBE_TOTAL_SEC,
    probe_initial_delay_sec: float = ENV_SELECT_PROBE_INITIAL_DELAY_SEC,
    probe_max_delay_sec: float = ENV_SELECT_PROBE_MAX_DELAY_SEC,
) -> dict[str, Any]:
    cid = _caller_client_id(client_id)
    from .container import _probe_daemon_health  # noqa: PLC0415

    target_name = str(args.get("env") or "").strip().lower()
    if not target_name:
        return _text_block({"error": "env is required"}, is_error=True)
    agent_name = str(args.get("agent_name") or "").strip()
    purpose = str(args.get("purpose") or "").strip()
    if not agent_name or not purpose:
        return _text_block(
            {
                "error": "agent_name and purpose are required for env_select",
                "hint": "They identify the exclusive lock owner and reason; both are mandatory.",
            },
            is_error=True,
        )
    # Refresh disk config first: a long-lived gateway must not start an
    # env a host CLI invocation already deleted from disk. Fail closed
    # (config_reload_failed) rather than acting on stale memory.
    reload_err = _reload_cfg_before_mutation(cfg)
    if reload_err is not None:
        return _text_block(reload_err, is_error=True)
    target = cfg.get_env(target_name)
    if target is None:
        return _text_block(
            {
                "error": "env_not_found",
                "detail": f"Unknown or disabled environment {target_name!r}",
                "env": target_name,
                "hint": "Use env_list to see available environments or env_create to add one.",
            },
            is_error=True,
        )
    if not target.enabled:
        return _text_block(
            {
                "error": "env_disabled",
                "detail": f"Unknown or disabled environment {target_name!r}",
                "env": target_name,
                "hint": "Use env_list to see available environments or env_create to add one.",
            },
            is_error=True,
        )

    denied = _env_access_denied_block(cfg, client_id, target_name)
    if denied is not None:
        return denied

    lock_token = str(args.get("lock_token") or "")
    lock_ttl = _int_arg(args, "lock_ttl", _env_lock.DEFAULT_LOCK_TTL)
    lock_ttl = max(30, min(lock_ttl, _env_lock.MAX_LOCK_TTL))
    lock_res = _env_lock.acquire(
        cfg,
        target_name,
        cid,
        agent_name[:120],
        purpose[:500],
        ttl_sec=lock_ttl,
        lock_token=lock_token or None,
    )
    if not lock_res.get("ok"):
        # Never start a container owned by another agent.
        return _env_locked_block(
            target_name,
            lock_res.get("locked_by"),
            detail=str(lock_res.get("detail") or "lock_held"),
        )

    health = await asyncio.to_thread(_probe_daemon_health, target, timeout=1.5)
    started_now = False
    start_result: dict[str, Any] | None = None
    if health is None and bool(args.get("start_if_down", False)):
        try:
            up_res = await asyncio.to_thread(_resolve_env_driver(cfg, target_name).up, target_name)
        except Exception as exc:
            # Orphan-lock guard (R14): a raising `driver.up` previously
            # propagated with the just-acquired lock stranded (no token
            # ever returned). Release a lock newly acquired by THIS
            # call atomically (ownership-checked public path); a
            # renewal keeps the holder's lock untouched.
            lock_released = False
            if not lock_res.get("renewed"):
                released_res = _env_lock.release(
                    cfg,
                    target_name,
                    lock_token=str(lock_res.get("lock_token") or ""),
                    client_id=cid,
                )
                lock_released = bool(released_res.get("released"))
            _scrubbed_exc = _scrub_token_text(
                str(exc), lock_token, lock_res.get("lock_token")
            )[:300]
            return _text_block(
                {
                    "ok": False,
                    "error": "env_start_failed",
                    "env": target_name,
                    "detail": _scrubbed_exc,
                    "lock_released": lock_released,
                    "lock_renewed": bool(lock_res.get("renewed")),
                    "started_now": False,
                    "start_result": {"ok": False, "error": _scrubbed_exc},
                    "hint": (
                        "driver.up raised during env_select start; retry env_select "
                        "with start_if_down=true once the driver error is resolved."
                        if lock_released
                        else "driver.up raised during env_select start; your renewed "
                        "env lock was retained — retry env_select with start_if_down=true "
                        "and the same lock_token."
                    ),
                },
                is_error=True,
            )
        started_now = bool(up_res.get("ok"))
        start_result = {
            "ok": up_res.get("ok"),
            "service": up_res.get("service"),
            "error": _scrub_token_text(
                up_res.get("error", ""), lock_token, lock_res.get("lock_token")
            ),
        }
        # Avoid redundant post-`up` health probe when the driver already verified
        # live `/healthz` (`control_mode` / `screen_size` present and `ok=True`).
        _up_dh = up_res.get("daemon_health") if isinstance(up_res, dict) else None
        if (
            started_now
            and isinstance(_up_dh, dict)
            and _up_dh.get("ok") is True
            and ("control_mode" in _up_dh or "screen_size" in _up_dh)
        ):
            health = _up_dh
        else:
            # Retry the post-start health probe (slow container/daemon boot
            # routinely outlasts a single 2.5s probe): immediate first
            # attempt, then backoff 0.5s -> 2s inside a ~25s total window;
            # stop at the first successful probe.
            health = await asyncio.to_thread(
                _probe_daemon_health, target, timeout=probe_timeout_sec
            )
            _probe_deadline = time.monotonic() + max(0.0, float(probe_total_sec))
            _probe_delay = max(0.0, float(probe_initial_delay_sec))
            _probe_max_delay = max(_probe_delay, float(probe_max_delay_sec))
            while health is None:
                _remaining = _probe_deadline - time.monotonic()
                if _remaining <= 0:
                    break
                await asyncio.sleep(min(_probe_delay, _remaining))
                health = await asyncio.to_thread(
                    _probe_daemon_health, target, timeout=probe_timeout_sec
                )
                _probe_delay = min(_probe_delay * 2 if _probe_delay else _probe_max_delay, _probe_max_delay)
    if health is None:
        # A lock acquired fresh by THIS call (not a renewal) must not be
        # stranded for the full TTL when the start/probe ultimately
        # fails: a caller that drops the returned lock_token would
        # otherwise lock every other agent out for up to 3600s. Release
        # it through the ownership-checked public path and say so in the
        # reply (no lock_token is returned on this error path, R16).
        # Renewal failures keep the holder's lock untouched.
        fresh_lock_released = False
        if not lock_res.get("renewed"):
            released_res = _env_lock.release(
                cfg,
                target_name,
                lock_token=str(lock_res.get("lock_token") or ""),
                client_id=cid,
            )
            fresh_lock_released = bool(released_res.get("released"))
        if fresh_lock_released:
            offline_hint = (
                "The env lock acquired by this call has been released: simply "
                "retry env_select — with start_if_down=true if the env is down "
                "— once the daemon is reachable, or start it on the host via "
                f"`ghostdesk up --env {target_name}` and retry env_select."
            )
        elif lock_res.get("renewed"):
            offline_hint = (
                "Your renewed env lock was kept: retry env_select with "
                "start_if_down=true AND the lock_token you presented to "
                "renew/keep this lock (do not re-acquire without it), or "
                f"start it on the host via `ghostdesk up --env {target_name}` "
                "and retry with the same lock_token."
            )
        else:
            offline_hint = (
                "The env lock was acquired and is held for you: retry "
                "env_select with start_if_down=true once the daemon is "
                "reachable, or start it on the host via "
                f"`ghostdesk up --env {target_name}` and retry env_select."
            )
        # R16: never expand `_lock_payload` here -- a fresh lock's token
        # is already invalid (released above) and a renewal's caller
        # already holds the original token it presented, so this error
        # reply carries no lock_token/claim_token plaintext at all,
        # only lock_released/lock_renewed status.
        return _text_block(
            {
                "error": "env_offline",
                "env": target_name,
                "detail": f"daemon unreachable at {target.daemon_host}:{target.daemon_port}",
                "hint": offline_hint,
                "lock_released": fresh_lock_released,
                "lock_renewed": bool(lock_res.get("renewed")),
                "started_now": started_now,
                "start_result": start_result,
            },
            is_error=True,
        )

    if client_id is None:
        _oauth.ensure_local_client(cfg, client_id=cid, env_name=env_name)
    return _text_block(
        {
            "ok": True,
            "env": target_name,
            "started_now": started_now,
            "start_result": start_result,
            **_lock_payload(lock_res),
            "usage": "Pass lock_token in every subsequent desktop/GUI/browser/locked tool call to operate on this environment (`terminal_exec` is lock-free and accepts optional env).",
        }
    )


async def handle_env_unlock(
    cfg: GhostDeskConfig, args: dict[str, Any], *, client_id: str | None = None
) -> dict[str, Any]:
    cid = _caller_client_id(client_id)
    target_name = str(args.get("env") or "").strip().lower()
    token = str(args.get("lock_token") or "")
    if not target_name:
        return _text_block({"error": "env is required"}, is_error=True)
    if not token:
        return _text_block({"error": "lock_token is required"}, is_error=True)
    # Refresh from disk first (best-effort, same口径 as env_list): a
    # long-lived gateway must see envs a host CLI created after load.
    _try_reload_cfg(cfg)
    target = cfg.get_env(target_name)
    if target is None:
        # Residual-claim cleanup (R15): a failed env_delete may have
        # deleted the env config while retaining its delete claim to
        # TTL and returning the claim_token for exactly this call. The
        # purge already revoked the env from the caller's allowed_envs,
        # so neither the unknown-env nor the allowed gate may block
        # clearing it — but only the claim's own client may proceed,
        # and `release` below still verifies the token atomically.
        # Any other caller still gets the plain unknown-env error.
        row = _env_lock.get_lock(cfg, target_name)
        if row is None or str(row["client_id"]) != cid:
            return _text_block({"error": f"Unknown environment {target_name!r}"}, is_error=True)
    else:
        # allowed_envs gate (stdio exempt via client_id=None -> unrestricted):
        # unauthorized clients get env_not_allowed with no lock-owner leak.
        denied = _env_access_denied_block(cfg, client_id, target_name)
        if denied is not None:
            return denied
    released = _env_lock.release(cfg, target_name, lock_token=token, client_id=cid)
    if not released.get("ok"):
        return _text_block(
            {
                "error": released.get("error") or "unlock_failed",
                "env": target_name,
                "locked_by": released.get("locked_by"),
            },
            is_error=True,
        )
    return _text_block(
        {
            "ok": True,
            "env": target_name,
            "was_locked": bool(released.get("was_locked")),
            "released": bool(released.get("released")),
        }
    )


async def handle_env_stop(
    cfg: GhostDeskConfig, args: dict[str, Any], *, client_id: str | None = None
) -> dict[str, Any]:
    cid = _caller_client_id(client_id)

    target_name = str(args.get("env") or "").strip().lower()
    if not target_name:
        return _text_block({"error": "env is required"}, is_error=True)
    # Refresh from disk first (best-effort, same口径 as env_list): a
    # long-lived gateway must see envs a host CLI created after load.
    _try_reload_cfg(cfg)
    target = cfg.get_env(target_name)
    if target is None:
        return _text_block({"error": f"Unknown environment {target_name!r}"}, is_error=True)

    denied = _env_access_denied_block(cfg, client_id, target_name)
    if denied is not None:
        return denied

    token = str(args.get("lock_token") or "")
    # Atomic stop authorization + placeholder (TOCTOU fix): reuse the
    # claim mechanism under BEGIN IMMEDIATE with stop semantics, so the
    # placeholder row reads agent_name="env_stop"/purpose="stop-claim"
    # in `list_locks` instead of masquerading as an env_delete claim.
    # When unlocked, `begin_delete(operation="stop", ...)` inserts a
    # short-TTL claim row for this client in the same transaction that
    # proves no lock exists, so a concurrent `env_select` cannot grab
    # the lock in the window before the awaited `driver.down()` and
    # then be killed by that down. When locked by this client, the
    # holder token is rechecked atomically ("held" mode, unchanged
    # semantics); a foreign lock is refused, and a same-client lock
    # without its token still requires the token. A same-client retry
    # after a failed stop re-arms the claim. Clearing/re-verifying the
    # claim matches on client+token only, so the stop label never
    # affects release.
    # R19 claim re-arm透传: a retry after a failed stop presents the
    # previous response's claim_token -- callers pass it in the
    # `lock_token` argument (the wire field this tool already has),
    # or explicitly as `claim_token`; either is forwarded to
    # `begin_delete` as the claim token. With an active same-client
    # claim retained from the failed attempt, only a matching token
    # re-arms it; without one the call refuses `env_locked`.
    claim_token_arg = str(args.get("claim_token") or token or "")
    begin_res = _env_lock.begin_delete(
        cfg,
        target_name,
        cid,
        token or None,
        operation="stop",
        agent_name="env_stop",
        purpose="stop-claim",
        claim_token=claim_token_arg or None,
    )
    if not begin_res.get("ok"):
        lock_error = str(begin_res.get("error") or "env_locked")
        if lock_error == "env_locked":
            return _env_locked_block(
                target_name,
                begin_res.get("locked_by"),
                detail=str(begin_res.get("detail") or "lock_held"),
                hint=str(begin_res.get("hint") or "") or None,
            )
        if lock_error == "lock_token_required":
            return _text_block(
                {
                    "error": "lock_token_required",
                    "env": target_name,
                    "locked_by": begin_res.get("locked_by"),
                    "hint": "The environment is locked; pass the lock_token returned by env_select.",
                },
                is_error=True,
            )
        return _text_block(
            {
                "error": "invalid_lock_token",
                "env": target_name,
                "locked_by": begin_res.get("locked_by"),
            },
            is_error=True,
        )
    lock_mode = str(begin_res.get("mode") or "held")
    claim_token = str(begin_res.get("claim_token") or "")

    driver = _resolve_env_driver(cfg, target_name)
    try:
        down_res = await asyncio.to_thread(driver.down, target_name)
    except Exception as exc:
        # Driver raised (distinct from a returned ok=False, which keeps
        # the claim/lock for retry below): return a structured failure
        # and atomically clear *our own* stop-claim so no 300s placeholder
        # is stranded; in held mode the caller's real lock is NOT
        # released (only a successful down may release it).
        claim_cleared_exc = False
        if lock_mode == "claim" and claim_token:
            cleared_exc = _env_lock.clear_delete_claim(
                cfg, target_name, cid, claim_token
            )
            claim_cleared_exc = bool(cleared_exc.get("released"))
        _scrubbed_exc = _scrub_token_text(str(exc), token, claim_token)[:300]
        exc_payload: dict[str, Any] = {
            "ok": False,
            "error": "env_stop_failed",
            "detail": _scrubbed_exc,
            "env": target_name,
            "driver": driver.driver_name,
            "stopped": False,
            "down": {"ok": False, "error": _scrubbed_exc},
            "lock_mode": lock_mode,
            "lock_released": False,
            "claim_released": claim_cleared_exc,
            "lock": _env_lock.locked_by(cfg, target_name),
            "hint": (
                "The stop-claim was cleared after driver.down raised; retry env_stop "
                "or env_select to proceed."
                if lock_mode == "claim"
                else "driver.down raised; your real env lock was retained (not released) "
                "— retry env_stop with the same lock_token or release it with env_unlock."
            ),
        }
        return _text_block(exc_payload, is_error=True)
    release_lock = bool(args.get("release_lock", True))
    release_res: dict[str, Any] | None = None
    claim_cleared = False
    if down_res.get("ok"):
        if lock_mode == "claim" and claim_token:
            # Claim mode holds no real user lock: always clear the
            # placeholder on success (atomically re-verifying ownership,
            # so another client's lock is never released here) so a
            # following env_select can proceed. `release_lock` governs
            # only the held-lock path below.
            cleared = _env_lock.clear_delete_claim(
                cfg, target_name, cid, claim_token
            )
            claim_cleared = bool(cleared.get("released"))
        elif lock_mode == "held" and release_lock:
            release_res = _env_lock.release(
                cfg, target_name, lock_token=token, client_id=cid
            )
    # On a returned ok=False failure (not an exception — see above) the
    # claim/held lock is deliberately retained to its TTL (same-client
    # retry re-arms it; after expiry it is reclaimable), so no
    # env_select can slip in while a retry is pending.
    if isinstance(down_res.get("error"), str):
        down_res = {
            **down_res,
            "error": _scrub_token_text(down_res["error"], token, claim_token),
        }
    payload: dict[str, Any] = {
        "ok": bool(down_res.get("ok")),
        "env": target_name,
        "driver": driver.driver_name,
        "stopped": bool(down_res.get("ok")),
        "down": down_res,
        "lock_mode": lock_mode,
        "lock_released": bool(release_res and release_res.get("released")),
        "claim_released": claim_cleared,
        # R19 (supersedes R17's never-return): on a returned ok=False
        # failure the stop-claim is RETAINED for same-client retry,
        # and re-arming that claim now requires presenting its token
        # (see `begin_delete`) -- so this failure response returns the
        # live claim_token exactly once, for the caller to pass back
        # as `lock_token`/`claim_token` on the retry (transcripts
        # redact `claim_token` keys). On success the claim was already
        # cleared above (the token is dead) and None is returned.
        "claim_token": (
            claim_token
            if lock_mode == "claim" and not claim_cleared and not down_res.get("ok")
            else None
        ),
        "lock": _env_lock.locked_by(cfg, target_name),
    }
    if not down_res.get("ok"):
        payload["hint"] = (
            "Container stop failed; the lock/claim (if any) was kept until its TTL "
            "so you can retry env_stop with the same client."
            + (
                " Retrying env_stop must present this response's claim_token (pass it as "
                "lock_token or claim_token) to re-arm the retained claim; a retry without "
                "it is refused env_locked while the claim is active."
                if lock_mode == "claim"
                else " Release it with env_unlock using your lock_token, or retry env_stop."
            )
        )
    return _text_block(payload, is_error=not bool(down_res.get("ok")))


async def handle_env_delete(
    cfg: GhostDeskConfig,
    args: dict[str, Any],
    *,
    client_id: str | None = None,
    purge_runtime: Any = None,
    remove_workspace: Any = None,
) -> dict[str, Any]:
    cid = _caller_client_id(client_id)
    target_name = str(args.get("env") or "").strip().lower()
    confirm = str(args.get("confirm") or "")
    if not target_name:
        return _text_block({"error": "env is required"}, is_error=True)
    if confirm != target_name:
        return _text_block(
            {
                "error": "confirm_mismatch",
                "env": target_name,
                "hint": "Pass confirm=<env> (exactly equal) to acknowledge the destructive deletion.",
            },
            is_error=True,
        )
    # Mutating op: reload disk config first (honour CLI-side deletions).
    reload_err = _reload_cfg_before_mutation(cfg)
    if reload_err is not None:
        return _text_block(reload_err, is_error=True)
    # Only `protected` envs (the built-in `desktop10` host env / any
    # `host_x11` env) are undeletable; an env literally named `default` is an
    # ordinary sandbox env and deletes like any other.
    target = cfg.get_env(target_name)
    if target is None:
        return _text_block({"error": f"Unknown environment {target_name!r}"}, is_error=True)
    if bool(getattr(target, "protected", False)):
        return _text_block(
            {
                "error": "cannot_delete_protected_env",
                "env": target_name,
                "protected": True,
                "hint": (
                    f"Environment {target_name!r} is protected and cannot be deleted. "
                    "Stop it instead, or delete a regular environment."
                ),
            },
            is_error=True,
        )

    denied = _env_access_denied_block(cfg, client_id, target_name)
    if denied is not None:
        return denied

    token = str(args.get("lock_token") or "")
    # Atomic pre-purge authorization under BEGIN IMMEDIATE:
    # - locked by another client -> refuse (env_locked)
    # - locked by this client -> holder token must match (atomic recheck)
    # - unlocked -> insert a short-TTL delete-claim row for this client
    #   in the same transaction, so a concurrent env_select cannot grab
    #   the env between this check and the awaited purge below.
    # R19 claim re-arm透传 (same约定 as env_stop): a retry presents the
    # previous failure response's claim_token via `lock_token` (or an
    # explicit `claim_token` arg); only a matching token re-arms the
    # retained active claim.
    claim_token_arg = str(args.get("claim_token") or token or "")
    begin_res = _env_lock.begin_delete(
        cfg, target_name, cid, token or None, claim_token=claim_token_arg or None
    )
    if not begin_res.get("ok"):
        lock_error = str(begin_res.get("error") or "env_locked")
        if lock_error == "env_locked":
            return _env_locked_block(
                target_name,
                begin_res.get("locked_by"),
                detail=str(begin_res.get("detail") or "lock_held"),
                hint=str(begin_res.get("hint") or "") or None,
            )
        if lock_error == "lock_token_required":
            return _text_block(
                {
                    "error": "lock_token_required",
                    "env": target_name,
                    "locked_by": begin_res.get("locked_by"),
                    "hint": "The environment is locked; pass the holder's lock_token to delete it.",
                },
                is_error=True,
            )
        return _text_block(
            {
                "error": "invalid_lock_token",
                "env": target_name,
                "locked_by": begin_res.get("locked_by"),
            },
            is_error=True,
        )
    lock_mode = str(begin_res.get("mode") or "held")
    claim_token = str(begin_res.get("claim_token") or "")

    def _clear_claim() -> dict[str, Any]:
        if lock_mode == "claim" and claim_token:
            return _env_lock.clear_delete_claim(cfg, target_name, cid, claim_token)
        return {"ok": True, "released": False, "was_locked": False}

    def _restore_caller_allowed() -> bool:
        # Half-state compensation (R14, chosen over moving the revoke):
        # `purge_env_runtime` revokes credentials — including stripping
        # the target env from every client's `allowed_envs` — BEFORE
        # `cfg.delete_env` runs. If a later step then fails, the env
        # still exists in config but the caller has already lost its
        # grant and cannot retry. Moving the revoke to after a
        # successful `delete_env` was the alternative, but it would
        # split `purge_env_runtime` (shared with the host CLI delete,
        # which relies on revoke being part of the purge) and weaken
        # the window where a deleted env's tokens stay live; the R12
        # timing (claim/held lock held across the whole deletion and
        # released only at the very end) is untouched either way.
        # So: on any post-revoke failure, re-grant the target env to
        # the caller through the same transactional `add_allowed_env`
        # path `env_create` uses, and label the reply compensated.
        if not client_id or client_id == "local-stdio":
            return False
        try:
            return bool(_oauth.add_allowed_env(cfg, client_id, target_name))
        except Exception:
            return False

    # Hold the claim/held lock across the whole deletion — purge, reload,
    # config deletion, workspace removal — and release it only at the
    # very end. Releasing early (the previous order) opened a
    # cross-process grab window between purge and config deletion and
    # lost the claim entirely when the reload failed. `deletion_done`
    # flips only after config+workspace are gone; the finally releases
    # the lock only then. Every earlier failure retains the claim/lock
    # to its TTL (a same-client retry re-arms a claim, a holder keeps
    # its own lock) and never deletes a lock someone else has since
    # taken over: both release paths re-verify ownership atomically
    # under BEGIN IMMEDIATE inside env_lock.
    lock_release: dict[str, Any] = {"ok": True, "was_locked": False, "released": False}
    deletion_done = False
    try:
        try:
            purge = await (purge_runtime or purge_env_runtime)(cfg, target)
        except asyncio.CancelledError:
            # Cancellation is not a deletion failure to compensate: it
            # propagates (the retained claim/lock expires by TTL).
            raise
        except Exception as exc:
            # R23: a raising purge (e.g. `driver.down` raised inside
            # `purge_env_runtime`) previously escaped this handler with
            # no structured reply, stranding the delete claim to its
            # 300s TTL with no token returned. Mirror `env_stop`'s
            # exception口径: atomically clear *our own* claim
            # (client+token re-verified inside `clear_delete_claim`, so
            # a lock someone else now holds is never touched) and
            # answer `env_delete_failed`; if the clear did not release
            # it, return the live claim_token so the caller can re-arm
            # it on retry or clear it via `env_unlock`. In held mode
            # the caller's real lock is NOT released.
            claim_cleared_exc = bool(_clear_claim().get("released"))
            detail_exc = _scrub_token_text(
                str(exc), token, claim_token, target.daemon_token, cfg.daemon_token
            )[:300]
            return _text_block(
                {
                    "ok": False,
                    "error": "env_delete_failed",
                    "detail": detail_exc,
                    "env": target_name,
                    "lock_mode": lock_mode,
                    "claim_released": claim_cleared_exc,
                    "claim_token": (
                        claim_token
                        if lock_mode == "claim" and claim_token and not claim_cleared_exc
                        else None
                    ),
                    "hint": (
                        "The purge raised an exception; the delete claim was "
                        "cleared, so retry env_delete immediately (no claim "
                        "token or TTL wait needed)."
                        if lock_mode == "claim" and claim_cleared_exc
                        else (
                            "The purge raised an exception and the delete "
                            "claim could not be cleared; retry env_delete "
                            "presenting this claim_token (as lock_token or "
                            "claim_token) to re-arm it, or clear the residual "
                            "claim with env_unlock."
                            if lock_mode == "claim"
                            else "The purge raised an exception; your real env "
                            "lock was retained (not released) -- retry "
                            "env_delete with the same lock_token or release "
                            "it with env_unlock."
                        )
                    ),
                },
                is_error=True,
            )
        if not purge.get("down_ok"):
            return _text_block(
                {
                    "ok": False, "error": "env_stop_failed", "env": target_name,
                    "lock_mode": lock_mode,
                    # R19: claim retained in `finally` below; return its
                    # token once so the retry can re-arm it by presenting
                    # it as `lock_token`/`claim_token`.
                    "claim_token": claim_token if lock_mode == "claim" else None,
                    "hint": "Retry env_delete presenting this claim_token as lock_token to re-arm the retained claim.",
                    **purge,
                },
                is_error=True,
            )
        if not purge.get("remove_ok", True):
            return _text_block(
                {
                    "ok": False, "error": "env_remove_failed", "env": target_name,
                    "lock_mode": lock_mode,
                    "claim_token": claim_token if lock_mode == "claim" else None,
                    "hint": "Retry env_delete presenting this claim_token as lock_token to re-arm the retained claim.",
                    **purge,
                },
                is_error=True,
            )

        # The purge awaited above, during which the lock/claim may have
        # expired or been taken over: atomically re-verify before deleting
        # config/workspace. A changed lock aborts the remaining deletion as
        # `env_locked` (the container stop/remove and credential revocation
        # inside the purge cannot be rolled back). Verify only — the
        # claim/held lock stays held through the reload and deletion below.
        if lock_mode == "claim":
            claim_check = _env_lock.verify_delete_claim(cfg, target_name, cid, claim_token)
            if not claim_check.get("ok"):
                restored = _restore_caller_allowed()
                return _text_block(
                    {
                        "ok": False,
                        "error": "env_locked",
                        "env": target_name,
                        "locked_by": claim_check.get("locked_by"),
                        "detail": "lock_no_longer_valid_after_purge",
                        "lock_mode": lock_mode,
                        "compensated": restored,
                        "restore_allowed": restored,
                        "hint": (
                            "The delete claim was released, expired or taken over while the purge ran; "
                            "deletion was aborted before config/workspace removal. The container "
                            "stop/remove and credential revocation from the purge may already have run."
                        ),
                        **purge,
                    },
                    is_error=True,
                )
        else:
            lock_recheck = _verify_env_lock_atomically(cfg, target_name, cid, token)
            if not lock_recheck.get("ok"):
                restored = _restore_caller_allowed()
                return _text_block(
                    {
                        "ok": False,
                        "error": "env_locked",
                        "env": target_name,
                        "locked_by": lock_recheck.get("locked_by"),
                        "detail": "lock_no_longer_valid_after_purge",
                        "lock_mode": lock_mode,
                        "compensated": restored,
                        "restore_allowed": restored,
                        "hint": (
                            "The lock was released, expired or taken over while the purge ran; "
                            "deletion was aborted before config/workspace removal. The container "
                            "stop/remove and credential revocation from the purge may already have run."
                        ),
                        **purge,
                    },
                    is_error=True,
                )

        with cfg.locked():  # R17: reload -> verify -> delete_env(save) in one exclusive section
            # Reload once more immediately before the config mutation: external
            # CLI edits made during the purge must not be overwritten by the
            # stale in-memory env list that `delete_env` -> `save()` persists.
            # On reload failure the claim/held lock is still held (retained to
            # TTL) and the config is left untouched.
            reload_err = _reload_cfg_before_mutation(cfg)
            if reload_err is not None:
                restored = _restore_caller_allowed()
                return _text_block(
                    {
                        **reload_err,
                        "env": target_name,
                        "lock_mode": lock_mode,
                        "claim_token": claim_token if lock_mode == "claim" else None,
                        "compensated": restored,
                        "restore_allowed": restored,
                    },
                    is_error=True,
                )

            # Re-verify ownership once more after the reload and immediately
            # before the deletion point (still holding; never releases here).
            if lock_mode == "claim":
                claim_check = _env_lock.verify_delete_claim(cfg, target_name, cid, claim_token)
                if not claim_check.get("ok"):
                    restored = _restore_caller_allowed()
                    return _text_block(
                        {
                            "ok": False,
                            "error": "env_locked",
                            "env": target_name,
                            "locked_by": claim_check.get("locked_by"),
                            "detail": "lock_no_longer_valid_after_reload",
                            "lock_mode": lock_mode,
                            "compensated": restored,
                            "restore_allowed": restored,
                            **purge,
                        },
                        is_error=True,
                    )
            else:
                lock_recheck = _verify_env_lock_atomically(cfg, target_name, cid, token)
                if not lock_recheck.get("ok"):
                    restored = _restore_caller_allowed()
                    return _text_block(
                        {
                            "ok": False,
                            "error": "env_locked",
                            "env": target_name,
                            "locked_by": lock_recheck.get("locked_by"),
                            "detail": "lock_no_longer_valid_after_reload",
                            "lock_mode": lock_mode,
                            "compensated": restored,
                            "restore_allowed": restored,
                            **purge,
                        },
                        is_error=True,
                    )

            try:
                config_deleted = cfg.delete_env(target_name)
            except asyncio.CancelledError:
                # Cancellation is not a deletion failure to compensate: it
                # propagates (the retained claim/lock expires by TTL).
                raise
            except Exception as exc:
                # Widened from ValueError (R15): a non-ValueError failure
                # inside delete_env (e.g. the OSError from save()) previously
                # penetrated dispatch with no structured reply and no
                # compensation, stranding the caller without its grant.
                # Config was not deleted on this path, so re-grant the
                # caller and return a structured, retryable error.
                restored = _restore_caller_allowed()
                return _text_block(
                    {
                        "ok": False,
                        "error": _scrub_token_text(str(exc), token, claim_token),
                        "env": target_name,
                        "lock_mode": lock_mode,
                        "claim_token": claim_token if lock_mode == "claim" else None,
                        "compensated": restored,
                        "restore_allowed": restored,
                    },
                    is_error=True,
                )
        try:
            workspace = (remove_workspace or remove_env_workspace)(cfg, target)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            # Workspace removal runs after `delete_env`; only compensate
            # (re-grant) when the config entry still exists — if it was
            # already deleted, re-granting would resurrect a stale
            # whitelist entry for a same-name recreate.
            restored = False if config_deleted else _restore_caller_allowed()
            # R17: error responses carry no token plaintext, so instead
            # of returning the claim token for the caller to clear the
            # residual claim (R15), clear our own claim server-side
            # right here (we hold the token internally): the config
            # entry is already deleted, so no env_delete retry could
            # re-arm it, and the name must not stay claimed to TTL.
            claim_cleared_ws = False
            if lock_mode == "claim" and claim_token:
                claim_cleared_ws = bool(_clear_claim().get("released"))
            return _text_block(
                {
                    "ok": False,
                    "error": "env_workspace_remove_failed",
                    "detail": _scrub_token_text(str(exc), token, claim_token)[:300],
                    "env": target_name,
                    "lock_mode": lock_mode,
                    "config_deleted": bool(config_deleted),
                    "compensated": restored,
                    "restore_allowed": restored,
                    "claim_released": claim_cleared_ws,
                    "claim_token": None,
                    "hint": (
                        "Workspace removal failed after the config entry was deleted; "
                        "the delete claim was cleared server-side, so the name is free — "
                        "resolve the workspace issue, then retry env_create/env_select."
                        if lock_mode == "claim" and claim_cleared_ws
                        else (
                            "Workspace removal failed after the config entry was deleted; "
                            "your env lock was retained. Clear it now with env_unlock "
                            "using the lock_token you presented, or let it expire."
                            if config_deleted
                            else "Workspace removal failed; retry env_delete to finish cleanup."
                        )
                    ),
                },
                is_error=True,
            )
        deletion_done = True
    finally:
        if deletion_done:
            try:
                if lock_mode == "claim":
                    lock_release = _clear_claim()
                elif _env_lock.get_lock(cfg, target_name) is not None:
                    lock_release = _env_lock.release(
                        cfg, target_name, lock_token=token, client_id=cid
                    )
            except Exception:
                # Retained to TTL; never mask the completed deletion and
                # never delete a lock now owned by someone else.
                lock_release = {"ok": False, "released": False}
    profile_dir = (cfg.profiles_dir / target.profile) if cfg.profiles_dir else None
    return _text_block(
        {
            "ok": True,
            "env": target_name,
            "deleted": True,
            "driver": purge.get("driver"),
            "stopped": bool(purge.get("down_ok")),
            "removed": bool(purge.get("remove", {}).get("removed")),
            "revoked": purge.get("revoked"),
            "lock_mode": lock_mode,
            "lock_released": bool(lock_release.get("released")),
            "config_deleted": bool(config_deleted),
            **workspace,
            "profile_preserved": str(profile_dir) if profile_dir else None,
            # Real snapshots root is profiles/.snapshots/<profile>
            # (profiles.ProfileManager.snapshots_root), NOT
            # profiles/<profile>/.snapshots.
            "snapshots_preserved": (
                str(cfg.profiles_dir / ".snapshots" / target.profile)
                if cfg.profiles_dir
                else None
            ),
        }
    )
