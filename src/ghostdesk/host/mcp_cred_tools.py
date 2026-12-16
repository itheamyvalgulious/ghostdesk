"""MCP Credential Vault handlers (`credential_list`, `credential_manage`, `credential_save`, `credential_apply`).

Raw cookies and web-storage tokens NEVER leave the host <-> daemon boundary:
MCP responses return only structured metadata (`id`, `title`, `site`, `domains`,
`account`, `tags`, `notes`, timestamps, expiry status, counts) and injection
summaries.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from ..domain_utils import extract_host
from . import credentials as _credentials
from .config import GhostDeskConfig, SandboxEnvConfig
from .mcp_format import _scrub_token_text, _text_block
from .mcp_schemas import _int_arg
from .reviewer import SafetyReviewer


def _validate_url_with_guard(
    reviewer: SafetyReviewer | None,
    cfg: GhostDeskConfig,
    url: str,
    *,
    label: str = "url",
) -> dict[str, Any] | None:
    if not url:
        return None
    guard = reviewer.network_guard if reviewer is not None else None
    if guard is None:
        from .network_guard import NetworkGuard

        guard = NetworkGuard.from_config(cfg)
    ok, reason = guard.validate_url(url)
    if not ok:
        return _text_block(
            {
                "ok": False,
                "status": "blocked",
                "error_code": "network_guard_ssrf",
                "error": f"NetworkGuard blocked {label} {url!r}: {reason}",
                "rule_id": "network_guard_ssrf",
            },
            is_error=True,
        )
    return None


async def handle_credential_list(
    cfg: GhostDeskConfig,
    args: dict[str, Any],
) -> dict[str, Any]:
    """List saved browser credentials with optional search/filter (metadata only)."""
    try:
        items = _credentials.list_credentials(
            cfg,
            query=args.get("query"),
            site=args.get("site"),
            domain=args.get("domain"),
            account=args.get("account"),
            tag=args.get("tag"),
            limit=_int_arg(args, "limit", 100),
        )
        return _text_block({"ok": True, "count": len(items), "credentials": items})
    except Exception as exc:
        return _text_block({"ok": False, "error": str(exc)}, is_error=True)


async def handle_credential_manage(
    cfg: GhostDeskConfig,
    args: dict[str, Any],
) -> dict[str, Any]:
    """Get, update metadata, or delete a saved credential (metadata only)."""
    action = str(args.get("action") or "get").strip().lower()
    cred_id = str(args.get("credential_id") or args.get("id") or "").strip()
    if not cred_id:
        return _text_block(
            {"ok": False, "error_code": "credential_id_required", "error": "credential_id is required"},
            is_error=True,
        )

    try:
        if action == "get":
            item = _credentials.get_credential(cfg, cred_id)
            if item is None:
                return _text_block(
                    {"ok": False, "error_code": "credential_not_found", "error": f"Credential {cred_id!r} not found"},
                    is_error=True,
                )
            return _text_block({"ok": True, "credential": item})

        if action == "update":
            updated = _credentials.update_credential(
                cfg,
                cred_id,
                title=args.get("title") if "title" in args else None,
                site=args.get("site") if "site" in args else None,
                account=args.get("account") if "account" in args else None,
                domains=args.get("domains") if "domains" in args else None,
                tags=args.get("tags") if "tags" in args else None,
                notes=args.get("notes") if "notes" in args else None,
            )
            if updated is None:
                return _text_block(
                    {"ok": False, "error_code": "credential_not_found", "error": f"Credential {cred_id!r} not found"},
                    is_error=True,
                )
            return _text_block({"ok": True, "credential": updated})

        if action == "delete":
            deleted = _credentials.delete_credential(cfg, cred_id)
            if not deleted:
                return _text_block(
                    {"ok": False, "error_code": "credential_not_found", "error": f"Credential {cred_id!r} not found"},
                    is_error=True,
                )
            return _text_block({"ok": True, "deleted": True, "credential_id": cred_id})

        return _text_block(
            {"ok": False, "error_code": "invalid_action", "error": f"Unsupported action {action!r}"},
            is_error=True,
        )
    except Exception as exc:
        return _text_block({"ok": False, "error": str(exc)}, is_error=True)


async def handle_credential_save(
    cfg: GhostDeskConfig,
    env: SandboxEnvConfig,
    args: dict[str, Any],
    *,
    daemon_request_fn: Callable[..., Any],
    daemon_client: Any = None,
) -> dict[str, Any]:
    """Salvage login state from the locked environment's Chrome and persist it in the host vault."""
    export_body = {
        "site": args.get("site"),
        "domains": args.get("domains"),
        "include_all_domains": bool(args.get("include_all_domains", False)),
        "include_local_storage": bool(args.get("include_local_storage", True)),
        "include_session_storage": bool(args.get("include_session_storage", False)),
        "start_browser_if_stopped": bool(args.get("start_browser_if_stopped", True)),
    }
    res = await daemon_request_fn(
        env,
        "POST",
        "/browser/auth/export",
        export_body,
        timeout=30.0,
        client=daemon_client,
    )
    if "_http_error" in res:
        return _text_block(res, is_error=True)
    if not res.get("ok"):
        return _text_block(
            {
                "ok": False,
                "env": env.name,
                "error_code": res.get("error_code") or "export_failed",
                "error": _scrub_token_text(res.get("error") or "Failed to export browser auth state", env.daemon_token),
            },
            is_error=True,
        )

    payload = res.get("payload")
    if not isinstance(payload, dict):
        return _text_block(
            {"ok": False, "env": env.name, "error_code": "invalid_export_payload", "error": "Daemon returned no payload"},
            is_error=True,
        )

    eff_site = str(args.get("site") or res.get("site") or "").strip()
    eff_domains = args.get("domains") if args.get("domains") is not None else res.get("domains")
    raw_title = str(args.get("title") or "").strip()
    if not raw_title and not args.get("credential_id"):
        raw_title = (
            str(res.get("active_title") or "").strip()
            or extract_host(eff_site)
            or (eff_domains[0] if isinstance(eff_domains, list) and eff_domains else "")
            or "Browser Credential"
        )

    try:
        saved = _credentials.save_credential(
            cfg,
            title=raw_title or None,
            site=eff_site or None,
            payload=payload,
            account=args.get("account") if "account" in args else None,
            domains=eff_domains,
            tags=args.get("tags") if "tags" in args else None,
            notes=args.get("notes") if "notes" in args else None,
            source_env=env.name,
            credential_id=args.get("credential_id"),
        )
    except KeyError as exc:
        return _text_block(
            {"ok": False, "error_code": "credential_not_found", "error": str(exc)},
            is_error=True,
        )
    except Exception as exc:
        return _text_block(
            {"ok": False, "error": _scrub_token_text(str(exc), env.daemon_token)},
            is_error=True,
        )

    return _text_block(
        {
            "ok": True,
            "env": env.name,
            "credential": saved,
            "warnings": list(res.get("warnings") or []),
        }
    )


async def handle_credential_apply(
    cfg: GhostDeskConfig,
    env: SandboxEnvConfig,
    args: dict[str, Any],
    *,
    reviewer: SafetyReviewer | None,
    daemon_request_fn: Callable[..., Any],
    daemon_client: Any = None,
) -> dict[str, Any]:
    """Inject a saved credential into the locked environment's Chrome and optionally open the site."""
    cred_id = str(args.get("credential_id") or args.get("id") or "").strip()
    if not cred_id:
        return _text_block(
            {"ok": False, "error_code": "credential_id_required", "error": "credential_id is required"},
            is_error=True,
        )

    loaded = _credentials.get_credential_with_payload(cfg, cred_id)
    if loaded is None:
        return _text_block(
            {"ok": False, "error_code": "credential_not_found", "error": f"Credential {cred_id!r} not found"},
            is_error=True,
        )
    meta, payload = loaded

    open_site = bool(args.get("open_site", True))
    clear_existing = bool(args.get("clear_existing", False))
    wait_until = str(args.get("wait_until") or "settled").strip() or "settled"
    explicit_url = str(args.get("url") or "").strip() or None
    target_url = explicit_url or str(meta.get("site") or "").strip()

    if open_site and target_url:
        blocked = _validate_url_with_guard(reviewer, cfg, target_url, label="target_url")
        if blocked is not None:
            return blocked

    for entry in payload.get("origins") or []:
        if not isinstance(entry, dict):
            continue
        origin = str(entry.get("origin") or "").strip()
        if origin:
            blocked = _validate_url_with_guard(reviewer, cfg, origin, label="storage_origin")
            if blocked is not None:
                return blocked

    res = await daemon_request_fn(
        env,
        "POST",
        "/browser/auth/import",
        {
            "payload": payload,
            "site": meta.get("site"),
            "url": explicit_url,
            "open_site": open_site,
            "clear_existing": clear_existing,
            "wait_until": wait_until,
        },
        timeout=45.0,
        client=daemon_client,
    )
    if "_http_error" in res:
        return _text_block(res, is_error=True)
    if not res.get("ok"):
        is_nh = bool(res.get("needs_human")) or str(res.get("status") or "") == "needs_human"
        return _text_block(
            {
                **res,
                "ok": False,
                "env": env.name,
                "error": _scrub_token_text(res.get("error") or "Failed to import credential", env.daemon_token),
            },
            is_error=not is_nh,
        )

    updated_meta = _credentials.mark_credential_used(cfg, cred_id) or meta
    return _text_block(
        {
            "ok": True,
            "env": env.name,
            "credential": updated_meta,
            "cookies_applied": int(res.get("cookies_applied") or 0),
            "cookies_failed": int(res.get("cookies_failed") or 0),
            "storage_origins_applied": list(res.get("storage_origins_applied") or []),
            "opened_url": res.get("opened_url"),
            "browser_state": res.get("browser_state") or {},
            "warnings": list(res.get("warnings") or []),
        }
    )
