"""Host-side Browser Credential Vault (`credentials.db`, 0600 SQLite WAL).

Stores salvaged browser authentication state (cookies + web storage) with
structured metadata (`title`, `site`, `domains`, `account`, `tags`, `notes`,
timestamps, expiry status) on the host. Public views strictly strip raw
credential payloads (`payload_json`) so secrets never enter MCP/LLM contexts
or WebUI responses.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import secrets
import sqlite3
import threading
import time
from typing import Any

from ..domain_utils import (
    domain_matches,
    extract_base_domain,
    extract_host,
    normalize_domains,
    normalize_site_url,
)
from ._db import open_sqlite_db, run_wal_and_immediate
from .config import GhostDeskConfig

EXPIRING_SOON_WINDOW_SEC = 86400.0

_SCHEMA_INITED: set[str] = set()
_SCHEMA_INIT_LOCK = threading.Lock()


def _init_schema(conn: sqlite3.Connection) -> None:
    def _migrate(c: sqlite3.Connection) -> None:
        c.execute(
            """CREATE TABLE IF NOT EXISTS browser_credentials (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                site TEXT NOT NULL,
                domains_json TEXT NOT NULL,
                account TEXT NOT NULL DEFAULT '',
                tags_json TEXT NOT NULL DEFAULT '[]',
                notes TEXT NOT NULL DEFAULT '',
                source_env TEXT NOT NULL DEFAULT '',
                captured_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                last_used_at REAL,
                use_count INTEGER NOT NULL DEFAULT 0,
                expires_at REAL,
                has_session_cookies INTEGER NOT NULL DEFAULT 0,
                cookie_count INTEGER NOT NULL DEFAULT 0,
                storage_origins_json TEXT NOT NULL DEFAULT '[]',
                payload_json TEXT NOT NULL
            )"""
        )
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_browser_credentials_updated "
            "ON browser_credentials(updated_at DESC)"
        )
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_browser_credentials_site "
            "ON browser_credentials(site)"
        )

    run_wal_and_immediate(conn, _migrate)


def _connect(cfg: GhostDeskConfig) -> sqlite3.Connection:
    cfg.state_dir.mkdir(parents=True, exist_ok=True)
    return open_sqlite_db(
        cfg.credentials_db_path,
        _init_schema,
        _SCHEMA_INITED,
        _SCHEMA_INIT_LOCK,
        row_factory=sqlite3.Row,
        timeout=15.0,
    )


def _ts_to_iso(ts: float | None) -> str | None:
    if ts is None:
        return None
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat().replace("+00:00", "Z")
    except (TypeError, ValueError, OSError, OverflowError):
        return None


def _normalize_tags(tags: list[str] | tuple[str, ...] | str | None) -> list[str]:
    if tags is None:
        return []
    if isinstance(tags, str):
        items = [part.strip() for part in tags.split(",")]
    else:
        items = [str(part).strip() for part in tags]
    out: list[str] = []
    for item in items:
        if item and item not in out:
            out.append(item)
    return out


def _compute_expiry_status(
    *,
    cookie_count: int,
    expires_at: float | None,
    has_session_cookies: bool,
    now: float | None = None,
) -> str:
    if cookie_count <= 0:
        return "empty"
    if expires_at is None:
        return "session_only" if has_session_cookies else "empty"
    ts_now = time.time() if now is None else float(now)
    if expires_at <= ts_now:
        return "session_only" if has_session_cookies else "expired"
    if (expires_at - ts_now) <= EXPIRING_SOON_WINDOW_SEC:
        return "expiring_soon"
    return "valid"


def _compute_expiry_summary(
    cookies: list[dict[str, Any]],
    now: float | None = None,
) -> tuple[float | None, bool, str]:
    persistent_expires: list[float] = []
    has_session_cookies = False
    for c in cookies:
        if not isinstance(c, dict):
            continue
        is_session = bool(c.get("session"))
        raw_exp = c.get("expires")
        exp_val: float | None = None
        if raw_exp is not None and not is_session:
            try:
                parsed = float(raw_exp)
                if parsed > 0:
                    exp_val = parsed
            except (TypeError, ValueError):
                exp_val = None
        if exp_val is None or is_session:
            has_session_cookies = True
        else:
            persistent_expires.append(exp_val)

    expires_at = max(persistent_expires) if persistent_expires else None
    status = _compute_expiry_status(
        cookie_count=len(cookies),
        expires_at=expires_at,
        has_session_cookies=has_session_cookies,
        now=now,
    )
    return expires_at, has_session_cookies, status


def _parse_json_list(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return [str(x) for x in raw]
    try:
        parsed = json.loads(str(raw or "[]"))
        return [str(x) for x in parsed] if isinstance(parsed, list) else []
    except (TypeError, ValueError):
        return []


def public_credential_view(
    row: sqlite3.Row | dict[str, Any],
    *,
    now: float | None = None,
) -> dict[str, Any]:
    """Return sanitized credential metadata; NEVER includes raw cookies or storage tokens."""
    domains = _parse_json_list(row["domains_json"])
    tags = _parse_json_list(row["tags_json"])
    storage_origins = _parse_json_list(row["storage_origins_json"])

    captured_at = float(row["captured_at"])
    updated_at = float(row["updated_at"])
    raw_last_used = row["last_used_at"]
    last_used_at = float(raw_last_used) if raw_last_used is not None else None
    raw_expires = row["expires_at"]
    expires_at = float(raw_expires) if raw_expires is not None else None
    has_session_cookies = bool(row["has_session_cookies"])
    cookie_count = int(row["cookie_count"] or 0)
    use_count = int(row["use_count"] or 0)

    expiry_status = _compute_expiry_status(
        cookie_count=cookie_count,
        expires_at=expires_at,
        has_session_cookies=has_session_cookies,
        now=now,
    )

    return {
        "id": str(row["id"]),
        "title": str(row["title"]),
        "site": str(row["site"]),
        "domains": domains,
        "account": str(row["account"] or ""),
        "tags": tags,
        "notes": str(row["notes"] or ""),
        "source_env": str(row["source_env"] or ""),
        "captured_at": captured_at,
        "captured_at_iso": _ts_to_iso(captured_at),
        "updated_at": updated_at,
        "updated_at_iso": _ts_to_iso(updated_at),
        "last_used_at": last_used_at,
        "last_used_at_iso": _ts_to_iso(last_used_at),
        "use_count": use_count,
        "expires_at": expires_at,
        "expires_at_iso": _ts_to_iso(expires_at),
        "expiry_status": expiry_status,
        "has_session_cookies": has_session_cookies,
        "cookie_count": cookie_count,
        "storage_origins": storage_origins,
        "storage_origin_count": len(storage_origins),
    }


def _validate_payload(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("Credential payload must be a JSON object")
    cookies = payload.get("cookies")
    origins = payload.get("origins")
    if cookies is None:
        cookies = []
    if origins is None:
        origins = []
    if not isinstance(cookies, list):
        raise ValueError("Credential payload 'cookies' must be a list")
    if not isinstance(origins, list):
        raise ValueError("Credential payload 'origins' must be a list")
    return {
        "version": int(payload.get("version") or 1),
        "cookies": cookies,
        "origins": origins,
    }


def save_credential(
    cfg: GhostDeskConfig,
    *,
    title: str | None = None,
    site: str | None = None,
    payload: dict[str, Any],
    account: str | None = None,
    domains: list[str] | tuple[str, ...] | str | None = None,
    tags: list[str] | tuple[str, ...] | str | None = None,
    notes: str | None = None,
    source_env: str = "",
    credential_id: str | None = None,
) -> dict[str, Any]:
    """Save a new credential or refresh an existing credential in place."""
    clean_payload = _validate_payload(payload)
    cookies = clean_payload["cookies"]
    origins = clean_payload["origins"]
    storage_origins: list[str] = []
    for item in origins:
        if isinstance(item, dict):
            org = str(item.get("origin") or "").strip()
            if org and org not in storage_origins:
                storage_origins.append(org)

    now = time.time()
    expires_at, has_session_cookies, _status = _compute_expiry_summary(cookies, now=now)
    cookie_count = len(cookies)

    conn = _connect(cfg)
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            existing = None
            target_id = str(credential_id or "").strip()
            if target_id:
                existing = conn.execute(
                    "SELECT * FROM browser_credentials WHERE id=?",
                    (target_id,),
                ).fetchone()
                if existing is None:
                    raise KeyError(f"Credential {target_id!r} not found")

            raw_site = str(site or "").strip()
            if not raw_site and existing is not None:
                raw_site = str(existing["site"] or "")
            norm_site = normalize_site_url(raw_site) or raw_site

            if domains is not None:
                norm_domains = normalize_domains(domains, fallback_site=norm_site)
            elif existing is not None:
                prev_domains = _parse_json_list(existing["domains_json"])
                norm_domains = prev_domains or normalize_domains(None, fallback_site=norm_site)
            else:
                norm_domains = normalize_domains(None, fallback_site=norm_site)
            if not norm_domains:
                for c in cookies:
                    if isinstance(c, dict) and c.get("domain"):
                        base = extract_base_domain(str(c["domain"]))
                        if base and base not in norm_domains:
                            norm_domains.append(base)
                            break

            eff_title = str(title or "").strip()
            if not eff_title and existing is not None:
                eff_title = str(existing["title"] or "")
            if not eff_title:
                eff_title = extract_host(norm_site) or (norm_domains[0] if norm_domains else "Untitled Credential")

            eff_account = (
                str(account).strip()
                if account is not None
                else (str(existing["account"] or "") if existing is not None else "")
            )
            eff_tags = (
                _normalize_tags(tags)
                if tags is not None
                else (_parse_json_list(existing["tags_json"]) if existing is not None else [])
            )
            eff_notes = (
                str(notes).strip()
                if notes is not None
                else (str(existing["notes"] or "") if existing is not None else "")
            )
            eff_source_env = str(source_env or "").strip() or (
                str(existing["source_env"] or "") if existing is not None else ""
            )

            if existing is not None:
                conn.execute(
                    """UPDATE browser_credentials
                       SET title=?, site=?, domains_json=?, account=?, tags_json=?, notes=?,
                           source_env=?, captured_at=?, updated_at=?, expires_at=?,
                           has_session_cookies=?, cookie_count=?, storage_origins_json=?, payload_json=?
                       WHERE id=?""",
                    (
                        eff_title,
                        norm_site,
                        json.dumps(norm_domains, ensure_ascii=False),
                        eff_account,
                        json.dumps(eff_tags, ensure_ascii=False),
                        eff_notes,
                        eff_source_env,
                        now,
                        now,
                        expires_at,
                        1 if has_session_cookies else 0,
                        cookie_count,
                        json.dumps(storage_origins, ensure_ascii=False),
                        json.dumps(clean_payload, ensure_ascii=False),
                        target_id,
                    ),
                )
            else:
                target_id = f"cred_{secrets.token_hex(6)}"
                conn.execute(
                    """INSERT INTO browser_credentials (
                           id, title, site, domains_json, account, tags_json, notes, source_env,
                           captured_at, updated_at, last_used_at, use_count, expires_at,
                           has_session_cookies, cookie_count, storage_origins_json, payload_json
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, ?, ?, ?, ?, ?)""",
                    (
                        target_id,
                        eff_title,
                        norm_site,
                        json.dumps(norm_domains, ensure_ascii=False),
                        eff_account,
                        json.dumps(eff_tags, ensure_ascii=False),
                        eff_notes,
                        eff_source_env,
                        now,
                        now,
                        expires_at,
                        1 if has_session_cookies else 0,
                        cookie_count,
                        json.dumps(storage_origins, ensure_ascii=False),
                        json.dumps(clean_payload, ensure_ascii=False),
                    ),
                )
            row = conn.execute(
                "SELECT * FROM browser_credentials WHERE id=?",
                (target_id,),
            ).fetchone()
            conn.execute("COMMIT")
            assert row is not None
            return public_credential_view(row, now=now)
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()


def list_credentials(
    cfg: GhostDeskConfig,
    *,
    query: str | None = None,
    site: str | None = None,
    domain: str | None = None,
    account: str | None = None,
    tag: str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    """List credential metadata sorted by most recently used/updated."""
    eff_limit = max(1, min(500, int(limit or 100)))
    q_low = str(query or "").strip().lower()
    site_low = str(site or "").strip().lower()
    site_base = extract_base_domain(site_low) if site_low else ""
    dom_filter = extract_host(domain) if domain else ""
    acc_low = str(account or "").strip().lower()
    tag_low = str(tag or "").strip().lower()

    conn = _connect(cfg)
    try:
        rows = conn.execute(
            "SELECT * FROM browser_credentials "
            "ORDER BY COALESCE(last_used_at, updated_at) DESC, updated_at DESC"
        ).fetchall()
    finally:
        conn.close()

    now = time.time()
    out: list[dict[str, Any]] = []
    for row in rows:
        item = public_credential_view(row, now=now)
        if q_low:
            haystack = " ".join(
                [
                    item["id"],
                    item["title"],
                    item["site"],
                    item["account"],
                    item["notes"],
                    *item["domains"],
                    *item["tags"],
                ]
            ).lower()
            if q_low not in haystack:
                continue
        if site_low:
            item_site = item["site"].lower()
            item_base = extract_base_domain(item_site)
            if site_low not in item_site and not (site_base and item_base == site_base):
                continue
        if dom_filter:
            item_domains = item["domains"]
            site_host = extract_host(item["site"])
            matched = domain_matches(dom_filter, item_domains) or any(
                domain_matches(d, [dom_filter]) for d in item_domains
            )
            if not matched and site_host:
                matched = domain_matches(dom_filter, [site_host]) or domain_matches(
                    site_host, [dom_filter]
                )
            if not matched:
                continue
        if acc_low and acc_low not in item["account"].lower():
            continue
        if tag_low and not any(t.lower() == tag_low for t in item["tags"]):
            continue
        out.append(item)
        if len(out) >= eff_limit:
            break
    return out


def get_credential(cfg: GhostDeskConfig, credential_id: str) -> dict[str, Any] | None:
    cid = str(credential_id or "").strip()
    if not cid:
        return None
    conn = _connect(cfg)
    try:
        row = conn.execute("SELECT * FROM browser_credentials WHERE id=?", (cid,)).fetchone()
    finally:
        conn.close()
    return public_credential_view(row) if row is not None else None


def get_credential_with_payload(
    cfg: GhostDeskConfig,
    credential_id: str,
) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """Host-internal helper returning `(public_meta, payload_dict)` for daemon injection."""
    cid = str(credential_id or "").strip()
    if not cid:
        return None
    conn = _connect(cfg)
    try:
        row = conn.execute("SELECT * FROM browser_credentials WHERE id=?", (cid,)).fetchone()
    finally:
        conn.close()
    if row is None:
        return None
    meta = public_credential_view(row)
    payload = _validate_payload(json.loads(str(row["payload_json"])))
    return meta, payload


def update_credential(
    cfg: GhostDeskConfig,
    credential_id: str,
    *,
    title: str | None = None,
    site: str | None = None,
    account: str | None = None,
    domains: list[str] | tuple[str, ...] | str | None = None,
    tags: list[str] | tuple[str, ...] | str | None = None,
    notes: str | None = None,
) -> dict[str, Any] | None:
    """Update only explicitly provided metadata fields; preserves payload and captured_at."""
    cid = str(credential_id or "").strip()
    if not cid:
        return None
    now = time.time()
    conn = _connect(cfg)
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute("SELECT * FROM browser_credentials WHERE id=?", (cid,)).fetchone()
            if row is None:
                conn.execute("COMMIT")
                return None

            new_title = str(title).strip() if title is not None else str(row["title"])
            if not new_title:
                new_title = str(row["title"])
            if site is not None:
                raw_site = str(site).strip()
                new_site = normalize_site_url(raw_site) or raw_site
            else:
                new_site = str(row["site"])
            if domains is not None:
                new_domains = normalize_domains(domains, fallback_site=new_site)
            else:
                new_domains = _parse_json_list(row["domains_json"])
            new_account = str(account).strip() if account is not None else str(row["account"] or "")
            new_tags = _normalize_tags(tags) if tags is not None else _parse_json_list(row["tags_json"])
            new_notes = str(notes).strip() if notes is not None else str(row["notes"] or "")

            conn.execute(
                """UPDATE browser_credentials
                   SET title=?, site=?, domains_json=?, account=?, tags_json=?, notes=?, updated_at=?
                   WHERE id=?""",
                (
                    new_title,
                    new_site,
                    json.dumps(new_domains, ensure_ascii=False),
                    new_account,
                    json.dumps(new_tags, ensure_ascii=False),
                    new_notes,
                    now,
                    cid,
                ),
            )
            updated = conn.execute("SELECT * FROM browser_credentials WHERE id=?", (cid,)).fetchone()
            conn.execute("COMMIT")
            assert updated is not None
            return public_credential_view(updated, now=now)
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()


def mark_credential_used(cfg: GhostDeskConfig, credential_id: str) -> dict[str, Any] | None:
    cid = str(credential_id or "").strip()
    if not cid:
        return None
    now = time.time()
    conn = _connect(cfg)
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            res = conn.execute(
                "UPDATE browser_credentials SET last_used_at=?, use_count=COALESCE(use_count, 0)+1 WHERE id=?",
                (now, cid),
            )
            if res.rowcount == 0:
                conn.execute("COMMIT")
                return None
            row = conn.execute("SELECT * FROM browser_credentials WHERE id=?", (cid,)).fetchone()
            conn.execute("COMMIT")
            return public_credential_view(row, now=now) if row is not None else None
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()


def delete_credential(cfg: GhostDeskConfig, credential_id: str) -> bool:
    cid = str(credential_id or "").strip()
    if not cid:
        return False
    conn = _connect(cfg)
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            cur = conn.execute("DELETE FROM browser_credentials WHERE id=?", (cid,))
            conn.execute("COMMIT")
            return cur.rowcount > 0
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()
