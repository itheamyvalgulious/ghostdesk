"""OAuth 2.1 Authorization Server & UI Session Store for GhostDesk.

Modeled directly on `gemini-task-local-agent/src/gemini_task_agent/bridge/oauth.py`:
- Pre-issued `client_id` / `client_secret` for **environment-agnostic** (global)
  clients that may see every environment by default (`allowed_envs = ["*"]`);
  `allowed_envs` narrows that visibility per client (no home-env binding).
- Salted SHA-256 secret hashing (`hmac.compare_digest`), SHA-256 token/code/session hashing: ZERO plaintext secrets on disk.
- Supports `authorization_code` (PKCE `S256` only), `client_credentials`, `refresh_token` rotation, and instant `revoke_client`.
- Per-client `redirect_uris` allowlist (exact URIs plus safe `https://host/path/*`
  prefix patterns, loopback-only fallback) blocks open-redirect / code exfiltration.
- Also manages single-use UI bootstrap tokens (`ui_tokens`) -> `HttpOnly` UI session cookies (`ui_sessions`).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
import time
from typing import Any
from urllib.parse import urlsplit

from ._db import open_sqlite_db, run_wal_and_immediate
from .config import GhostDeskConfig

TOKEN_TTL = 3600
CODE_TTL = 600
REFRESH_TTL = 30 * 86400
UI_BOOTSTRAP_TTL = 600
UI_SESSION_TTL = 12 * 3600

#: Prefix of short-lived, strictly `/files/*`-scoped transfer tokens. Master
#: OAuth access tokens are `secrets.token_urlsafe(32)` and never carry it, so
#: the prefix is how `/files/*` tells a transfer token from a master token.
FILE_TOKEN_PREFIX = "gdf_"
#: Default lifetime of a transfer token (seconds).
FILE_TOKEN_TTL = 900
FILE_TOKEN_TTL_MIN = 60
FILE_TOKEN_TTL_MAX = 3600
#: Capability scopes a transfer token may carry.
FILE_TOKEN_SCOPES = ("download", "upload", "read_write")
#: Boxes a transfer token may be restricted to (`""` = every box).
FILE_TOKEN_BOXES = ("", "uploads", "downloads", "workspace")

ALL_ENVS = "*"

#: Cookie carrying the one-time CSRF token for the `/oauth/authorize` consent form.
OAUTH_CSRF_COOKIE = "ghostdesk_oauth_csrf"
#: Only `S256` PKCE is accepted (`plain` is forbidden by OAuth 2.1 §PKCE).
PKCE_METHODS = ("S256",)
#: Hosts accepted for a redirect URI when the client registered none.
LOOPBACK_REDIRECT_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_REDIRECT_URI_LEN = 2048


def _decode_redirect_uris(raw: Any) -> list[str]:
    """Decode the persisted `redirect_uris` JSON array (always a list of strings)."""
    if isinstance(raw, list):
        items: list[Any] = raw
    else:
        try:
            items = json.loads(str(raw)) if raw else []
        except (TypeError, ValueError):
            items = []
        if not isinstance(items, list):
            items = []
    cleaned: list[str] = []
    for item in items:
        uri = str(item).strip()
        if uri and uri not in cleaned:
            cleaned.append(uri)
    return cleaned


def is_loopback_redirect_uri(uri: str) -> bool:
    """True only for `http://127.0.0.1|localhost|[::1][:port]/...` (RFC 8252 §7.3).

    Any other scheme (`javascript:`, `data:`, `file:`, custom schemes) and any
    non-loopback host is rejected, so a client without a registered allowlist
    can never exfiltrate an authorization code to an attacker-controlled origin.
    """
    raw = str(uri or "").strip()
    if not raw or len(raw) > MAX_REDIRECT_URI_LEN:
        return False
    try:
        parts = urlsplit(raw)
        host = (parts.hostname or "").lower()
        port = parts.port  # raises ValueError when out of range
    except ValueError:
        return False
    if parts.scheme.lower() != "http":
        return False
    if parts.username or parts.password:
        return False
    if parts.fragment:
        return False
    if host not in LOOPBACK_REDIRECT_HOSTS:
        return False
    return port is None or 0 < port < 65536


def redirect_uri_allowed(client: dict[str, Any] | None, redirect_uri: str) -> bool:
    """Enforce the per-client `redirect_uris` allowlist (loopback-only fallback).

    A client with registered URIs may use one **exactly**, or any URI that
    falls under an explicitly registered `https://host/path/*` prefix pattern
    (e.g. Google Gemini MCP's `https://oauth-redirect.googleusercontent.com/r/*`).
    A client without any registration may only use a loopback callback URI.
    """
    raw = str(redirect_uri or "").strip()
    if not raw:
        return False
    registered = _decode_redirect_uris((client or {}).get("redirect_uris"))
    if registered:
        if raw in registered:
            return True
        return any(
            _redirect_pattern_parts(uri) is not None
            and _redirect_uri_matches_pattern(uri, raw)
            for uri in registered
        )
    return is_loopback_redirect_uri(raw)


def _redirect_pattern_parts(pattern: str) -> tuple[str, str] | None:
    """Parse an `https://host/path/*` prefix pattern into `(netloc, path_prefix)`.

    Returns `None` for anything that is not a safe prefix pattern: non-`https`
    schemes, wildcards in the host, missing/non-trailing `/*`, query strings,
    fragments, userinfo, or `..` path segments. Host matching is
    case-insensitive (the port must match exactly).
    """
    raw = str(pattern or "").strip()
    if not raw or len(raw) > MAX_REDIRECT_URI_LEN or not raw.endswith("/*"):
        return None
    try:
        parts = urlsplit(raw)
        parts.port  # raises ValueError when out of range
    except ValueError:
        return None
    if parts.scheme.lower() != "https":
        return None
    host = (parts.hostname or "").lower()
    if not host or "*" in host:
        return None
    if parts.username or parts.password:
        return None
    if parts.query or parts.fragment:
        return None
    path = parts.path or ""
    if not path.endswith("/*") or not path.startswith("/"):
        return None
    prefix = path[:-1]  # keep the trailing `/` of e.g. `/r/` or `/r/a/`
    if any(segment == ".." for segment in prefix.split("/")):
        return None
    return parts.netloc.lower(), prefix


def _redirect_uri_matches_pattern(pattern: str, candidate: str) -> bool:
    """True when `candidate` is an `https` URI under `pattern`'s exact origin."""
    parsed = _redirect_pattern_parts(pattern)
    if parsed is None:
        return False
    netloc, prefix = parsed
    raw = str(candidate or "").strip()
    if not raw or len(raw) > MAX_REDIRECT_URI_LEN:
        return False
    try:
        parts = urlsplit(raw)
        parts.port  # raises ValueError when out of range
    except ValueError:
        return False
    if parts.scheme.lower() != "https":
        return False
    if parts.username or parts.password or parts.fragment:
        return False
    if any(segment == ".." for segment in (parts.path or "").split("/")):
        return False
    if parts.netloc.lower() != netloc:
        return False
    return (parts.path or "").startswith(prefix)


def _normalize_redirect_uris(items: list[str] | None) -> list[str]:
    """Dedup registered redirect URIs and reject malformed `*` wildcards."""
    cleaned = _decode_redirect_uris(list(items or []))
    for uri in cleaned:
        if "*" in uri and _redirect_pattern_parts(uri) is None:
            raise ValueError(
                f"invalid redirect_uri pattern {uri!r}: wildcards are only allowed as an "
                "https://host/path/* prefix (no query, fragment, userinfo or '..' segment)"
            )
    return cleaned


def _decode_allowed_envs(raw: Any, fallback_env: str = "") -> list[str]:
    """Decode a persisted `allowed_envs` JSON array.

    Missing/empty values fall back to the legacy bound env when one exists,
    otherwise to the global default `["*"]` (environment-agnostic client).
    """
    items: list[Any]
    if isinstance(raw, list):
        items = raw
    else:
        try:
            items = json.loads(str(raw)) if raw else []
        except (TypeError, ValueError):
            items = []
        if not isinstance(items, list):
            items = []
    cleaned: list[str] = []
    for item in items:
        name = str(item).strip()
        if name and name not in cleaned:
            cleaned.append(name)
    # An explicitly stored empty JSON array (`"[]"`, e.g. after every env was
    # stripped by `revoke_env_credentials`) stays empty — it must not fall
    # back to the bound env or a deleted+recreated env would be inherited
    # again. Missing/empty-string values keep the legacy `[env]` fallback for
    # pre-`allowed_envs` rows, and permission to every env for global rows.
    if isinstance(raw, str) and raw.strip() == "[]":
        return []
    if not cleaned:
        cleaned = [fallback_env] if fallback_env else [ALL_ENVS]
    return cleaned


def _backfill_allowed_envs(conn: sqlite3.Connection) -> None:
    """Default legacy rows to `[env]`; global rows (`env = ''`) get `["*"]`."""
    rows = conn.execute(
        "SELECT client_id, env FROM mcp_clients "
        "WHERE allowed_envs IS NULL OR allowed_envs=''"
    ).fetchall()
    for row in rows:
        client_id = str(row[0])
        bound_env = str(row[1] or "")
        allowed = [ALL_ENVS] if client_id == "local-stdio" or not bound_env else [bound_env]
        conn.execute(
            "UPDATE mcp_clients SET allowed_envs=? WHERE client_id=?",
            (json.dumps(allowed), client_id),
        )

    # No commit here (R17): connections are autocommit (`isolation_level=None`)
    # and the caller (`_init_schema`) owns the explicit BEGIN IMMEDIATE
    # spanning CREATE + backfill; committing early would end it mid-init.


_SCHEMA_INITED: set[str] = set()
_SCHEMA_INIT_LOCK = threading.Lock()
_PRUNE_LOCK = threading.Lock()
_LAST_PRUNE_AT: dict[str, float] = {}


def _init_schema(conn: sqlite3.Connection) -> None:
    def _migrate(c: sqlite3.Connection) -> None:
        c.execute(
            """CREATE TABLE IF NOT EXISTS mcp_clients (
                client_id TEXT PRIMARY KEY,
                secret_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                env TEXT NOT NULL,
                label TEXT NOT NULL,
                enabled INTEGER NOT NULL,
                created REAL NOT NULL,
                allowed_envs TEXT NOT NULL DEFAULT '',
                redirect_uris TEXT NOT NULL DEFAULT '[]'
            )"""
        )
        # Lightweight in-place migration for databases created before `allowed_envs` existed.
        client_cols = {str(r[1]) for r in c.execute("PRAGMA table_info(mcp_clients)")}
        if "allowed_envs" not in client_cols:
            c.execute(
                "ALTER TABLE mcp_clients ADD COLUMN allowed_envs TEXT NOT NULL DEFAULT ''"
            )
        # Same for `redirect_uris` (open-redirect / code-exfiltration allowlist).
        if "redirect_uris" not in client_cols:
            c.execute(
                "ALTER TABLE mcp_clients ADD COLUMN redirect_uris TEXT NOT NULL DEFAULT '[]'"
            )
        _backfill_allowed_envs(c)
        c.execute(
            """CREATE TABLE IF NOT EXISTS oauth_codes (
                code_hash TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                env TEXT NOT NULL,
                redirect_uri TEXT NOT NULL,
                code_challenge TEXT NOT NULL,
                challenge_method TEXT NOT NULL,
                expires_at REAL NOT NULL,
                used INTEGER NOT NULL
            )"""
        )
        c.execute(
            """CREATE TABLE IF NOT EXISTS mcp_refresh (
                token_hash TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                env TEXT NOT NULL,
                expires_at REAL NOT NULL,
                revoked INTEGER NOT NULL
            )"""
        )
        c.execute(
            """CREATE TABLE IF NOT EXISTS mcp_tokens (
                token_hash TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                env TEXT NOT NULL,
                expires_at REAL NOT NULL,
                created REAL NOT NULL,
                revoked INTEGER NOT NULL
            )"""
        )
        c.execute(
            """CREATE TABLE IF NOT EXISTS ui_tokens (
                token_hash TEXT PRIMARY KEY,
                env TEXT NOT NULL,
                expires_at REAL NOT NULL,
                used INTEGER NOT NULL,
                created REAL NOT NULL
            )"""
        )
        c.execute(
            """CREATE TABLE IF NOT EXISTS ui_sessions (
                session_hash TEXT PRIMARY KEY,
                env TEXT NOT NULL,
                expires_at REAL NOT NULL,
                revoked INTEGER NOT NULL,
                created REAL NOT NULL
            )"""
        )
        # Short-lived `/files/*`-only transfer tokens (`gdf_...`). Separate
        # table from `mcp_tokens` so `verify_token` can never accept one and
        # revocation can be scoped to an env or a client.
        c.execute(
            """CREATE TABLE IF NOT EXISTS file_tokens (
                token_hash TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                env TEXT NOT NULL,
                scope TEXT NOT NULL,
                box TEXT NOT NULL DEFAULT '',
                path TEXT NOT NULL DEFAULT '',
                expires_at REAL NOT NULL,
                created REAL NOT NULL,
                revoked INTEGER NOT NULL
            )"""
        )
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_file_tokens_env ON file_tokens(env)"
        )
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_file_tokens_client ON file_tokens(client_id)"
        )

    run_wal_and_immediate(conn, _migrate)


def _db(cfg: GhostDeskConfig) -> sqlite3.Connection:
    """Open the OAuth DB with WAL/busy_timeout; schema init runs once per process/path."""
    cfg.state_dir.mkdir(parents=True, exist_ok=True)
    return open_sqlite_db(
        cfg.oauth_db_path,
        _init_schema,
        _SCHEMA_INITED,
        _SCHEMA_INIT_LOCK,
        row_factory=None,
        timeout=15.0,
    )


def prune_expired_rows(conn: sqlite3.Connection, now: float | None = None) -> dict[str, int]:
    """Delete expired, revoked, or already-used OAuth/UI token rows."""
    ts = time.time() if now is None else float(now)
    return {
        "mcp_tokens": int(
            conn.execute(
                "DELETE FROM mcp_tokens WHERE expires_at <= ? OR revoked = 1", (ts,)
            ).rowcount
        ),
        "mcp_refresh": int(
            conn.execute(
                "DELETE FROM mcp_refresh WHERE expires_at <= ? OR revoked = 1", (ts,)
            ).rowcount
        ),
        "oauth_codes": int(
            conn.execute(
                "DELETE FROM oauth_codes WHERE expires_at <= ? OR used = 1", (ts,)
            ).rowcount
        ),
        "ui_tokens": int(
            conn.execute(
                "DELETE FROM ui_tokens WHERE expires_at <= ? OR used = 1", (ts,)
            ).rowcount
        ),
        "ui_sessions": int(
            conn.execute(
                "DELETE FROM ui_sessions WHERE expires_at <= ? OR revoked = 1", (ts,)
            ).rowcount
        ),
        "file_tokens": int(
            conn.execute(
                "DELETE FROM file_tokens WHERE expires_at <= ? OR revoked = 1", (ts,)
            ).rowcount
        ),
    }


def _maybe_prune_expired_rows(
    cfg: GhostDeskConfig,
    conn: sqlite3.Connection,
    now: float,
    *,
    min_interval_sec: float = 60.0,
) -> None:
    key = str(cfg.oauth_db_path.expanduser().resolve())
    mono = time.monotonic()
    with _PRUNE_LOCK:
        last = _LAST_PRUNE_AT.get(key, -1e9)
        if mono - last < min_interval_sec:
            return
        _LAST_PRUNE_AT[key] = mono
    try:
        prune_expired_rows(conn, now=now)
    except sqlite3.Error:
        pass


def cleanup_expired_tokens(cfg: GhostDeskConfig, now: float | None = None) -> dict[str, int]:
    """Explicitly prune all expired/revoked/used token, code, and session rows."""
    conn = _db(cfg)
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            counts = prune_expired_rows(conn, now=now)
            conn.execute("COMMIT")
            return counts
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()


def _salted_hash(secret: str, salt: str) -> str:
    return hashlib.sha256(f"{salt}:{secret}".encode("utf-8")).hexdigest()


def _sha256(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# MCP Client Management (Global by default, `allowed_envs` narrows visibility)
# ---------------------------------------------------------------------------


def _normalize_client_allowed_envs(allowed_envs: list[str] | None) -> list[str]:
    """Normalize `create_client`'s `allowed_envs` (no home-env injection).

    `None` means "every environment" (`["*"]`); an explicit list is stored
    exactly as given (order-preserving dedup), with no implicit home env. Env
    names are not validated against the current config so an operator can
    pre-authorize an environment that will be created later; `env_delete`
    strips deleted envs from every client's list, so a recreated same-name env
    is never inherited.
    """
    if allowed_envs is None:
        return [ALL_ENVS]
    cleaned: list[str] = []
    for item in allowed_envs:
        name = str(item).strip()
        if name and name not in cleaned:
            cleaned.append(name)
    return cleaned


def create_client(
    cfg: GhostDeskConfig,
    *,
    label: str = "",
    allowed_envs: list[str] | None = None,
    redirect_uris: list[str] | None = None,
) -> tuple[str, str]:
    """Issue a new global `(client_id, plaintext_client_secret)` pair.

    Clients are environment-agnostic: the stored `env` is the empty string
    and `allowed_envs` defaults to `["*"]` (every environment). Passing an
    explicit list (e.g. `["desktop10", "uskg-reg"]`) stores exactly those
    environments, with no implicit home-env injection.

    `redirect_uris` registers the OAuth callback URIs this client may use:
    exact URIs and safe `https://host/path/*` prefix patterns. When omitted
    the client may only use loopback callbacks
    (`http://127.0.0.1|localhost|[::1][:port]/...`), which is what local MCP
    clients need while still blocking open-redirect / code-exfiltration to an
    arbitrary external origin.
    """
    allowed = _normalize_client_allowed_envs(allowed_envs)
    redirects = _normalize_redirect_uris(redirect_uris)
    client_id = f"gd-{secrets.token_hex(6)}"
    secret = secrets.token_urlsafe(32)
    salt = secrets.token_hex(16)
    conn = _db(cfg)
    try:
        conn.execute(
            "INSERT INTO mcp_clients "
            "(client_id, secret_hash, salt, env, label, enabled, created, allowed_envs, redirect_uris) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (
                client_id,
                _salted_hash(secret, salt),
                salt,
                "",
                label,
                1,
                time.time(),
                json.dumps(allowed),
                json.dumps(redirects),
            ),
        )
        conn.commit()
    finally:
        conn.close()
    return client_id, secret


def _client_dict(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    data = dict(row)
    data["allowed_envs"] = _decode_allowed_envs(
        data.get("allowed_envs"), fallback_env=str(data.get("env") or "")
    )
    data["redirect_uris"] = _decode_redirect_uris(data.get("redirect_uris"))
    return data


def verify_client(cfg: GhostDeskConfig, client_id: str, secret: str) -> dict[str, Any] | None:
    """Verify `client_id` + `client_secret` using constant-time `hmac.compare_digest`."""
    if not client_id or not secret:
        return None
    conn = _db(cfg)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            "SELECT * FROM mcp_clients WHERE client_id=?",
            (client_id,),
        ).fetchone()
        if not row or not row["enabled"]:
            return None
        if not hmac.compare_digest(_salted_hash(secret, row["salt"]), row["secret_hash"]):
            return None
        return _client_dict(row)
    finally:
        conn.close()


def get_client(cfg: GhostDeskConfig, client_id: str) -> dict[str, Any] | None:
    """Fetch an enabled client by ID without secret verification (for `/oauth/authorize` consent page)."""
    if not client_id:
        return None
    conn = _db(cfg)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            "SELECT client_id, env, label, enabled, created, allowed_envs, redirect_uris "
            "FROM mcp_clients WHERE client_id=? AND enabled=1",
            (client_id,),
        ).fetchone()
        return _client_dict(row) if row else None
    finally:
        conn.close()


def list_clients(
    cfg: GhostDeskConfig, *, include_disabled: bool = False
) -> list[dict[str, Any]]:
    """List clients (enabled only unless `include_disabled=True`)."""
    conn = _db(cfg)
    conn.row_factory = sqlite3.Row
    try:
        where = "" if include_disabled else " WHERE enabled=1"
        rows = conn.execute(
            "SELECT client_id, env, label, enabled, created, allowed_envs, redirect_uris "
            f"FROM mcp_clients{where} ORDER BY created DESC"
        ).fetchall()
        return [_client_dict(r) for r in rows]
    finally:
        conn.close()


def _api_key_allowed_envs(cfg: GhostDeskConfig, key_id: str) -> list[str] | None:
    """`allowed_envs` for an Ed25519 `api_keys` registry id, or `None` if unknown.

    `/api/v1` accepts requests signed by an Ed25519 key whose identity is the
    key id (`gd-<date>-<fingerprint>`), not an OAuth `client_id`. Passing that
    id down to `dispatch_mcp_tool` must resolve the *same* allow-list the key
    registry holds, otherwise every restricted key would be locked out of
    `env_list` / `env_select` / `env_access_denied_block` (an unknown client
    id resolves to `[]`, i.e. deny-all). The registry is re-read on every
    lookup, so `api-key revoke` on the host takes effect immediately.
    """
    target = str(key_id or "").strip()
    if not target:
        return None
    try:
        # Local import: `api_keys` pulls in `cryptography`, which only the
        # signature path needs, and this keeps the module import graph acyclic.
        from .api_keys import ApiKeyStore

        record = ApiKeyStore(cfg.state_dir).get_active_key(target)
    except Exception:  # noqa: BLE001 - registry unreadable -> fail closed later
        return None
    if record is None:
        return None
    normalized = [str(item).strip() for item in (record.allowed_envs or []) if str(item).strip()]
    return normalized or [ALL_ENVS]


def client_allowed_envs(cfg: GhostDeskConfig, client_id: str | None) -> list[str] | None:
    """Resolve the environments visible to a caller; `None` means unrestricted (stdio).

    OAuth clients resolve from `mcp_clients`; when the id is not an OAuth
    client it is looked up in the Ed25519 key registry (`ApiKeyStore`), so
    signature-authenticated `/api/v1` callers get exactly the `allowed_envs`
    their key was registered with. An id known to neither is `[]`
    (deny-all), never unrestricted.
    """
    if not client_id or client_id == "local-stdio":
        return None
    conn = _db(cfg)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            "SELECT env, allowed_envs FROM mcp_clients WHERE client_id=? AND enabled=1",
            (client_id,),
        ).fetchone()
        if row is None:
            key_allowed = _api_key_allowed_envs(cfg, client_id)
            return [] if key_allowed is None else key_allowed
        return _decode_allowed_envs(row["allowed_envs"], fallback_env=str(row["env"] or ""))
    finally:
        conn.close()


def client_can_access_env(cfg: GhostDeskConfig, client_id: str | None, env_name: str) -> bool:
    """True when `client_id` may operate on `env_name`.

    Delegates to `client_allowed_envs`, so Ed25519 key ids carry their
    registry allow-list here too (used by `file_transfer_token` minting).
    """
    allowed = client_allowed_envs(cfg, client_id)
    if allowed is None:
        return True
    return ALL_ENVS in allowed or env_name in allowed


def add_allowed_env(cfg: GhostDeskConfig, client_id: str | None, env_name: str) -> bool:
    """Grant `client_id` visibility of `env_name` (used by `env_create`).

    The read-modify-write runs inside one `BEGIN IMMEDIATE` transaction
    (same style as the env-lock helpers), so concurrent `env_create`
    calls for the same client cannot lose each other's update.
    """
    if not client_id or client_id == "local-stdio":
        return False
    conn = _db(cfg)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute(
                "SELECT allowed_envs, env FROM mcp_clients WHERE client_id=?",
                (client_id,),
            ).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                return False
            allowed = _decode_allowed_envs(row["allowed_envs"], fallback_env=str(row["env"] or ""))
            if ALL_ENVS in allowed or env_name in allowed:
                conn.execute("COMMIT")
                return True
            allowed.append(env_name)
            conn.execute(
                "UPDATE mcp_clients SET allowed_envs=? WHERE client_id=?",
                (json.dumps(allowed), client_id),
            )
            conn.execute("COMMIT")
            return True
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()


def revoke_client(cfg: GhostDeskConfig, client_id: str) -> bool:
    """Disable client and immediately revoke all derived access tokens, refresh tokens, and auth codes."""
    conn = _db(cfg)
    try:
        # Explicit transaction (R17, autocommit connections): the four
        # updates land all-or-nothing instead of relying on the legacy
        # implicit transaction.
        conn.execute("BEGIN IMMEDIATE")
        try:
            cur = conn.execute(
                "UPDATE mcp_clients SET enabled=0 WHERE client_id=?",
                (client_id,),
            )
            conn.execute("UPDATE mcp_tokens SET revoked=1 WHERE client_id=?", (client_id,))
            conn.execute("UPDATE mcp_refresh SET revoked=1 WHERE client_id=?", (client_id,))
            conn.execute("UPDATE oauth_codes SET used=1 WHERE client_id=?", (client_id,))
            conn.execute("UPDATE file_tokens SET revoked=1 WHERE client_id=?", (client_id,))
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        return cur.rowcount > 0
    finally:
        conn.close()


def delete_client(cfg: GhostDeskConfig, client_id: str) -> bool:
    """Delete the `mcp_clients` row for `client_id` outright, invalidating its tokens.

    Used for short-lived temporary clients created for a single run (e.g. a
    CLI `agent-run` invocation) and for operator cleanup (`mcp-client delete`
    / `prune`): access tokens, refresh tokens and auth codes derived from the
    client are deleted alongside the client row in the same commit, so
    `verify_token`/`verify_client` can never succeed for it again. The
    built-in local stdio identity (`local-stdio`) is never deletable.
    Returns True when a client row was actually deleted.
    """
    if not client_id or client_id == "local-stdio":
        return False
    conn = _db(cfg)
    try:
        # Explicit transaction (R17): client row and its derived rows are
        # deleted all-or-nothing on autocommit connections.
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("DELETE FROM mcp_tokens WHERE client_id=?", (client_id,))
            conn.execute("DELETE FROM mcp_refresh WHERE client_id=?", (client_id,))
            conn.execute("DELETE FROM oauth_codes WHERE client_id=?", (client_id,))
            conn.execute("DELETE FROM file_tokens WHERE client_id=?", (client_id,))
            cur = conn.execute("DELETE FROM mcp_clients WHERE client_id=?", (client_id,))
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        return cur.rowcount > 0
    finally:
        conn.close()


def prune_disabled_clients(cfg: GhostDeskConfig) -> int:
    """Permanently delete every disabled client (and its tokens/codes/refresh rows).

    Returns the number of disabled `mcp_clients` rows deleted.
    """
    conn = _db(cfg)
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            rows = conn.execute(
                "SELECT client_id FROM mcp_clients WHERE enabled=0"
            ).fetchall()
            ids = [str(row[0]) for row in rows]
            deleted = 0
            for client_id in ids:
                conn.execute("DELETE FROM mcp_tokens WHERE client_id=?", (client_id,))
                conn.execute("DELETE FROM mcp_refresh WHERE client_id=?", (client_id,))
                conn.execute("DELETE FROM oauth_codes WHERE client_id=?", (client_id,))
                conn.execute("DELETE FROM file_tokens WHERE client_id=?", (client_id,))
                cur = conn.execute(
                    "DELETE FROM mcp_clients WHERE client_id=?", (client_id,)
                )
                deleted += max(int(cur.rowcount), 0)
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        return deleted
    finally:
        conn.close()


def revoke_env_credentials(cfg: GhostDeskConfig, env_name: str) -> dict[str, int]:
    """Revoke every OAuth/UI credential scoped to `env_name` on `env_delete`.

    Covers access tokens, PKCE authorization codes, refresh tokens, `/ui`
    bootstrap tokens and `/ui` session cookies. Client rows themselves are kept
    (client revocation is `revoke_client`'s job), but `env_name` is stripped
    from every client's stored `allowed_envs` JSON array (inside the same
    `BEGIN IMMEDIATE` transaction) so a later same-name recreate is not
    inherited through a stale whitelist. `local-stdio`'s `["*"]` is left
    untouched, and `"*"` entries on other clients are preserved (only the
    explicit `env_name` entry is removed).
    """
    conn = _db(cfg)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            tokens = conn.execute(
                "UPDATE mcp_tokens SET revoked=1 WHERE env=? AND revoked=0", (env_name,)
            ).rowcount
            codes = conn.execute(
                "UPDATE oauth_codes SET used=1 WHERE env=? AND used=0", (env_name,)
            ).rowcount
            refresh = conn.execute(
                "UPDATE mcp_refresh SET revoked=1 WHERE env=? AND revoked=0", (env_name,)
            ).rowcount
            ui_tokens = conn.execute(
                "UPDATE ui_tokens SET used=1 WHERE env=? AND used=0", (env_name,)
            ).rowcount
            ui_sessions = conn.execute(
                "UPDATE ui_sessions SET revoked=1 WHERE env=? AND revoked=0", (env_name,)
            ).rowcount
            file_tokens = conn.execute(
                "UPDATE file_tokens SET revoked=1 WHERE env=? AND revoked=0", (env_name,)
            ).rowcount
            clients_updated = 0
            client_rows = conn.execute(
                "SELECT client_id, env, allowed_envs FROM mcp_clients"
            ).fetchall()
            for row in client_rows:
                if str(row["client_id"]) == "local-stdio":
                    continue
                allowed = _decode_allowed_envs(
                    row["allowed_envs"], fallback_env=str(row["env"] or "")
                )
                # `local-stdio` (above) keeps its `["*"]` untouched; other
                # clients lose only the explicit `env_name` entry (`"*"`
                # entries themselves are never removed here).
                if env_name not in allowed:
                    continue
                remaining = [entry for entry in allowed if entry != env_name]
                conn.execute(
                    "UPDATE mcp_clients SET allowed_envs=? WHERE client_id=?",
                    (json.dumps(remaining), str(row["client_id"])),
                )
                clients_updated += 1
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        return {
            "mcp_tokens": int(tokens),
            "oauth_codes": int(codes),
            "mcp_refresh": int(refresh),
            "ui_tokens": int(ui_tokens),
            "ui_sessions": int(ui_sessions),
            "file_tokens": int(file_tokens),
            "mcp_clients_allowed_envs": int(clients_updated),
        }
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# OAuth 2.1 Access Tokens, PKCE Authorization Codes & Refresh Token Rotation
# ---------------------------------------------------------------------------


def issue_token(
    cfg: GhostDeskConfig,
    client: dict[str, Any],
    *,
    env_name: str | None = None,
    ttl: int = TOKEN_TTL,
) -> tuple[str, int]:
    """Issue an access token for `client`, bound to `env_name` when given.

    Without `env_name` the token inherits the client's stored `env` (empty for
    global clients — callers then resolve `cfg.default_env`), which keeps
    legacy env-bound clients and `issue_env_token` working unchanged.
    """
    token = secrets.token_urlsafe(32)
    now = time.time()
    expires = now + ttl
    token_env = str(env_name) if env_name is not None else str(client.get("env") or "")
    conn = _db(cfg)
    try:
        _maybe_prune_expired_rows(cfg, conn, now)
        conn.execute(
            "INSERT INTO mcp_tokens VALUES (?,?,?,?,?,0)",
            (_sha256(token), client["client_id"], token_env, expires, now),
        )
        conn.commit()
    finally:
        conn.close()
    return token, ttl


def issue_env_token(
    cfg: GhostDeskConfig, client_id: str, env_name: str, ttl: int = TOKEN_TTL
) -> tuple[str, int] | None:
    """Issue an access token for `client_id` scoped to another environment (`env_select`).

    The token row carries the target env; `verify_token` resolves env from the token row, so no
    client-side rebinding is needed. Returns None when the client is unknown/disabled.
    """
    client = get_client(cfg, client_id)
    if client is None:
        return None
    return issue_token(cfg, {"client_id": client["client_id"], "env": env_name}, ttl=ttl)



def ensure_local_client(cfg: GhostDeskConfig, client_id: str = "local-stdio", env_name: str = "default") -> dict[str, Any]:
    """Ensure a no-secret client row exists for local Stdio MCP `env_select` token issuance."""
    conn = _db(cfg)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute(
            "INSERT OR IGNORE INTO mcp_clients "
            "(client_id, secret_hash, salt, env, label, enabled, created, allowed_envs) "
            "VALUES (?,?,?,?,?,1,?,?)",
            (
                client_id,
                "",
                "",
                env_name,
                "local stdio",
                time.time(),
                json.dumps([ALL_ENVS]),
            ),
        )
        conn.commit()
        row = conn.execute(
            "SELECT client_id, env, label, enabled, created, allowed_envs, redirect_uris "
            "FROM mcp_clients WHERE client_id=?",
            (client_id,),
        ).fetchone()
        return _client_dict(row) if row else {"client_id": client_id, "env": env_name}
    finally:
        conn.close()


def verify_token(cfg: GhostDeskConfig, token: str) -> dict[str, Any] | None:
    """Verify Bearer access token; returns `{client_id, env, expires_at}` or `None`."""
    # Fail closed on `/files/*` transfer tokens: they live in `file_tokens`
    # and must never authenticate `/mcp`, `/api/ui/*` or an OAuth endpoint.
    if not token or token.startswith(FILE_TOKEN_PREFIX):
        return None
    conn = _db(cfg)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            """SELECT t.client_id, t.env, t.expires_at, t.revoked, c.enabled AS client_enabled
               FROM mcp_tokens t
               LEFT JOIN mcp_clients c ON c.client_id = t.client_id
               WHERE t.token_hash=?""",
            (_sha256(token),),
        ).fetchone()
        if not row:
            return None
        if row["revoked"] or not row["client_enabled"] or row["expires_at"] < time.time():
            return None
        return {
            "client_id": row["client_id"],
            "env": row["env"],
            "expires_at": row["expires_at"],
        }
    finally:
        conn.close()


def create_code(
    cfg: GhostDeskConfig,
    client: dict[str, Any],
    redirect_uri: str,
    challenge: str = "",
    method: str = "S256",
) -> str:
    """Persist a single-use authorization code bound to an `S256` PKCE challenge.

    `plain` PKCE (and a missing challenge) is rejected: OAuth 2.1 requires
    `S256`, and a code bound to no challenge could be redeemed by anyone who
    intercepted it.
    """
    method_norm = (method or "S256").strip()
    if method_norm not in PKCE_METHODS:
        raise ValueError(f"Unsupported PKCE code_challenge_method: {method_norm!r} (S256 only)")
    challenge_norm = str(challenge or "").strip()
    if not challenge_norm:
        raise ValueError("PKCE code_challenge is required (S256)")
    code = secrets.token_urlsafe(32)
    now = time.time()
    conn = _db(cfg)
    try:
        _maybe_prune_expired_rows(cfg, conn, now)
        conn.execute(
            "INSERT INTO oauth_codes VALUES (?,?,?,?,?,?,?,0)",
            (
                _sha256(code),
                client["client_id"],
                client["env"],
                redirect_uri,
                challenge_norm,
                method_norm,
                now + CODE_TTL,
            ),
        )
        conn.commit()
    finally:
        conn.close()
    return code


def consume_code(
    cfg: GhostDeskConfig,
    code: str,
    client_id: str,
    redirect_uri: str,
    verifier: str = "",
) -> dict[str, Any] | None:
    """Verify and consume single-use authorization code with `S256` PKCE."""
    if not code or not client_id or not redirect_uri:
        return None
    code_h = _sha256(code)
    conn = _db(cfg)
    conn.row_factory = sqlite3.Row
    try:
        # Explicit transaction (R17): verify + single-use consume are one
        # BEGIN IMMEDIATE unit, so concurrent consumers serialise and only
        # one can observe `used=0` and consume the code.
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute(
                "SELECT * FROM oauth_codes WHERE code_hash=?",
                (code_h,),
            ).fetchone()
            if not row or row["used"] or row["expires_at"] < time.time():
                conn.execute("ROLLBACK")
                return None
            if row["client_id"] != client_id or row["redirect_uri"] != redirect_uri:
                conn.execute("ROLLBACK")
                return None

            challenge = row["code_challenge"]
            # Fail closed: `S256` PKCE is mandatory, so a code stored without a
            # challenge (legacy row) or with a non-S256 method can never be
            # redeemed and `plain` verifiers are never compared.
            if not challenge or row["challenge_method"] != "S256" or not verifier:
                conn.execute("ROLLBACK")
                return None
            digest = hashlib.sha256(verifier.encode("utf-8")).digest()
            computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
            if not hmac.compare_digest(computed, challenge):
                conn.execute("ROLLBACK")
                return None

            cur = conn.execute(
                "UPDATE oauth_codes SET used=1 WHERE code_hash=? AND used=0",
                (code_h,),
            )
            if cur.rowcount == 0:
                conn.execute("ROLLBACK")
                return None
            conn.execute("COMMIT")
            return {"client_id": row["client_id"], "env": row["env"]}
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()


def issue_refresh(cfg: GhostDeskConfig, client_id: str, env: str) -> str:
    token = secrets.token_urlsafe(32)
    now = time.time()
    conn = _db(cfg)
    try:
        _maybe_prune_expired_rows(cfg, conn, now)
        conn.execute(
            "INSERT INTO mcp_refresh VALUES (?,?,?,?,0)",
            (_sha256(token), client_id, env, now + REFRESH_TTL),
        )
        conn.commit()
    finally:
        conn.close()
    return token


def rotate_refresh(cfg: GhostDeskConfig, token: str, client_id: str) -> dict[str, Any] | None:
    """Verify and rotate refresh token atomically; invalidates the old refresh token.

    Single-connection `BEGIN IMMEDIATE` transaction (R17): read old ->
    revoke old -> insert new -> commit all run on one connection, so two
    concurrent rotations of the same token serialise on the write lock
    and exactly one succeeds (the loser re-reads `revoked=1` and returns
    None), and any failure mid-rotation rolls back leaving the old token
    valid. The previous two-connection shape (revoke + commit on one
    connection, then `issue_refresh` on a second) could strand the
    client with no live refresh token if the insert failed after the
    revoke had already committed.
    """
    if not token or not client_id:
        return None
    tok_h = _sha256(token)
    conn = _db(cfg)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute(
                """SELECT r.*, c.enabled AS client_enabled
                   FROM mcp_refresh r
                   LEFT JOIN mcp_clients c ON c.client_id = r.client_id
                   WHERE r.token_hash=?""",
                (tok_h,),
            ).fetchone()
            if (
                not row
                or row["revoked"]
                or not row["client_enabled"]
                or row["expires_at"] < time.time()
            ):
                conn.execute("ROLLBACK")
                return None
            if row["client_id"] != client_id:
                conn.execute("ROLLBACK")
                return None
            cur = conn.execute(
                "UPDATE mcp_refresh SET revoked=1 WHERE token_hash=? AND revoked=0",
                (tok_h,),
            )
            if cur.rowcount == 0:
                conn.execute("ROLLBACK")
                return None
            new_refresh = secrets.token_urlsafe(32)
            conn.execute(
                "INSERT INTO mcp_refresh VALUES (?,?,?,?,0)",
                (_sha256(new_refresh), client_id, row["env"], time.time() + REFRESH_TTL),
            )
            conn.execute("COMMIT")
            return {"client_id": client_id, "env": row["env"], "refresh_token": new_refresh}
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Web Desktop Console (`/ui`) One-Time Bootstrap Tokens & HttpOnly Sessions
# ---------------------------------------------------------------------------


def create_ui_bootstrap_token(
    cfg: GhostDeskConfig,
    env_name: str = "default",
    ttl: int = UI_BOOTSTRAP_TTL,
) -> str:
    """Issue a one-time bootstrap token for `GET /ui?token=...`.

    R19 (supersedes the R17 create-on-issuance path): a missing env is
    refused with `ValueError("unknown_env: ...")` instead of being
    auto-created (a typo'd `--env` on `ghostdesk ui` must not persist a
    garbage env). Create the env first via the MCP `env_create` tool.
    """
    if cfg.get_env(env_name) is None:
        raise ValueError(
            f"unknown_env: environment {env_name!r} does not exist; create it first "
            "(MCP env_create tool) before issuing a /ui bootstrap token for it"
        )
    token = secrets.token_urlsafe(32)
    now = time.time()
    conn = _db(cfg)
    try:
        _maybe_prune_expired_rows(cfg, conn, now)
        conn.execute(
            "INSERT INTO ui_tokens VALUES (?,?,?,0,?)",
            (_sha256(token), env_name, now + ttl, now),
        )
        conn.commit()
    finally:
        conn.close()
    return token


def peek_ui_bootstrap_token(cfg: GhostDeskConfig, token: str) -> str | None:
    """Non-consuming validity check for a UI bootstrap token (R19).

    Returns the bound `env` name when the token is currently valid
    (exists, unused, unexpired) WITHOUT marking it used, so the gateway
    can confirm the bound env still exists in config *before* burning
    the one-time token: an unknown-env rejection then leaves the token
    redeemable once the env exists (retry instead of a burned token).
    Consumption stays single-use via `consume_ui_bootstrap_token`'s
    atomic verify+consume transaction.
    """
    if not token:
        return None
    conn = _db(cfg)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            "SELECT * FROM ui_tokens WHERE token_hash=?",
            (_sha256(token),),
        ).fetchone()
        if not row or row["used"] or row["expires_at"] < time.time():
            return None
        return str(row["env"])
    finally:
        conn.close()


def consume_ui_bootstrap_token(cfg: GhostDeskConfig, token: str) -> str | None:
    """Consume a one-time UI bootstrap token and return bound `env` name if valid."""
    if not token:
        return None
    tok_h = _sha256(token)
    conn = _db(cfg)
    conn.row_factory = sqlite3.Row
    try:
        # Explicit transaction (R17): verify + single-use consume are one
        # BEGIN IMMEDIATE unit, mirroring `consume_code`.
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute(
                "SELECT * FROM ui_tokens WHERE token_hash=?",
                (tok_h,),
            ).fetchone()
            if not row or row["used"] or row["expires_at"] < time.time():
                conn.execute("ROLLBACK")
                return None
            cur = conn.execute(
                "UPDATE ui_tokens SET used=1 WHERE token_hash=? AND used=0",
                (tok_h,),
            )
            if cur.rowcount == 0:
                conn.execute("ROLLBACK")
                return None
            conn.execute("COMMIT")
            return str(row["env"])
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()


def create_ui_session(
    cfg: GhostDeskConfig,
    env_name: str = "default",
    ttl: int = UI_SESSION_TTL,
) -> tuple[str, int]:
    """Create a persistent `HttpOnly` UI session cookie token."""
    session_token = secrets.token_urlsafe(32)
    now = time.time()
    conn = _db(cfg)
    try:
        _maybe_prune_expired_rows(cfg, conn, now)
        conn.execute(
            "INSERT INTO ui_sessions VALUES (?,?,?,0,?)",
            (_sha256(session_token), env_name, now + ttl, now),
        )
        conn.commit()
    finally:
        conn.close()
    return session_token, ttl


def verify_ui_session(cfg: GhostDeskConfig, session_token: str) -> dict[str, Any] | None:
    """Verify `ghostdesk_ui_session` cookie token; returns `{env, expires_at}` or `None`."""
    if not session_token:
        return None
    conn = _db(cfg)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            "SELECT * FROM ui_sessions WHERE session_hash=?",
            (_sha256(session_token),),
        ).fetchone()
        if not row or row["revoked"] or row["expires_at"] < time.time():
            return None
        return {"env": str(row["env"]), "expires_at": float(row["expires_at"])}
    finally:
        conn.close()


def revoke_ui_session(cfg: GhostDeskConfig, session_token: str) -> bool:
    if not session_token:
        return False
    conn = _db(cfg)
    try:
        cur = conn.execute(
            "UPDATE ui_sessions SET revoked=1 WHERE session_hash=?",
            (_sha256(session_token),),
        )
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Short-Lived `/files/*`-Only Transfer Tokens (`gdf_...`)
#
# These are deliberately NOT OAuth access tokens: `verify_token` rejects the
# `gdf_` prefix outright, so a transfer token handed to `aria2c`/`axel`/IDM for
# a multi-connection download can never call `/mcp` or the WebUI API, and a
# leaked one expires within an hour.
# ---------------------------------------------------------------------------


def is_file_token(token: str) -> bool:
    """True when `token` is (shaped like) a `/files/*` transfer token."""
    return str(token or "").startswith(FILE_TOKEN_PREFIX)


def _clamp_file_token_ttl(ttl: int | float | None) -> int:
    try:
        value = int(FILE_TOKEN_TTL if ttl is None else ttl)
    except (TypeError, ValueError):
        value = FILE_TOKEN_TTL
    return max(FILE_TOKEN_TTL_MIN, min(FILE_TOKEN_TTL_MAX, value))


def _normalize_file_token_scope(scope: str | None) -> str:
    value = str(scope or "read_write").strip().lower()
    if value not in FILE_TOKEN_SCOPES:
        raise ValueError(
            f"invalid scope {scope!r}: expected one of {', '.join(FILE_TOKEN_SCOPES)}"
        )
    return value


def _normalize_file_token_box(box: str | None) -> str:
    value = str(box or "").strip().lower()
    if value not in FILE_TOKEN_BOXES:
        raise ValueError(
            f"invalid box {box!r}: expected one of "
            f"{', '.join(name for name in FILE_TOKEN_BOXES if name)}"
        )
    return value


def _normalize_file_token_path(path: str | None) -> str:
    """Normalize a token path restriction to a clean box-relative POSIX path."""
    raw = str(path or "").strip().replace("\\", "/")
    while raw.startswith("./"):
        raw = raw[2:]
    raw = raw.strip("/")
    if not raw:
        return ""
    if ".." in raw.split("/"):
        raise ValueError("path restriction must not contain '..' segments")
    return raw


def issue_file_token(
    cfg: GhostDeskConfig,
    *,
    client_id: str,
    env_name: str,
    scope: str = "read_write",
    box: str = "",
    path: str = "",
    ttl: int = FILE_TOKEN_TTL,
) -> dict[str, Any]:
    """Mint a short-lived transfer token bound to `env_name` (+ optional box/path).

    The plaintext token is returned exactly once; only its SHA-256 hash is
    persisted. `ttl` is clamped to `FILE_TOKEN_TTL_MIN..FILE_TOKEN_TTL_MAX`.
    """
    scope_norm = _normalize_file_token_scope(scope)
    box_norm = _normalize_file_token_box(box)
    path_norm = _normalize_file_token_path(path)
    ttl_norm = _clamp_file_token_ttl(ttl)
    env_value = str(env_name or "").strip()
    if not env_value:
        raise ValueError("env_name is required for a file transfer token")
    token = f"{FILE_TOKEN_PREFIX}{secrets.token_urlsafe(32)}"
    now = time.time()
    expires_at = now + ttl_norm
    conn = _db(cfg)
    try:
        _maybe_prune_expired_rows(cfg, conn, now)
        conn.execute(
            "INSERT INTO file_tokens "
            "(token_hash, client_id, env, scope, box, path, expires_at, created, revoked) "
            "VALUES (?,?,?,?,?,?,?,?,0)",
            (
                _sha256(token),
                str(client_id or ""),
                env_value,
                scope_norm,
                box_norm,
                path_norm,
                expires_at,
                now,
            ),
        )
        conn.commit()
    finally:
        conn.close()
    return {
        "token": token,
        "token_type": "Bearer",
        "client_id": str(client_id or ""),
        "env": env_value,
        "scope": scope_norm,
        "box": box_norm,
        "path": path_norm,
        "ttl_seconds": ttl_norm,
        "expires_at": expires_at,
    }


def verify_file_token(cfg: GhostDeskConfig, token: str) -> dict[str, Any] | None:
    """Verify a `gdf_` transfer token; returns its binding or `None`."""
    if not is_file_token(token):
        return None
    conn = _db(cfg)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            "SELECT * FROM file_tokens WHERE token_hash=?",
            (_sha256(token),),
        ).fetchone()
        if not row or row["revoked"] or row["expires_at"] <= time.time():
            return None
        return {
            "client_id": str(row["client_id"]),
            "env": str(row["env"]),
            "scope": str(row["scope"]),
            "box": str(row["box"] or ""),
            "path": str(row["path"] or ""),
            "expires_at": float(row["expires_at"]),
        }
    finally:
        conn.close()


def revoke_file_tokens_for_env(cfg: GhostDeskConfig, env_name: str) -> int:
    """Revoke every live transfer token bound to `env_name` (used by `env_delete`)."""
    if not env_name:
        return 0
    conn = _db(cfg)
    try:
        cur = conn.execute(
            "UPDATE file_tokens SET revoked=1 WHERE env=? AND revoked=0",
            (str(env_name),),
        )
        conn.commit()
        return int(cur.rowcount)
    finally:
        conn.close()


def revoke_file_tokens_for_client(cfg: GhostDeskConfig, client_id: str) -> int:
    """Revoke every live transfer token minted by `client_id` (used by client revoke)."""
    if not client_id:
        return 0
    conn = _db(cfg)
    try:
        cur = conn.execute(
            "UPDATE file_tokens SET revoked=1 WHERE client_id=? AND revoked=0",
            (str(client_id),),
        )
        conn.commit()
        return int(cur.rowcount)
    finally:
        conn.close()
