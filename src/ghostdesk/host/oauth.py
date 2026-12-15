"""OAuth 2.1 Authorization Server & UI Session Store for GhostDesk.

Modeled directly on `gemini-task-local-agent/src/gemini_task_agent/bridge/oauth.py`:
- Pre-issued `client_id` / `client_secret` bound strictly to a single environment `env` (no open registration).
- Salted SHA-256 secret hashing (`hmac.compare_digest`), SHA-256 token/code/session hashing: ZERO plaintext secrets on disk.
- Supports `authorization_code` (PKCE `S256` & `plain`), `client_credentials`, `refresh_token` rotation, and instant `revoke_client`.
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

from ._db import open_sqlite_db, run_wal_and_immediate
from .config import GhostDeskConfig

TOKEN_TTL = 3600
CODE_TTL = 600
REFRESH_TTL = 30 * 86400
UI_BOOTSTRAP_TTL = 600
UI_SESSION_TTL = 12 * 3600

ALL_ENVS = "*"


def _decode_allowed_envs(raw: Any, fallback_env: str = "") -> list[str]:
    """Decode a persisted `allowed_envs` JSON array, defaulting to the bound env."""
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
    # again. Missing/empty-string legacy values keep the `[env]` fallback.
    if isinstance(raw, str) and raw.strip() == "[]":
        return []
    if not cleaned and fallback_env:
        cleaned = [fallback_env]
    return cleaned


def _backfill_allowed_envs(conn: sqlite3.Connection) -> None:
    """Default legacy rows to `[env]` (local stdio keeps unrestricted visibility)."""
    rows = conn.execute(
        "SELECT client_id, env FROM mcp_clients "
        "WHERE allowed_envs IS NULL OR allowed_envs=''"
    ).fetchall()
    for row in rows:
        client_id = str(row[0])
        bound_env = str(row[1] or "")
        allowed = [ALL_ENVS] if client_id == "local-stdio" else ([bound_env] if bound_env else [])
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
                allowed_envs TEXT NOT NULL DEFAULT ''
            )"""
        )
        # Lightweight in-place migration for databases created before `allowed_envs` existed.
        client_cols = {str(r[1]) for r in c.execute("PRAGMA table_info(mcp_clients)")}
        if "allowed_envs" not in client_cols:
            c.execute(
                "ALTER TABLE mcp_clients ADD COLUMN allowed_envs TEXT NOT NULL DEFAULT ''"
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
# MCP Client Management (Environment-Bound)
# ---------------------------------------------------------------------------


def create_client(
    cfg: GhostDeskConfig,
    env_name: str = "default",
    label: str = "",
    allowed_envs: list[str] | None = None,
) -> tuple[str, str]:
    """Issue a new `(client_id, plaintext_client_secret)` strictly bound to `env_name`.

    `allowed_envs` limits `env_list`/`env_select` visibility (defaults to the
    bound home environment only); `"*"` grants every environment.
    """
    # R19 (supersedes the R17 create-on-issuance path): issuing credentials
    # for an env that does not exist is refused, never auto-created. The
    # R17 path silently persisted a garbage env (with allocated ports)
    # when an operator typo'd `--env`, permanently polluting config; the
    # legitimate creation paths are the MCP `env_create` tool / explicit
    # env creation, after which issuance proceeds normally.
    if cfg.get_env(env_name) is None:
        raise ValueError(
            f"unknown_env: environment {env_name!r} does not exist; create it first "
            "(MCP env_create tool) before issuing an MCP client for it"
        )
    client_id = f"{env_name}-{secrets.token_hex(4)}"
    secret = secrets.token_urlsafe(32)
    salt = secrets.token_hex(16)
    decoded = _decode_allowed_envs(list(allowed_envs or []), fallback_env=env_name)
    # R23: the bound home env is ALWAYS included (first, order-preserving
    # dedup): `--env default --allow-env worker1` previously stored only
    # ["worker1"], and the freshly issued token then had no right to
    # `env_select default` -- its own bound env -- locking the client
    # out of the very environment it was issued for. ("*" stays in the
    # list verbatim alongside home; the `ALL_ENVS in allowed` checks
    # keep their unrestricted meaning.)
    allowed = [env_name] + [a for a in decoded if a != env_name]
    conn = _db(cfg)
    try:
        conn.execute(
            "INSERT INTO mcp_clients "
            "(client_id, secret_hash, salt, env, label, enabled, created, allowed_envs) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (
                client_id,
                _salted_hash(secret, salt),
                salt,
                env_name,
                label,
                1,
                time.time(),
                json.dumps(allowed),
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
            "SELECT client_id, env, label, enabled, created, allowed_envs "
            "FROM mcp_clients WHERE client_id=? AND enabled=1",
            (client_id,),
        ).fetchone()
        return _client_dict(row) if row else None
    finally:
        conn.close()


def list_clients(cfg: GhostDeskConfig, env_name: str | None = None) -> list[dict[str, Any]]:
    conn = _db(cfg)
    conn.row_factory = sqlite3.Row
    try:
        if env_name:
            rows = conn.execute(
                "SELECT client_id, env, label, enabled, created, allowed_envs "
                "FROM mcp_clients WHERE env=? ORDER BY created DESC",
                (env_name,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT client_id, env, label, enabled, created, allowed_envs "
                "FROM mcp_clients ORDER BY created DESC"
            ).fetchall()
        return [_client_dict(r) for r in rows]
    finally:
        conn.close()


def client_allowed_envs(cfg: GhostDeskConfig, client_id: str | None) -> list[str] | None:
    """Resolve the environments visible to a caller; `None` means unrestricted (stdio)."""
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
            return []
        return _decode_allowed_envs(row["allowed_envs"], fallback_env=str(row["env"] or ""))
    finally:
        conn.close()


def client_can_access_env(cfg: GhostDeskConfig, client_id: str | None, env_name: str) -> bool:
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
    CLI `agent-run` invocation): access tokens, refresh tokens and auth codes
    derived from the client are deleted alongside the client row in the same
    commit, so `verify_token`/`verify_client` can never succeed for it again.
    Returns True when a client row was actually deleted.
    """
    if not client_id:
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
            cur = conn.execute("DELETE FROM mcp_clients WHERE client_id=?", (client_id,))
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        return cur.rowcount > 0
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
            "mcp_clients_allowed_envs": int(clients_updated),
        }
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# OAuth 2.1 Access Tokens, PKCE Authorization Codes & Refresh Token Rotation
# ---------------------------------------------------------------------------


def issue_token(cfg: GhostDeskConfig, client: dict[str, Any], ttl: int = TOKEN_TTL) -> tuple[str, int]:
    token = secrets.token_urlsafe(32)
    now = time.time()
    expires = now + ttl
    conn = _db(cfg)
    try:
        _maybe_prune_expired_rows(cfg, conn, now)
        conn.execute(
            "INSERT INTO mcp_tokens VALUES (?,?,?,?,?,0)",
            (_sha256(token), client["client_id"], client["env"], expires, now),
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
            "SELECT client_id, env, label, enabled, created, allowed_envs "
            "FROM mcp_clients WHERE client_id=?",
            (client_id,),
        ).fetchone()
        return _client_dict(row) if row else {"client_id": client_id, "env": env_name}
    finally:
        conn.close()


def verify_token(cfg: GhostDeskConfig, token: str) -> dict[str, Any] | None:
    """Verify Bearer access token; returns `{client_id, env, expires_at}` or `None`."""
    if not token:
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
    method: str = "plain",
) -> str:
    method_norm = (method or "plain").strip()
    if method_norm not in ("S256", "plain"):
        raise ValueError(f"Unsupported PKCE code_challenge_method: {method_norm!r}")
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
                challenge or "",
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
    """Verify and consume single-use authorization code with PKCE (`S256` or `plain`)."""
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
            if challenge:
                if not verifier:
                    conn.execute("ROLLBACK")
                    return None
                if row["challenge_method"] == "S256":
                    digest = hashlib.sha256(verifier.encode("utf-8")).digest()
                    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
                    if not hmac.compare_digest(computed, challenge):
                        conn.execute("ROLLBACK")
                        return None
                elif row["challenge_method"] == "plain":
                    if not hmac.compare_digest(verifier, challenge):
                        conn.execute("ROLLBACK")
                        return None
                else:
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
