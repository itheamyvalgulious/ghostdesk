"""Cross-process exclusive environment locks for GhostDesk.

Locks live in the existing OAuth SQLite database (`cfg.oauth_db_path`) so the
single-stdio MCP server and the multi-client HTTP gateway share one atomic
mutex. Plaintext lock tokens are returned exactly once at acquisition time;
only their SHA-256 hash is persisted.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import threading
import time
from typing import Any

from ._db import open_sqlite_db, run_wal_and_immediate
from .config import GhostDeskConfig

DEFAULT_LOCK_TTL = 3600
MAX_LOCK_TTL = 86400

_LOCK_TOKEN_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"
_LOCK_TOKEN_LENGTH = 10

_PUBLIC_FIELDS = ("agent_name", "purpose", "acquired_at", "expires_at")


def _generate_short_token() -> str:
    """Generate a compact, unambiguous alphanumeric lock/claim token."""
    return "".join(secrets.choice(_LOCK_TOKEN_ALPHABET) for _ in range(_LOCK_TOKEN_LENGTH))


_SCHEMA_INITED: set[str] = set()
_SCHEMA_INIT_LOCK = threading.Lock()


def _init_schema(conn: sqlite3.Connection) -> None:
    """One-time-per-process/per-path schema + WAL setup (same pattern as oauth).

    Creates `env_locks` with the `is_claim` column; for databases created
    before that column existed, adds it in place and backfills `is_claim=1`
    for rows whose legacy display fields mark them as delete/stop claims
    (display fields are only consulted during this one-time migration).
    """

    def _migrate(c: sqlite3.Connection) -> None:
        c.execute(
            """CREATE TABLE IF NOT EXISTS env_locks (
                env TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                agent_name TEXT NOT NULL,
                purpose TEXT NOT NULL,
                lock_token_hash TEXT NOT NULL,
                acquired_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                is_claim INTEGER NOT NULL DEFAULT 0
            )"""
        )
        cols = {str(r[1]) for r in c.execute("PRAGMA table_info(env_locks)")}
        if "is_claim" not in cols:
            c.execute(
                "ALTER TABLE env_locks ADD COLUMN is_claim INTEGER NOT NULL DEFAULT 0"
            )
            c.execute(
                "UPDATE env_locks SET is_claim=1 WHERE "
                "(agent_name=? AND purpose=?) OR (agent_name=? AND purpose=?)",
                (
                    DELETE_CLAIM_AGENT,
                    DELETE_CLAIM_PURPOSE,
                    STOP_CLAIM_AGENT,
                    STOP_CLAIM_PURPOSE,
                ),
            )
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_env_locks_token_hash ON env_locks(lock_token_hash)"
        )

    run_wal_and_immediate(conn, _migrate)


def _connect(cfg: GhostDeskConfig) -> sqlite3.Connection:
    cfg.state_dir.mkdir(parents=True, exist_ok=True)
    return open_sqlite_db(
        cfg.oauth_db_path,
        _init_schema,
        _SCHEMA_INITED,
        _SCHEMA_INIT_LOCK,
        row_factory=sqlite3.Row,
        timeout=15.0,
    )


def hash_token(token: str) -> str:
    return hashlib.sha256(str(token).encode("utf-8")).hexdigest()


def public_lock(row: dict[str, Any] | sqlite3.Row | None) -> dict[str, Any] | None:
    """Sanitized lock view: never exposes `client_id` or `lock_token_hash`."""
    if row is None:
        return None
    return {key: row[key] for key in _PUBLIC_FIELDS}


def _normalize_ttl(ttl_sec: float | int) -> float:
    ttl = float(ttl_sec)
    if ttl <= 0:
        raise ValueError("lock_ttl must be a positive number of seconds")
    return min(ttl, float(MAX_LOCK_TTL))


def acquire(
    cfg: GhostDeskConfig,
    env: str,
    client_id: str,
    agent_name: str,
    purpose: str,
    ttl_sec: float | int = DEFAULT_LOCK_TTL,
    lock_token: str | None = None,
) -> dict[str, Any]:
    """Atomically acquire or renew an environment lock.

    Returns `{ok: True, env, lock_token, expires_at, expires_in, renewed, lock}`
    on success (the plaintext `lock_token` is only ever returned here), or
    `{ok: False, error: "env_locked", locked_by, ...}` when another holder owns
    the (unexpired) lock.
    """
    ttl = _normalize_ttl(ttl_sec)
    now = time.time()
    conn = _connect(cfg)
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("DELETE FROM env_locks WHERE expires_at <= ?", (now,))
            row = conn.execute("SELECT * FROM env_locks WHERE env=?", (env,)).fetchone()
            if row is not None:
                view = public_lock(row)
                same_client = row["client_id"] == client_id
                same_token = bool(lock_token) and hmac.compare_digest(
                    str(row["lock_token_hash"]), hash_token(str(lock_token))
                )
                if same_client and same_token:
                    expires_at = now + ttl
                    conn.execute(
                        "UPDATE env_locks SET agent_name=?, purpose=?, expires_at=?, is_claim=0 WHERE env=?",
                        (agent_name, purpose, expires_at, env),
                    )
                    conn.execute("COMMIT")
                    renewed_view = dict(view or {})
                    renewed_view["agent_name"] = agent_name
                    renewed_view["purpose"] = purpose
                    renewed_view["expires_at"] = expires_at
                    return {
                        "ok": True,
                        "env": env,
                        "lock_token": str(lock_token),
                        "expires_at": expires_at,
                        "expires_in": ttl,
                        "renewed": True,
                        "lock": renewed_view,
                    }
                conn.execute("ROLLBACK")
                return {
                    "ok": False,
                    "error": "env_locked",
                    "env": env,
                    "locked_by": view,
                    "detail": (
                        "invalid_lock_token"
                        if lock_token and (not same_client or not same_token)
                        else "lock_held"
                    ),
                }

            token = _generate_short_token()
            expires_at = now + ttl
            conn.execute(
                "INSERT INTO env_locks "
                "(env, client_id, agent_name, purpose, lock_token_hash, acquired_at, expires_at, is_claim) "
                "VALUES (?,?,?,?,?,?,?,0)",
                (env, client_id, agent_name, purpose, hash_token(token), now, expires_at),
            )
            conn.execute("COMMIT")
            return {
                "ok": True,
                "env": env,
                "lock_token": token,
                "expires_at": expires_at,
                "expires_in": ttl,
                "renewed": False,
                "lock": {
                    "agent_name": agent_name,
                    "purpose": purpose,
                    "acquired_at": now,
                    "expires_at": expires_at,
                },
            }
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()


def release(
    cfg: GhostDeskConfig,
    env: str,
    lock_token: str | None = None,
    client_id: str | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Release a lock by token hash (host fallback may pass `force=True`)."""
    now = time.time()
    conn = _connect(cfg)
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("DELETE FROM env_locks WHERE expires_at <= ?", (now,))
            row = conn.execute("SELECT * FROM env_locks WHERE env=?", (env,)).fetchone()
            if row is None:
                conn.execute("COMMIT")
                return {"ok": True, "env": env, "was_locked": False, "released": False}
            view = public_lock(row)
            if not force:
                if not lock_token:
                    conn.execute("ROLLBACK")
                    return {
                        "ok": False,
                        "env": env,
                        "error": "lock_token_required",
                        "was_locked": True,
                        "locked_by": view,
                    }
                if not hmac.compare_digest(
                    str(row["lock_token_hash"]), hash_token(str(lock_token))
                ):
                    conn.execute("ROLLBACK")
                    return {
                        "ok": False,
                        "env": env,
                        "error": "invalid_lock_token",
                        "was_locked": True,
                        "locked_by": view,
                    }
                if client_id is not None and row["client_id"] != client_id:
                    conn.execute("ROLLBACK")
                    return {
                        "ok": False,
                        "env": env,
                        "error": "lock_not_owned",
                        "was_locked": True,
                        "locked_by": view,
                    }
            conn.execute("DELETE FROM env_locks WHERE env=?", (env,))
            conn.execute("COMMIT")
            return {
                "ok": True,
                "env": env,
                "was_locked": True,
                "released": True,
                "forced": bool(force),
                "lock": view,
            }
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()


def get_lock(cfg: GhostDeskConfig, env: str) -> dict[str, Any] | None:
    """Return the internal lock row (includes `client_id`/hash) or `None`.

    Host-internal use only: serialize through `public_lock()` before returning
    any data to an MCP client.
    """
    now = time.time()
    conn = _connect(cfg)
    try:
        row = conn.execute("SELECT * FROM env_locks WHERE env=?", (env,)).fetchone()
        if row is None:
            return None
        if float(row["expires_at"]) <= now:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    "DELETE FROM env_locks WHERE env=? AND expires_at <= ?", (env, now)
                )
                # Re-read under the write lock: a concurrent acquire may have already
                # taken over the expired slot.
                row = conn.execute("SELECT * FROM env_locks WHERE env=?", (env,)).fetchone()
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            return dict(row) if row is not None else None
        return dict(row)
    finally:
        conn.close()


def get_lock_by_token(cfg: GhostDeskConfig, lock_token: str) -> dict[str, Any] | None:
    """Resolve an unexpired lock row directly by plaintext `lock_token` (SHA-256 hash lookup)."""
    raw_tok = str(lock_token or "").strip()
    if not raw_tok:
        return None
    tok_hash = hash_token(raw_tok)
    now = time.time()
    conn = _connect(cfg)
    try:
        row = conn.execute(
            "SELECT * FROM env_locks WHERE lock_token_hash=?", (tok_hash,)
        ).fetchone()
        if row is None:
            return None
        if float(row["expires_at"]) <= now:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    "DELETE FROM env_locks WHERE env=? AND expires_at <= ?",
                    (row["env"], now),
                )
                row = conn.execute(
                    "SELECT * FROM env_locks WHERE lock_token_hash=?", (tok_hash,)
                ).fetchone()
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            return dict(row) if row is not None else None
        return dict(row)
    finally:
        conn.close()


def locked_by(cfg: GhostDeskConfig, env: str) -> dict[str, Any] | None:
    return public_lock(get_lock(cfg, env))


def verify_token(
    cfg: GhostDeskConfig,
    env: str,
    lock_token: str,
    client_id: str | None = None,
) -> dict[str, Any] | None:
    """Return the sanitized lock view when `lock_token` (and optional client) matches."""
    row = get_lock(cfg, env)
    if row is None or not lock_token:
        return None
    if not hmac.compare_digest(str(row["lock_token_hash"]), hash_token(str(lock_token))):
        return None
    if client_id is not None and str(row["client_id"]) != str(client_id):
        return None
    return public_lock(row)


def verify_lock_holder(
    cfg: GhostDeskConfig,
    env: str,
    client_id: str,
    lock_token: str,
) -> dict[str, Any]:
    """Atomically re-verify lock ownership inside one `BEGIN IMMEDIATE`.

    Expired rows for `env` are purged and the row is re-read under the
    SQLite write lock, so the caller+token match is judged against the same
    snapshot no other env-lock writer can mutate concurrently. Returns
    `{ok: True, lock}` or `{ok: False, error, locked_by?, detail}` with
    `error` one of `env_not_locked` (no live row), `env_locked` (foreign
    holder), `lock_token_required`, or `invalid_lock_token` (same client,
    bad token). This is the public replacement for the former bare-SQL path
    in `mcp_tools._verify_env_lock_atomically`; semantics are unchanged.
    """
    conn = _connect(cfg)
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            now = time.time()
            conn.execute("DELETE FROM env_locks WHERE env=? AND expires_at <= ?", (env, now))
            row = conn.execute("SELECT * FROM env_locks WHERE env=?", (env,)).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                return {
                    "ok": False,
                    "error": "env_not_locked",
                    "env": env,
                    "detail": "lock_missing_or_expired",
                }
            view = public_lock(row)
            if str(row["client_id"]) != str(client_id):
                conn.execute("ROLLBACK")
                return {"ok": False, "error": "env_locked", "env": env, "locked_by": view}
            if not lock_token:
                conn.execute("ROLLBACK")
                return {
                    "ok": False,
                    "error": "lock_token_required",
                    "env": env,
                    "locked_by": view,
                }
            if not hmac.compare_digest(
                str(row["lock_token_hash"]), hash_token(str(lock_token))
            ):
                conn.execute("ROLLBACK")
                return {
                    "ok": False,
                    "error": "invalid_lock_token",
                    "env": env,
                    "locked_by": view,
                }
            conn.execute("COMMIT")
            return {"ok": True, "env": env, "lock": view}
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()


def list_locks(cfg: GhostDeskConfig) -> list[dict[str, Any]]:
    """Return sanitized locks for every currently locked environment."""
    now = time.time()
    conn = _connect(cfg)
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("DELETE FROM env_locks WHERE expires_at <= ?", (now,))
            rows = conn.execute("SELECT * FROM env_locks ORDER BY env").fetchall()
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        out: list[dict[str, Any]] = []
        for row in rows:
            view = public_lock(row) or {}
            out.append({"env": row["env"], **view})
        return out
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# env_delete/env_stop claim (unlocked deletion/stop): an atomic placeholder
# lock row that blocks env_select/acquire for the duration of the purge/stop,
# then is removed. Row display fields distinguish the originating operation.
# ---------------------------------------------------------------------------

DELETE_CLAIM_AGENT = "env_delete"
DELETE_CLAIM_PURPOSE = "delete-claim"
STOP_CLAIM_AGENT = "env_stop"
STOP_CLAIM_PURPOSE = "stop-claim"
DELETE_CLAIM_TTL = 300

def _is_claim(row: sqlite3.Row | dict[str, Any]) -> bool:
    """True for any placeholder claim row, judged ONLY by `is_claim`.

    The dedicated `is_claim` column is the sole machine-readable claim
    marker (`begin_delete` writes 1, real `acquire` writes 0; legacy rows
    are backfilled once during schema migration). `agent_name`/`purpose`
    are display fields for humans/`list_locks` only and never decide claim
    status, so a real lock taken via `env_select(agent_name="env_stop",
    purpose="stop-claim")` is a genuine lock, not a claim.
    """
    try:
        value = row["is_claim"]  # type: ignore[index]
    except (KeyError, IndexError, TypeError):
        return False
    if value is None:
        return False
    try:
        return int(value) != 0
    except (TypeError, ValueError):
        return bool(value)


def is_claim(row: sqlite3.Row | dict[str, Any] | None) -> bool:
    """Public `is_claim` row predicate (see `_is_claim`)."""
    if row is None:
        return False
    return _is_claim(row)


def begin_delete(
    cfg: GhostDeskConfig,
    env: str,
    client_id: str,
    lock_token: str | None = None,
    *,
    operation: str = "delete",
    agent_name: str | None = None,
    purpose: str | None = None,
    claim_token: str | None = None,
) -> dict[str, Any]:
    """Atomically authorize an `env_delete` and (when unlocked) claim the env.

    `operation="delete"` (default) writes a delete-claim row
    (`agent_name="env_delete"`, `purpose="delete-claim"`); `operation="stop"`
    writes a stop-claim row (`agent_name="env_stop"`, `purpose="stop-claim"`)
    so `list_locks` names the actual caller while `env_stop` reuses this
    claim mechanism. Explicit `agent_name`/`purpose` override the defaults.
    Only the row's display fields differ: atomic authorization, TTL and the
    client+token clearing semantics are unchanged for both operations.

    Returns one of:
    - `{ok: True, mode: "claim", claim_token, expires_at, lock}` -- env was
      unlocked; a short-TTL claim row (random token hash, caller as
      client) now occupies the lock slot so concurrent `env_select` fails.
      An *active* claim left by the *same* client is rotated/re-armed
      (and relabelled to the requesting operation) ONLY when the caller
      presents that claim's token via `claim_token`; without a matching
      `claim_token` an active same-client claim refuses with
      `env_locked` (R19: two concurrent same-identity callers must not
      both enter down/remove/rmtree on a silently rotated claim).
      Expired claims are purged at transaction start, so takeover after
      expiry needs no token.
    - `{ok: True, mode: "held", lock}` -- caller already holds a real lock
      and presented its token (atomic recheck under BEGIN IMMEDIATE).
    - `{ok: False, error: "env_locked"|"lock_token_required"|"invalid_lock_token", locked_by?}`
    """
    op = str(operation or "delete").strip().lower()
    if op == "stop":
        default_agent, default_purpose = STOP_CLAIM_AGENT, STOP_CLAIM_PURPOSE
    elif op == "delete":
        default_agent, default_purpose = DELETE_CLAIM_AGENT, DELETE_CLAIM_PURPOSE
    else:
        raise ValueError(f"unsupported claim operation {operation!r}")
    claim_agent = str(agent_name).strip() if agent_name and str(agent_name).strip() else default_agent
    claim_purpose = str(purpose).strip() if purpose and str(purpose).strip() else default_purpose
    now = time.time()
    conn = _connect(cfg)
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("DELETE FROM env_locks WHERE expires_at <= ?", (now,))
            row = conn.execute("SELECT * FROM env_locks WHERE env=?", (env,)).fetchone()
            if row is None:
                token = _generate_short_token()
                expires_at = now + DELETE_CLAIM_TTL
                conn.execute(
                    "INSERT INTO env_locks "
                    "(env, client_id, agent_name, purpose, lock_token_hash, acquired_at, expires_at, is_claim) "
                    "VALUES (?,?,?,?,?,?,?,1)",
                    (env, client_id, claim_agent, claim_purpose, hash_token(token), now, expires_at),
                )
                conn.execute("COMMIT")
                return {
                    "ok": True,
                    "mode": "claim",
                    "operation": op,
                    "env": env,
                    "claim_token": token,
                    "expires_at": expires_at,
                    "lock": {
                        "agent_name": claim_agent,
                        "purpose": claim_purpose,
                        "acquired_at": now,
                        "expires_at": expires_at,
                    },
                }
            view = public_lock(row)
            if str(row["client_id"]) != str(client_id):
                conn.execute("ROLLBACK")
                return {"ok": False, "error": "env_locked", "env": env, "locked_by": view}
            if _is_claim(row):
                # Same client re-arming its own claim (e.g. retry after a
                # failed purge/stop): rotate the claim token, extend the TTL
                # and relabel the row to the requesting operation. Either
                # claim flavour counts here -- re-arm eligibility is keyed on
                # the same client (checked just above), never on which
                # operation originally wrote the row.
                #
                # R19 hijack guard: re-arming requires presenting the
                # *current* claim's token (`claim_token`). An active claim
                # (survivors of the expiry purge at transaction start are
                # unexpired by construction) without a matching token
                # refuses as `env_locked` with the claim's own sanitized
                # view in `locked_by` -- two concurrent same-identity
                # callers (e.g. two `local-stdio` CLI deletes) must not
                # silently rotate each other's claim and both proceed.
                presented_claim = str(claim_token or "")
                if not presented_claim or not hmac.compare_digest(
                    str(row["lock_token_hash"]), hash_token(presented_claim)
                ):
                    conn.execute("ROLLBACK")
                    return {
                        "ok": False,
                        "error": "env_locked",
                        "env": env,
                        "locked_by": view,
                        "detail": "claim_active_same_client",
                        "hint": (
                            "Your client already holds an active stop/delete claim for this "
                            "environment (see locked_by). Retry with that claim's claim_token "
                            "from the previous response to re-arm it, release the claim via "
                            "env_unlock using the claim_token, wait for the claim to expire, "
                            f"or run `ghostdesk env unlock {env} --force` as host operator."
                        ),
                    }
                token = _generate_short_token()
                expires_at = now + DELETE_CLAIM_TTL
                conn.execute(
                    "UPDATE env_locks SET agent_name=?, purpose=?, lock_token_hash=?, expires_at=?, is_claim=1 WHERE env=?",
                    (claim_agent, claim_purpose, hash_token(token), expires_at, env),
                )
                conn.execute("COMMIT")
                renewed_view = dict(view or {})
                renewed_view["agent_name"] = claim_agent
                renewed_view["purpose"] = claim_purpose
                renewed_view["expires_at"] = expires_at
                return {
                    "ok": True,
                    "mode": "claim",
                    "operation": op,
                    "env": env,
                    "claim_token": token,
                    "expires_at": expires_at,
                    "lock": renewed_view,
                }
            if not lock_token:
                conn.execute("ROLLBACK")
                return {
                    "ok": False,
                    "error": "lock_token_required",
                    "env": env,
                    "locked_by": view,
                }
            if not hmac.compare_digest(str(row["lock_token_hash"]), hash_token(str(lock_token))):
                conn.execute("ROLLBACK")
                return {
                    "ok": False,
                    "error": "invalid_lock_token",
                    "env": env,
                    "locked_by": view,
                }
            conn.execute("COMMIT")
            return {"ok": True, "mode": "held", "operation": op, "env": env, "lock": view}
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()


def verify_delete_claim(
    cfg: GhostDeskConfig, env: str, client_id: str, claim_token: str
) -> dict[str, Any]:
    """Atomically re-verify a claim still belongs to `client_id`.

    Matching is client + claim-token hash only: `agent_name`/`purpose` are
    display fields and deliberately do not participate, so a stop-claim row
    verifies through this same helper exactly like a delete-claim row.
    """
    now = time.time()
    conn = _connect(cfg)
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("DELETE FROM env_locks WHERE env=? AND expires_at <= ?", (env, now))
            row = conn.execute("SELECT * FROM env_locks WHERE env=?", (env,)).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                return {"ok": False, "error": "env_not_locked", "env": env, "detail": "claim_missing_or_expired"}
            view = public_lock(row)
            if str(row["client_id"]) != str(client_id):
                conn.execute("ROLLBACK")
                return {"ok": False, "error": "env_locked", "env": env, "locked_by": view}
            if not claim_token or not hmac.compare_digest(
                str(row["lock_token_hash"]), hash_token(str(claim_token))
            ):
                conn.execute("ROLLBACK")
                return {"ok": False, "error": "invalid_lock_token", "env": env, "locked_by": view}
            conn.execute("COMMIT")
            return {"ok": True, "env": env, "lock": view}
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()


def clear_delete_claim(
    cfg: GhostDeskConfig, env: str, client_id: str, claim_token: str
) -> dict[str, Any]:
    """Atomically delete the claim row iff it still matches caller+token.

    Matching is client + claim-token hash only (`agent_name`/`purpose` are
    display fields), so stop-claim and delete-claim rows clear identically.
    Only placeholder claim rows (`is_claim=1`) may be cleared here: a real
    lock row (`is_claim=0`) is refused even with its own client+token, so a
    direct call can never delete a genuine lock through this claim path
    (real locks are released via `release`).
    """
    conn = _connect(cfg)
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute("SELECT * FROM env_locks WHERE env=?", (env,)).fetchone()
            if row is None:
                conn.execute("COMMIT")
                return {"ok": True, "env": env, "released": False, "was_locked": False}
            view = public_lock(row)
            if not _is_claim(row):
                conn.execute("ROLLBACK")
                return {"ok": False, "error": "env_locked", "env": env, "locked_by": view, "released": False}
            if str(row["client_id"]) != str(client_id) or not hmac.compare_digest(
                str(row["lock_token_hash"]), hash_token(str(claim_token or ""))
            ):
                conn.execute("ROLLBACK")
                return {"ok": False, "error": "env_locked", "env": env, "locked_by": view, "released": False}
            conn.execute("DELETE FROM env_locks WHERE env=? AND is_claim=1", (env,))
            conn.execute("COMMIT")
            return {"ok": True, "env": env, "released": True, "was_locked": True, "lock": view}
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()
