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
import secrets
import sqlite3
import time
from typing import Any

from .config import GhostDeskConfig

TOKEN_TTL = 3600
CODE_TTL = 600
REFRESH_TTL = 30 * 86400
UI_BOOTSTRAP_TTL = 600
UI_SESSION_TTL = 12 * 3600


def _db(cfg: GhostDeskConfig) -> sqlite3.Connection:
    cfg.state_dir.mkdir(parents=True, exist_ok=True)
    db_path = cfg.oauth_db_path
    is_new = not db_path.exists()
    conn = sqlite3.connect(db_path)
    if is_new:
        try:
            db_path.chmod(0o600)
        except OSError:
            pass
    conn.execute(
        """CREATE TABLE IF NOT EXISTS mcp_clients (
            client_id TEXT PRIMARY KEY,
            secret_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            env TEXT NOT NULL,
            label TEXT NOT NULL,
            enabled INTEGER NOT NULL,
            created REAL NOT NULL
        )"""
    )
    conn.execute(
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
    conn.execute(
        """CREATE TABLE IF NOT EXISTS mcp_refresh (
            token_hash TEXT PRIMARY KEY,
            client_id TEXT NOT NULL,
            env TEXT NOT NULL,
            expires_at REAL NOT NULL,
            revoked INTEGER NOT NULL
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS mcp_tokens (
            token_hash TEXT PRIMARY KEY,
            client_id TEXT NOT NULL,
            env TEXT NOT NULL,
            expires_at REAL NOT NULL,
            created REAL NOT NULL,
            revoked INTEGER NOT NULL
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS ui_tokens (
            token_hash TEXT PRIMARY KEY,
            env TEXT NOT NULL,
            expires_at REAL NOT NULL,
            used INTEGER NOT NULL,
            created REAL NOT NULL
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS ui_sessions (
            session_hash TEXT PRIMARY KEY,
            env TEXT NOT NULL,
            expires_at REAL NOT NULL,
            revoked INTEGER NOT NULL,
            created REAL NOT NULL
        )"""
    )
    return conn


def _salted_hash(secret: str, salt: str) -> str:
    return hashlib.sha256(f"{salt}:{secret}".encode("utf-8")).hexdigest()


def _sha256(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# MCP Client Management (Environment-Bound)
# ---------------------------------------------------------------------------


def create_client(cfg: GhostDeskConfig, env_name: str = "default", label: str = "") -> tuple[str, str]:
    """Issue a new `(client_id, plaintext_client_secret)` strictly bound to `env_name`."""
    cfg.ensure_env(env_name)
    client_id = f"{env_name}-{secrets.token_hex(4)}"
    secret = secrets.token_urlsafe(32)
    salt = secrets.token_hex(16)
    conn = _db(cfg)
    try:
        conn.execute(
            "INSERT INTO mcp_clients VALUES (?,?,?,?,?,?,?)",
            (client_id, _salted_hash(secret, salt), salt, env_name, label, 1, time.time()),
        )
        conn.commit()
    finally:
        conn.close()
    return client_id, secret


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
        return dict(row)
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
            "SELECT client_id, env, label, enabled, created FROM mcp_clients WHERE client_id=? AND enabled=1",
            (client_id,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def list_clients(cfg: GhostDeskConfig, env_name: str | None = None) -> list[dict[str, Any]]:
    conn = _db(cfg)
    conn.row_factory = sqlite3.Row
    try:
        if env_name:
            rows = conn.execute(
                "SELECT client_id, env, label, enabled, created FROM mcp_clients WHERE env=? ORDER BY created DESC",
                (env_name,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT client_id, env, label, enabled, created FROM mcp_clients ORDER BY created DESC"
            ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def revoke_client(cfg: GhostDeskConfig, client_id: str) -> bool:
    """Disable client and immediately revoke all derived access tokens, refresh tokens, and auth codes."""
    conn = _db(cfg)
    try:
        cur = conn.execute(
            "UPDATE mcp_clients SET enabled=0 WHERE client_id=?",
            (client_id,),
        )
        conn.execute("UPDATE mcp_tokens SET revoked=1 WHERE client_id=?", (client_id,))
        conn.execute("UPDATE mcp_refresh SET revoked=1 WHERE client_id=?", (client_id,))
        conn.execute("UPDATE oauth_codes SET used=1 WHERE client_id=?", (client_id,))
        conn.commit()
        return cur.rowcount > 0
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
            "INSERT OR IGNORE INTO mcp_clients VALUES (?,?,?,?,?,1,?)",
            (client_id, "", "", env_name, "local stdio", time.time()),
        )
        conn.commit()
        row = conn.execute(
            "SELECT client_id, env, label, enabled, created FROM mcp_clients WHERE client_id=?",
            (client_id,),
        ).fetchone()
        return dict(row) if row else {"client_id": client_id, "env": env_name}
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
    conn = _db(cfg)
    try:
        conn.execute(
            "INSERT INTO oauth_codes VALUES (?,?,?,?,?,?,?,0)",
            (
                _sha256(code),
                client["client_id"],
                client["env"],
                redirect_uri,
                challenge or "",
                method_norm,
                time.time() + CODE_TTL,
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
        row = conn.execute(
            "SELECT * FROM oauth_codes WHERE code_hash=?",
            (code_h,),
        ).fetchone()
        if not row or row["used"] or row["expires_at"] < time.time():
            return None
        if row["client_id"] != client_id or row["redirect_uri"] != redirect_uri:
            return None

        challenge = row["code_challenge"]
        if challenge:
            if not verifier:
                return None
            if row["challenge_method"] == "S256":
                digest = hashlib.sha256(verifier.encode("utf-8")).digest()
                computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
                if not hmac.compare_digest(computed, challenge):
                    return None
            elif row["challenge_method"] == "plain":
                if not hmac.compare_digest(verifier, challenge):
                    return None
            else:
                return None

        cur = conn.execute(
            "UPDATE oauth_codes SET used=1 WHERE code_hash=? AND used=0",
            (code_h,),
        )
        conn.commit()
        if cur.rowcount == 0:
            return None
        return {"client_id": row["client_id"], "env": row["env"]}
    finally:
        conn.close()


def issue_refresh(cfg: GhostDeskConfig, client_id: str, env: str) -> str:
    token = secrets.token_urlsafe(32)
    conn = _db(cfg)
    try:
        conn.execute(
            "INSERT INTO mcp_refresh VALUES (?,?,?,?,0)",
            (_sha256(token), client_id, env, time.time() + REFRESH_TTL),
        )
        conn.commit()
    finally:
        conn.close()
    return token


def rotate_refresh(cfg: GhostDeskConfig, token: str, client_id: str) -> dict[str, Any] | None:
    """Verify and rotate refresh token atomically; invalidates the old refresh token."""
    if not token or not client_id:
        return None
    tok_h = _sha256(token)
    conn = _db(cfg)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            """SELECT r.*, c.enabled AS client_enabled
               FROM mcp_refresh r
               LEFT JOIN mcp_clients c ON c.client_id = r.client_id
               WHERE r.token_hash=?""",
            (tok_h,),
        ).fetchone()
        if not row or row["revoked"] or not row["client_enabled"] or row["expires_at"] < time.time():
            return None
        if row["client_id"] != client_id:
            return None
        cur = conn.execute(
            "UPDATE mcp_refresh SET revoked=1 WHERE token_hash=? AND revoked=0",
            (tok_h,),
        )
        conn.commit()
        if cur.rowcount == 0:
            return None
        new_refresh = issue_refresh(cfg, client_id, row["env"])
        return {"client_id": client_id, "env": row["env"], "refresh_token": new_refresh}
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
    """Issue a one-time bootstrap token for `GET /ui?token=...`."""
    cfg.ensure_env(env_name)
    token = secrets.token_urlsafe(32)
    now = time.time()
    conn = _db(cfg)
    try:
        conn.execute(
            "INSERT INTO ui_tokens VALUES (?,?,?,0,?)",
            (_sha256(token), env_name, now + ttl, now),
        )
        conn.commit()
    finally:
        conn.close()
    return token


def consume_ui_bootstrap_token(cfg: GhostDeskConfig, token: str) -> str | None:
    """Consume a one-time UI bootstrap token and return bound `env` name if valid."""
    if not token:
        return None
    tok_h = _sha256(token)
    conn = _db(cfg)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            "SELECT * FROM ui_tokens WHERE token_hash=?",
            (tok_h,),
        ).fetchone()
        if not row or row["used"] or row["expires_at"] < time.time():
            return None
        cur = conn.execute(
            "UPDATE ui_tokens SET used=1 WHERE token_hash=? AND used=0",
            (tok_h,),
        )
        conn.commit()
        if cur.rowcount == 0:
            return None
        return str(row["env"])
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
