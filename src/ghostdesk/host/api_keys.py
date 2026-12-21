"""Ed25519 request-signing API keys for GhostDesk's HTTPS API.

Modeled on `gemini-task-local-agent/src/gemini_task_agent/keys.py` +
`bridge/app.py`, extended for the GhostDesk HTTPS API:

- Keypair: Ed25519 (`cryptography.hazmat.primitives.asymmetric.ed25519`).
  The private key lives ONLY in the operator's home as an unencrypted
  PKCS#8 PEM (0600), never in `state_dir`. The public key is stored as
  standard base64 of the raw 32 bytes, so the gateway can verify without
  a PEM parser.
- Registry: `<state_dir>/api_keys.json` holds public keys only (atomic
  temp + `os.replace`, mode 0644). Every lookup re-reads the file so an
  `api-key revoke` on the host takes effect in the running gateway
  without a restart.
- Wire protocol: `X-Client-Id` / `X-Timestamp` / `X-Nonce` / `X-Sig`
  headers over a 6-line canonical string
  `METHOD \\n PATH \\n QUERY \\n TIMESTAMP \\n NONCE \\n BODY_HASH`.
- Replay protection: `<state_dir>/api_nonces.db` (`nonces(nonce, ts)`),
  `MAX_SKEW = 300` seconds.
- Audit: append-only JSON lines in `<state_dir>/api_audit.jsonl`.

The canonical-string + signing helpers (`canonical`, `sign_headers`) are
shared with `ghostdesk.api_client.GhostDeskClient`, so client and server
can never drift apart.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
import re
import secrets
import sqlite3
import tempfile
import threading
import time
from typing import Any, Iterable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

#: Allowed absolute clock skew between `X-Timestamp` and server time.
MAX_SKEW = 300
#: Header carrying the caller's key id.
HEADER_CLIENT_ID = "X-Client-Id"
#: Header carrying the Unix epoch seconds (`str(int(time.time()))`).
HEADER_TIMESTAMP = "X-Timestamp"
#: Header carrying the 32-hex-char single-use nonce.
HEADER_NONCE = "X-Nonce"
#: Header carrying the standard-base64 64-byte Ed25519 signature.
HEADER_SIG = "X-Sig"
#: Optional streaming-body hash header (`<64 hex>` or `UNSIGNED-PAYLOAD`).
HEADER_CONTENT_SHA256 = "X-Content-SHA256"

UNSIGNED_PAYLOAD = "UNSIGNED-PAYLOAD"
ALL_ENVS = "*"
DEFAULT_KEY_PREFIX = "gd"
#: Registry file name under `state_dir`.
KEYS_FILE_NAME = "api_keys.json"
#: Replay-protection DB file name under `state_dir`.
NONCE_DB_NAME = "api_nonces.db"
#: Audit log file name under `state_dir`.
AUDIT_FILE_NAME = "api_audit.jsonl"

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_PREFIX_SAFE_RE = re.compile(r"[^A-Za-z0-9]+")
_INIT_LOCK = threading.Lock()
_NONCE_SCHEMA_READY: set[str] = set()


# ----------------------------------------------------------------------
# Small encoding helpers
# ----------------------------------------------------------------------


def b64e(data: bytes) -> str:
    """Standard base64 encode (bytes -> str)."""
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    """Standard base64 decode (str -> bytes)."""
    return base64.b64decode(str(text or ""))


def sha256_hex(data: bytes) -> str:
    """Lowercase hex SHA-256 of `data`."""
    return hashlib.sha256(data).hexdigest()


# ----------------------------------------------------------------------
# Keypairs
# ----------------------------------------------------------------------


def generate_keypair() -> tuple[Ed25519PrivateKey, str]:
    """Generate an Ed25519 keypair, returning `(private_key, public_key_b64)`."""
    priv = Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv, b64e(pub_raw)


def private_pem(priv: Ed25519PrivateKey) -> bytes:
    """Unencrypted PKCS#8 PEM encoding of `priv`."""
    return priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def load_private(path: Path | str) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from a PEM file."""
    key = serialization.load_pem_private_key(Path(path).expanduser().read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"Not an Ed25519 private key: {path}")
    return key


def write_private(path: Path | str, priv: Ed25519PrivateKey) -> Path:
    """Write `priv` as a 0600 unencrypted PKCS#8 PEM, creating parent dirs."""
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    # Create with 0600 from the first byte: no window where the secret sits
    # on disk under the umask default before a post-write chmod.
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as fp:
            try:
                os.fchmod(fp.fileno(), 0o600)
            except OSError:  # pragma: no cover - exotic filesystem
                pass
            fp.write(private_pem(priv))
            fp.flush()
            os.fsync(fp.fileno())
    finally:
        try:
            target.chmod(0o600)
        except OSError:  # pragma: no cover - exotic filesystem
            pass
    return target


def load_public(pub_b64: str) -> Ed25519PublicKey:
    """Build an Ed25519 public key object from standard-base64 raw bytes."""
    return Ed25519PublicKey.from_public_bytes(b64d(pub_b64))


def public_raw_b64(priv_or_pub: Ed25519PrivateKey | Ed25519PublicKey) -> str:
    """Standard-base64 raw 32 bytes of a private or public key object."""
    pub = priv_or_pub.public_key() if isinstance(priv_or_pub, Ed25519PrivateKey) else priv_or_pub
    return b64e(
        pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    )


def _sanitize_prefix(raw: str) -> str:
    """`label` -> a safe lowercase key-id prefix (`gd` when nothing survives)."""
    cleaned = _PREFIX_SAFE_RE.sub("-", str(raw or "").strip().lower()).strip("-")
    return cleaned[:32] or DEFAULT_KEY_PREFIX


def make_key_id(public_key_b64: str, label: str = "", ts: float | None = None) -> str:
    """`<prefix>-<YYYYMMDD UTC>-<sha256(raw_pub)[:8]>`."""
    epoch = time.time() if ts is None else float(ts)
    stamp = datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y%m%d")
    fingerprint = sha256_hex(b64d(public_key_b64))[:8]
    return f"{_sanitize_prefix(label)}-{stamp}-{fingerprint}"


def default_private_key_path(key_id: str, keys_dir: Path | str | None = None) -> Path:
    """`~/.config/ghostdesk/keys/<key_id>.pem` (override dir with `keys_dir`)."""
    base = (
        Path(keys_dir).expanduser()
        if keys_dir is not None
        else Path("~/.config/ghostdesk/keys").expanduser()
    )
    return base / f"{key_id}.pem"


# ----------------------------------------------------------------------
# Registry records
# ----------------------------------------------------------------------


@dataclass
class ApiKeyRecord:
    """One registered public API key (public material only, never a secret)."""

    id: str
    public_key: str
    enabled: bool = True
    allowed_envs: list[str] = field(default_factory=lambda: [ALL_ENVS])
    label: str = ""
    created_at: str = ""

    def __post_init__(self) -> None:
        self.id = str(self.id or "").strip()
        self.public_key = str(self.public_key or "").strip()
        self.enabled = bool(self.enabled)
        envs = [str(e).strip() for e in (self.allowed_envs or []) if str(e).strip()]
        self.allowed_envs = envs or [ALL_ENVS]
        self.label = str(self.label or "").strip()
        self.created_at = str(self.created_at or "").strip() or _utc_now_iso()

    def to_dict(self) -> dict[str, Any]:
        """Public JSON representation (exactly the on-disk record fields)."""
        data = asdict(self)
        data["allowed_envs"] = list(self.allowed_envs)
        return data

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "ApiKeyRecord":
        """Build a record from a persisted JSON object, tolerating junk fields."""
        enabled_raw = raw.get("enabled", True)
        if isinstance(enabled_raw, str):
            enabled = enabled_raw.strip().lower() in ("1", "true", "yes", "on")
        else:
            enabled = bool(enabled_raw)
        envs_raw = raw.get("allowed_envs") or []
        if isinstance(envs_raw, str):
            envs = [p.strip() for p in envs_raw.split(",") if p.strip()]
        elif isinstance(envs_raw, (list, tuple, set)):
            envs = [str(p).strip() for p in envs_raw if str(p).strip()]
        else:
            envs = []
        return cls(
            id=str(raw.get("id") or ""),
            public_key=str(raw.get("public_key") or ""),
            enabled=enabled,
            allowed_envs=envs,
            label=str(raw.get("label") or ""),
            created_at=str(raw.get("created_at") or ""),
        )


def _utc_now_iso() -> str:
    """ISO-8601 UTC timestamp with a `Z` suffix, second resolution."""
    return datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def key_can_access_env(record: ApiKeyRecord, env_name: str) -> bool:
    """True when the key may operate on `env_name` (`"*"` = every env)."""
    allowed = list(record.allowed_envs or [])
    if ALL_ENVS in allowed:
        return True
    return str(env_name or "") in allowed


# ----------------------------------------------------------------------
# Registry store
# ----------------------------------------------------------------------


class ApiKeyStore:
    """`<state_dir>/api_keys.json` registry of public Ed25519 keys.

    The file is read on every lookup (`get_active_key`, `list_keys`) so a
    key revoked/rotated from the host CLI takes effect in a running
    gateway immediately.
    """

    def __init__(self, state_dir: Path | str) -> None:
        self._state_dir = Path(state_dir).expanduser()
        self.path = self._state_dir / KEYS_FILE_NAME
        self._lock = threading.RLock()

    # -- persistence ---------------------------------------------------

    def _read_raw(self) -> list[dict[str, Any]]:
        try:
            text = self.path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return []
        if not text.strip():
            return []
        try:
            data = json.loads(text)
        except (TypeError, ValueError):
            return []
        if isinstance(data, dict):
            # Tolerate `{"keys": [...]}` as well as a bare list.
            data = data.get("keys") or []
        if not isinstance(data, list):
            return []
        return [item for item in data if isinstance(item, dict)]

    def _write_raw(self, records: Iterable[ApiKeyRecord]) -> Path:
        payload = [r.to_dict() for r in records]
        content = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.path.parent), prefix=f".{self.path.name}.", suffix=".tmp"
        )
        tmp_path = Path(tmp_name)
        try:
            try:
                os.fchmod(fd, 0o644)
            except OSError:  # pragma: no cover - exotic filesystem
                pass
            with os.fdopen(fd, "w", encoding="utf-8") as fp:
                fp.write(content)
                fp.flush()
                os.fsync(fp.fileno())
            os.replace(tmp_path, self.path)
        except BaseException:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:  # pragma: no cover
                pass
            raise
        try:
            self.path.chmod(0o644)
        except OSError:  # pragma: no cover - exotic filesystem
            pass
        try:
            dir_fd = os.open(str(self.path.parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:  # pragma: no cover
            pass
        return self.path

    def _load(self) -> list[ApiKeyRecord]:
        records: list[ApiKeyRecord] = []
        for item in self._read_raw():
            try:
                record = ApiKeyRecord.from_dict(item)
            except (TypeError, ValueError):  # pragma: no cover - defensive
                continue
            if record.id and record.public_key:
                records.append(record)
        return records

    # -- queries -------------------------------------------------------

    def list_keys(self) -> list[ApiKeyRecord]:
        """Every registered key (enabled and revoked), fresh from disk."""
        with self._lock:
            return self._load()

    def get_key(self, key_id: str) -> ApiKeyRecord | None:
        """Any registered key by id, enabled or not."""
        target = str(key_id or "").strip()
        if not target:
            return None
        with self._lock:
            for record in self._load():
                if record.id == target:
                    return record
        return None

    def get_active_key(self, key_id: str) -> ApiKeyRecord | None:
        """The key only when it exists AND is enabled."""
        record = self.get_key(key_id)
        if record is None or not record.enabled:
            return None
        return record

    # -- mutations -----------------------------------------------------

    def add_key(
        self,
        key_id: str,
        public_key: str,
        *,
        allowed_envs: Iterable[str] | None = None,
        label: str = "",
        enabled: bool = True,
    ) -> ApiKeyRecord:
        """Insert (or replace by id) a key record and persist it."""
        record = ApiKeyRecord(
            id=str(key_id or "").strip(),
            public_key=str(public_key or "").strip(),
            enabled=enabled,
            allowed_envs=[str(e).strip() for e in (allowed_envs or [ALL_ENVS]) if str(e).strip()],
            label=label,
        )
        if not record.id:
            raise ValueError("key_id is required")
        if not record.public_key:
            raise ValueError("public_key is required")
        with self._lock:
            records = [r for r in self._load() if r.id != record.id]
            records.append(record)
            self._write_raw(records)
        return record

    def revoke_key(self, key_id: str) -> bool:
        """Disable a key in place (keeps the record for audit). False if unknown."""
        target = str(key_id or "").strip()
        with self._lock:
            records = self._load()
            changed = False
            for record in records:
                if record.id == target:
                    record.enabled = False
                    changed = True
                    break
            if not changed:
                return False
            self._write_raw(records)
        return True

    def rotate_key(
        self,
        key_id: str,
    ) -> tuple[ApiKeyRecord, Ed25519PrivateKey]:
        """Disable `key_id` and register a fresh key with its envs/label.

        Returns `(new_record, private_key)`; the caller must persist the
        private key PEM itself (`api_keys.write_private`) so the material
        is never silently unrecoverable.
        """
        old = self.get_key(key_id)
        if old is None:
            raise KeyError(f"unknown key id: {key_id}")
        priv, pub_b64 = generate_keypair()
        new_id = make_key_id(pub_b64, old.label)
        new_record = self.add_key(
            new_id,
            pub_b64,
            allowed_envs=list(old.allowed_envs),
            label=old.label,
            enabled=True,
        )
        self.revoke_key(old.id)
        return new_record, priv


# ----------------------------------------------------------------------
# Canonical string + signing (shared with the client SDK)
# ----------------------------------------------------------------------


def canonical(
    method: str,
    path: str,
    query: str,
    timestamp: str,
    nonce: str,
    body_hash: str,
) -> bytes:
    """6-line canonical string: METHOD/PATH/QUERY/TIMESTAMP/NONCE/BODY_HASH.

    `bytes` inputs (e.g. `httpx.URL.query`) are decoded as UTF-8 first, so
    callers never accidentally sign a `b'...'` repr.
    """

    def _s(value: Any) -> str:
        return value.decode("utf-8") if isinstance(value, bytes) else str(value or "")

    return (
        f"{_s(method).upper()}\n{_s(path)}\n{_s(query)}\n{_s(timestamp)}\n"
        f"{_s(nonce)}\n{_s(body_hash)}"
    ).encode("utf-8")


def sign_headers(
    priv: Ed25519PrivateKey,
    key_id: str,
    method: str,
    path: str,
    query: str = "",
    body: bytes = b"",
    *,
    timestamp: str | None = None,
    nonce: str | None = None,
    content_sha256: str | None = None,
) -> dict[str, str]:
    """Build the signed auth headers for one request.

    `content_sha256` may be a lowercase 64-hex digest or
    `"UNSIGNED-PAYLOAD"`; when omitted the body bytes are hashed.
    """
    ts = str(int(time.time())) if timestamp is None else str(timestamp)
    nce = secrets.token_hex(16) if nonce is None else str(nonce)
    body_hash = str(content_sha256) if content_sha256 else sha256_hex(body)
    sig = priv.sign(canonical(method, path, query, ts, nce, body_hash))
    headers = {
        HEADER_CLIENT_ID: key_id,
        HEADER_TIMESTAMP: ts,
        HEADER_NONCE: nce,
        HEADER_SIG: b64e(sig),
    }
    if content_sha256:
        headers[HEADER_CONTENT_SHA256] = body_hash
    return headers


# ----------------------------------------------------------------------
# Replay protection
# ----------------------------------------------------------------------


class NonceStore:
    """SQLite single-use nonce table (`<state_dir>/api_nonces.db`)."""

    def __init__(self, state_dir: Path | str) -> None:
        self._state_dir = Path(state_dir).expanduser()
        self.path = self._state_dir / NONCE_DB_NAME

    def _connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        is_new = not self.path.exists()
        conn = sqlite3.connect(self.path, timeout=15.0, isolation_level=None)
        if is_new:
            try:
                self.path.chmod(0o600)
            except OSError:  # pragma: no cover - exotic filesystem
                pass
        conn.execute("PRAGMA busy_timeout=15000")
        key = str(self.path.resolve())
        if key not in _NONCE_SCHEMA_READY:
            with _INIT_LOCK:
                if key not in _NONCE_SCHEMA_READY:
                    try:
                        conn.execute(
                            "CREATE TABLE IF NOT EXISTS nonces "
                            "(nonce TEXT PRIMARY KEY, ts INTEGER)"
                        )
                    except BaseException:
                        conn.close()
                        raise
                    _NONCE_SCHEMA_READY.add(key)
        return conn

    def check_and_insert(self, nonce: str, ts: int) -> bool:
        """Insert `nonce`; False when it was already seen (a replay).

        Also garbage-collects entries older than `MAX_SKEW * 2`.
        """
        conn = self._connect()
        try:
            conn.execute(
                "DELETE FROM nonces WHERE ts < ?", (int(time.time()) - MAX_SKEW * 2,)
            )
            conn.execute("INSERT INTO nonces (nonce, ts) VALUES (?, ?)", (nonce, int(ts)))
            return True
        except sqlite3.IntegrityError:
            return False
        finally:
            conn.close()


# ----------------------------------------------------------------------
# Audit log
# ----------------------------------------------------------------------


def audit_log_path(state_dir: Path | str) -> Path:
    return Path(state_dir).expanduser() / AUDIT_FILE_NAME


def write_audit_event(
    state_dir: Path | str,
    *,
    method: str,
    path: str,
    query: str = "",
    client: str = "",
    ok: bool = False,
    reason: str = "",
    body_bytes: int = 0,
) -> None:
    """Append one JSON line to `<state_dir>/api_audit.jsonl` (best effort)."""
    record = {
        "ts": time.time(),
        "method": str(method or "").upper(),
        "path": str(path or ""),
        "query": str(query or ""),
        "client": str(client or ""),
        "ok": bool(ok),
        "reason": str(reason or ""),
        "bytes": int(body_bytes),
    }
    target = audit_log_path(state_dir)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError:  # pragma: no cover - audit must never break a request
        pass


# ----------------------------------------------------------------------
# Request verification
# ----------------------------------------------------------------------


@dataclass
class EdAuthResult:
    """Outcome of `verify_ed25519_request`."""

    ok: bool
    key: ApiKeyRecord | None = None
    reason: str = ""
    #: Set when the caller supplied a real (non-`UNSIGNED-PAYLOAD`) content
    #: digest: the streaming body hash the caller must match byte-for-byte.
    expected_content_sha256: str | None = None


def has_ed25519_headers(request: Any) -> bool:
    """True when the request carries ANY of the four signing headers."""
    headers = getattr(request, "headers", None)
    if headers is None:
        return False
    for name in (HEADER_CLIENT_ID, HEADER_SIG, HEADER_TIMESTAMP, HEADER_NONCE):
        try:
            if headers.get(name):
                return True
        except (AttributeError, TypeError):  # pragma: no cover - odd mapping
            continue
    return False


def _resolve_body_hash(
    header_value: str | None, body_bytes: bytes, allow_streaming_hash: bool
) -> tuple[str | None, str | None, str]:
    """Return `(body_hash, expected_content_sha256, error_reason)`."""
    value = str(header_value or "").strip()
    if not value or not allow_streaming_hash:
        return sha256_hex(body_bytes), None, ""
    if value == UNSIGNED_PAYLOAD:
        return UNSIGNED_PAYLOAD, None, ""
    if _HEX64_RE.fullmatch(value):
        return value, value, ""
    return None, None, "bad content sha256"


def verify_ed25519_request(
    request: Any,
    state_dir: Path | str,
    body_bytes: bytes = b"",
    *,
    allow_streaming_hash: bool = False,
) -> EdAuthResult:
    """Verify a signed request (headers -> key -> skew -> sig -> nonce -> audit)."""
    headers = getattr(request, "headers", None)
    method = str(getattr(request, "method", "") or "")
    url = getattr(request, "url", None)
    path = str(getattr(url, "path", "") or "")

    def _text(value: Any) -> str:
        """Bytes (httpx `URL.query`) -> str; never `str(b'...')`."""
        if isinstance(value, bytes):
            return value.decode("utf-8", "replace")
        return str(value or "")

    # Starlette exposes `query` as str, httpx.URL as bytes: normalise both to
    # the raw query text the caller actually signed.
    query = _text(getattr(url, "query", "") or "")
    body_len = len(body_bytes) if body_bytes else 0

    def _deny(reason: str, client: str = "", key: ApiKeyRecord | None = None) -> EdAuthResult:
        write_audit_event(
            state_dir,
            method=method,
            path=path,
            query=query,
            client=client,
            ok=False,
            reason=reason,
            body_bytes=body_len,
        )
        return EdAuthResult(ok=False, key=key, reason=reason, expected_content_sha256=None)

    if headers is None:
        return _deny("missing headers")

    client_id = str(headers.get(HEADER_CLIENT_ID) or "").strip()
    ts_raw = str(headers.get(HEADER_TIMESTAMP) or "").strip()
    nonce = str(headers.get(HEADER_NONCE) or "").strip()
    sig_b64 = str(headers.get(HEADER_SIG) or "").strip()
    if not (client_id and ts_raw and nonce and sig_b64):
        return _deny("missing headers", client=client_id)

    key = ApiKeyStore(state_dir).get_active_key(client_id)
    if key is None:
        return _deny("unknown key", client=client_id)

    try:
        ts = int(ts_raw)
    except (TypeError, ValueError):
        return _deny("bad timestamp", client=client_id, key=key)
    if abs(time.time() - ts) > MAX_SKEW:
        return _deny("timestamp out of window", client=client_id, key=key)

    body_hash, expected_content_sha256, hash_err = _resolve_body_hash(
        headers.get(HEADER_CONTENT_SHA256), body_bytes, allow_streaming_hash
    )
    if hash_err:
        return _deny(hash_err, client=client_id, key=key)

    message = canonical(method, path, query, ts_raw, nonce, str(body_hash))
    try:
        load_public(key.public_key).verify(b64d(sig_b64), message)
    except (InvalidSignature, ValueError, TypeError):
        return _deny("bad signature", client=client_id, key=key)

    if not NonceStore(state_dir).check_and_insert(nonce, ts):
        return _deny("replayed nonce", client=client_id, key=key)

    write_audit_event(
        state_dir,
        method=method,
        path=path,
        query=query,
        client=client_id,
        ok=True,
        reason="",
        body_bytes=body_len,
    )
    return EdAuthResult(
        ok=True,
        key=key,
        reason="",
        expected_content_sha256=expected_content_sha256,
    )


__all__ = [
    "ALL_ENVS",
    "AUDIT_FILE_NAME",
    "ApiKeyRecord",
    "ApiKeyStore",
    "DEFAULT_KEY_PREFIX",
    "EdAuthResult",
    "HEADER_CLIENT_ID",
    "HEADER_CONTENT_SHA256",
    "HEADER_NONCE",
    "HEADER_SIG",
    "HEADER_TIMESTAMP",
    "KEYS_FILE_NAME",
    "MAX_SKEW",
    "NONCE_DB_NAME",
    "NonceStore",
    "UNSIGNED_PAYLOAD",
    "audit_log_path",
    "b64d",
    "b64e",
    "canonical",
    "default_private_key_path",
    "generate_keypair",
    "has_ed25519_headers",
    "key_can_access_env",
    "load_private",
    "load_public",
    "make_key_id",
    "private_pem",
    "public_raw_b64",
    "sha256_hex",
    "sign_headers",
    "verify_ed25519_request",
    "write_audit_event",
    "write_private",
]
