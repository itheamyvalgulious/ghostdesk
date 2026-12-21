"""Unit tests for the Ed25519 HTTPS API keys, SDK and TLS config wiring.

Covers `ghostdesk.host.api_keys` (keypairs, registry, canonical string,
replay/audit), `ghostdesk.api_client.GhostDeskClient`, the `ghostdesk
api-key` CLI group, and the `gateway_ssl_*` config fields.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import time

import httpx
import pytest
from starlette.requests import Request

from ghostdesk.host import api_keys
from ghostdesk.host.api_keys import (
    ALL_ENVS,
    MAX_SKEW,
    UNSIGNED_PAYLOAD,
    ApiKeyStore,
    NonceStore,
    canonical,
    generate_keypair,
    has_ed25519_headers,
    key_can_access_env,
    load_private,
    make_key_id,
    sign_headers,
    verify_ed25519_request,
    write_private,
)
from ghostdesk.host.cli import build_parser, main as cli_main
from ghostdesk.host.config import GhostDeskConfig, load_config

STATE_DIR_NAME = "state"


# ----------------------------------------------------------------------
# Fixtures / helpers
# ----------------------------------------------------------------------


@pytest.fixture()
def state_dir(tmp_path: Path) -> Path:
    target = tmp_path / STATE_DIR_NAME
    target.mkdir(parents=True, exist_ok=True)
    return target


@pytest.fixture()
def keypair(tmp_path: Path, state_dir: Path) -> tuple[str, Path]:
    """A registered key: `(key_id, private_pem_path)`."""
    priv, pub_b64 = generate_keypair()
    key_id = make_key_id(pub_b64, "test")
    pem = write_private(tmp_path / "keys" / f"{key_id}.pem", priv)
    ApiKeyStore(state_dir).add_key(key_id, pub_b64, label="test")
    return key_id, pem


def make_request(
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    query: str = "",
) -> Request:
    """Minimal Starlette request carrying real lowercase header bytes."""
    raw_headers = [
        (str(k).lower().encode("latin-1"), str(v).encode("latin-1"))
        for k, v in (headers or {}).items()
    ]
    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": query.encode(),
        "root_path": "",
        "headers": raw_headers,
        "server": ("127.0.0.1", 18080),
        "client": ("127.0.0.1", 5555),
    }
    return Request(scope)


def signed_request(
    key_id: str,
    pem: Path,
    method: str,
    path: str,
    *,
    query: str = "",
    body: bytes = b"",
    timestamp: str | None = None,
    nonce: str | None = None,
    content_sha256: str | None = None,
    extra_headers: dict[str, str] | None = None,
) -> Request:
    headers = sign_headers(
        load_private(pem),
        key_id,
        method,
        path,
        query,
        body,
        timestamp=timestamp,
        nonce=nonce,
        content_sha256=content_sha256,
    )
    headers.update(extra_headers or {})
    return make_request(method, path, headers, query=query)


# ----------------------------------------------------------------------
# Keypairs & key ids
# ----------------------------------------------------------------------


def test_keypair_pem_roundtrip_and_mode(tmp_path: Path) -> None:
    priv, pub_b64 = generate_keypair()
    assert len(api_keys.b64d(pub_b64)) == 32
    assert api_keys.public_raw_b64(priv) == pub_b64

    pem_path = write_private(tmp_path / "nested" / "k.pem", priv)
    assert pem_path.read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----")
    assert oct(pem_path.stat().st_mode & 0o777) == oct(0o600)
    assert load_private(pem_path).public_key().public_bytes_raw() == api_keys.b64d(pub_b64)


def test_write_private_tightens_existing_wide_file(tmp_path: Path) -> None:
    priv, _ = generate_keypair()
    target = tmp_path / "wide.pem"
    target.write_bytes(b"stale")
    target.chmod(0o644)
    write_private(target, priv)
    assert oct(target.stat().st_mode & 0o777) == oct(0o600)
    assert load_private(target).public_key().public_bytes_raw() == priv.public_key().public_bytes_raw()


def test_key_id_format_and_prefix_sanitizing() -> None:
    _, pub_b64 = generate_keypair()
    fingerprint = hashlib.sha256(api_keys.b64d(pub_b64)).hexdigest()[:8]
    for label in ("laptop", "", "  ", "My Laptop #1", "!!!"):
        key_id = make_key_id(pub_b64, label, ts=1767225600)  # 2026-01-01 UTC
        prefix, stamp, fp = key_id.rsplit("-", 2)
        assert stamp == "20260101"
        assert fp == fingerprint
        assert prefix == api_keys._sanitize_prefix(label)
        assert prefix and " " not in prefix and prefix.lower() == prefix
    assert make_key_id(pub_b64, "").startswith("gd-")
    assert make_key_id(pub_b64, "My Laptop #1").startswith("my-laptop-1-")


def test_default_private_key_path_uses_config_dir() -> None:
    path = api_keys.default_private_key_path("gd-20260101-deadbeef")
    assert path == Path("~/.config/ghostdesk/keys").expanduser() / "gd-20260101-deadbeef.pem"
    override = api_keys.default_private_key_path("k", "/tmp/keysdir")
    assert override == Path("/tmp/keysdir/k.pem")


# ----------------------------------------------------------------------
# Registry: CRUD / revoke / rotate / live reload
# ----------------------------------------------------------------------


def test_store_crud_and_permissions(state_dir: Path) -> None:
    store = ApiKeyStore(state_dir)
    assert store.list_keys() == []
    assert store.get_active_key("nope") is None

    _, pub_b64 = generate_keypair()
    key_id = make_key_id(pub_b64, "laptop")
    record = store.add_key(key_id, pub_b64, allowed_envs=["e1", "e2"], label="laptop")

    assert record.id == key_id and record.enabled is True
    assert record.allowed_envs == ["e1", "e2"]
    assert record.created_at.endswith("Z") and "T" in record.created_at

    on_disk = json.loads(store.path.read_text())
    assert on_disk == [record.to_dict()]
    assert oct(store.path.stat().st_mode & 0o777) == oct(0o644)
    assert "private" not in store.path.read_text().lower()

    assert store.get_key(key_id) is not None
    assert store.get_active_key(key_id) == record
    assert [r.id for r in store.list_keys()] == [key_id]


def test_store_default_allowed_envs_is_wildcard(state_dir: Path) -> None:
    store = ApiKeyStore(state_dir)
    _, pub_b64 = generate_keypair()
    record = store.add_key(make_key_id(pub_b64), pub_b64)
    assert record.allowed_envs == [ALL_ENVS]
    assert key_can_access_env(record, "desktop10") is True


def test_key_can_access_env_allowlist(state_dir: Path) -> None:
    store = ApiKeyStore(state_dir)
    _, pub_b64 = generate_keypair()
    record = store.add_key(make_key_id(pub_b64), pub_b64, allowed_envs=["a", "b"])
    assert key_can_access_env(record, "a") is True
    assert key_can_access_env(record, "b") is True
    assert key_can_access_env(record, "c") is False
    assert key_can_access_env(record, "") is False


def test_store_revoke_disables_but_keeps_record(state_dir: Path) -> None:
    store = ApiKeyStore(state_dir)
    priv, pub_b64 = generate_keypair()
    key_id = make_key_id(pub_b64)
    store.add_key(key_id, pub_b64)

    assert store.revoke_key(key_id) is True
    assert store.get_active_key(key_id) is None
    kept = store.get_key(key_id)
    assert kept is not None and kept.enabled is False
    assert store.revoke_key(key_id) is True  # idempotent
    assert store.revoke_key("missing") is False


def test_store_rotate_carries_envs_and_label(state_dir: Path) -> None:
    store = ApiKeyStore(state_dir)
    _, pub_b64 = generate_keypair()
    old_id = make_key_id(pub_b64, "laptop")
    store.add_key(old_id, pub_b64, allowed_envs=["e1"], label="laptop")

    new_record, new_priv = store.rotate_key(old_id)

    assert new_record.id != old_id
    assert new_record.enabled is True
    assert new_record.allowed_envs == ["e1"]
    assert new_record.label == "laptop"
    assert api_keys.public_raw_b64(new_priv) == new_record.public_key
    assert store.get_active_key(old_id) is None
    assert store.get_active_key(new_record.id) is not None
    with pytest.raises(KeyError):
        store.rotate_key("missing-key")


def test_store_reloads_from_disk_on_every_lookup(state_dir: Path) -> None:
    live = ApiKeyStore(state_dir)
    _, pub_b64 = generate_keypair()
    key_id = make_key_id(pub_b64)
    live.add_key(key_id, pub_b64)
    assert live.get_active_key(key_id) is not None

    # A second "process" (the host CLI) revokes the key.
    assert ApiKeyStore(state_dir).revoke_key(key_id) is True
    assert live.get_active_key(key_id) is None  # no restart needed

    # ... and a freshly added key is visible too.
    _, pub2 = generate_keypair()
    new_id = make_key_id(pub2)
    ApiKeyStore(state_dir).add_key(new_id, pub2)
    assert live.get_active_key(new_id) is not None
    assert {r.id for r in live.list_keys()} == {key_id, new_id}


def test_store_tolerates_corrupt_registry(state_dir: Path) -> None:
    store = ApiKeyStore(state_dir)
    store.path.parent.mkdir(parents=True, exist_ok=True)
    store.path.write_text("{not json", encoding="utf-8")
    assert store.list_keys() == []
    assert store.get_active_key("x") is None


# ----------------------------------------------------------------------
# Canonical string + signature verification
# ----------------------------------------------------------------------


def test_canonical_six_lines_with_and_without_query() -> None:
    no_query = canonical("get", "/api/v1/tools", "", "1700000000", "a" * 32, "0" * 64)
    assert no_query == (
        b"GET\n/api/v1/tools\n\n1700000000\n" + b"a" * 32 + b"\n" + b"0" * 64
    )
    assert no_query.count(b"\n") == 5

    with_query = canonical(
        "POST", "/api/v1/envs/e1/files/uploads/a.txt", "x=1&y=2", "1700000000",
        "b" * 32, "1" * 64,
    )
    assert with_query.split(b"\n")[2] == b"x=1&y=2"
    # bytes query (httpx.URL.query) decodes instead of rendering b'...'
    assert canonical("GET", "/p", b"x=1", "1", "n", "h").split(b"\n")[2] == b"x=1"


def test_verify_accepts_valid_signature(state_dir: Path, keypair) -> None:
    key_id, pem = keypair
    request = signed_request(key_id, pem, "GET", "/api/v1/tools")
    result = verify_ed25519_request(request, state_dir)
    assert result.ok is True
    assert result.reason == ""
    assert result.key is not None and result.key.id == key_id
    assert result.expected_content_sha256 is None


def test_verify_accepts_query_string_signature(state_dir: Path, keypair) -> None:
    key_id, pem = keypair
    request = signed_request(key_id, pem, "GET", "/api/v1/envs", query="limit=5&q=x")
    assert verify_ed25519_request(request, state_dir).ok is True


def test_verify_rejects_tampered_query(state_dir: Path, keypair) -> None:
    key_id, pem = keypair
    plain = signed_request(key_id, pem, "GET", "/api/v1/envs", query="limit=5")
    tampered = make_request(
        "GET", "/api/v1/envs", dict(plain.headers), query="limit=6"
    )
    result = verify_ed25519_request(tampered, state_dir)
    assert result.ok is False and result.reason == "bad signature"
    assert verify_ed25519_request(plain, state_dir).ok is True


def test_verify_rejects_tampered_path(state_dir: Path, keypair) -> None:
    key_id, pem = keypair
    signed = signed_request(key_id, pem, "GET", "/api/v1/tools")
    tampered = make_request("GET", "/api/v1/secrets", dict(signed.headers))
    result = verify_ed25519_request(tampered, state_dir)
    assert result.ok is False and result.reason == "bad signature"


def test_verify_rejects_tampered_body(state_dir: Path, keypair) -> None:
    key_id, pem = keypair
    body = b'{"tool":"observe"}'
    request = signed_request(key_id, pem, "POST", "/api/v1/tools", body=body)
    tampered = verify_ed25519_request(request, state_dir, b'{"tool":"click"}')
    assert tampered.ok is False and tampered.reason == "bad signature"


def test_verify_rejects_missing_headers_and_unknown_key(state_dir: Path, keypair) -> None:
    key_id, pem = keypair

    assert has_ed25519_headers(make_request("GET", "/")) is False
    missing = verify_ed25519_request(make_request("GET", "/"), state_dir)
    assert missing.ok is False and missing.reason == "missing headers"
    assert has_ed25519_headers(
        make_request("GET", "/", {api_keys.HEADER_SIG: "xx"})
    ) is True

    _, other_pub = generate_keypair()
    unknown_id = make_key_id(other_pub, "ghost")
    unknown = verify_ed25519_request(
        signed_request(unknown_id, pem, "GET", "/api/v1/tools"), state_dir
    )
    assert unknown.ok is False and unknown.reason == "unknown key"


def test_verify_rejects_revoked_key(state_dir: Path, keypair) -> None:
    key_id, pem = keypair
    ApiKeyStore(state_dir).revoke_key(key_id)
    result = verify_ed25519_request(signed_request(key_id, pem, "GET", "/"), state_dir)
    assert result.ok is False and result.reason == "unknown key"


# ----------------------------------------------------------------------
# Timestamp skew / replay
# ----------------------------------------------------------------------


def test_verify_rejects_bad_and_stale_timestamp(state_dir: Path, keypair) -> None:
    key_id, pem = keypair

    bad = signed_request(key_id, pem, "GET", "/api/v1/tools", timestamp="not-a-number")
    result = verify_ed25519_request(bad, state_dir)
    assert result.ok is False and result.reason == "bad timestamp"

    stale = signed_request(
        key_id, pem, "GET", "/api/v1/tools", timestamp=str(int(time.time()) - MAX_SKEW - 5)
    )
    assert verify_ed25519_request(stale, state_dir).reason == "timestamp out of window"

    future = signed_request(
        key_id, pem, "GET", "/api/v1/tools", timestamp=str(int(time.time()) + MAX_SKEW + 5)
    )
    assert verify_ed25519_request(future, state_dir).reason == "timestamp out of window"

    fresh = signed_request(key_id, pem, "GET", "/api/v1/tools")
    assert verify_ed25519_request(fresh, state_dir).ok is True


def test_verify_rejects_replayed_nonce_and_records_it(state_dir: Path, keypair) -> None:
    key_id, pem = keypair
    nonce = "f" * 32
    first = make_request(
        "GET",
        "/api/v1/tools",
        sign_headers(load_private(pem), key_id, "GET", "/api/v1/tools", nonce=nonce),
    )
    assert verify_ed25519_request(first, state_dir).ok is True

    replay = make_request(
        "GET",
        "/api/v1/tools",
        sign_headers(load_private(pem), key_id, "GET", "/api/v1/tools", nonce=nonce),
    )
    result = verify_ed25519_request(replay, state_dir)
    assert result.ok is False and result.reason == "replayed nonce"

    db = state_dir / api_keys.NONCE_DB_NAME
    assert db.is_file()
    assert NonceStore(state_dir).path == db

    # A fresh nonce still passes.
    assert verify_ed25519_request(
        signed_request(key_id, pem, "GET", "/api/v1/tools"), state_dir
    ).ok is True


def test_nonce_store_gc_drops_old_rows(state_dir: Path) -> None:
    store = NonceStore(state_dir)
    old_ts = int(time.time()) - MAX_SKEW * 3
    assert store.check_and_insert("old", old_ts) is True
    # A new insert GCs the stale row, so the same nonce is accepted again.
    assert store.check_and_insert("new", int(time.time())) is True
    assert store.check_and_insert("old", old_ts) is True


# ----------------------------------------------------------------------
# Audit log
# ----------------------------------------------------------------------


def test_audit_log_records_success_and_failure(state_dir: Path, keypair) -> None:
    key_id, pem = keypair
    ok = verify_ed25519_request(
        signed_request(key_id, pem, "GET", "/api/v1/envs", query="a=1"), state_dir
    )
    assert ok.ok is True

    denied = verify_ed25519_request(make_request("GET", "/api/v1/envs"), state_dir)
    assert denied.ok is False

    api_keys.write_audit_event(
        state_dir,
        method="PUT",
        path="/api/v1/envs/e1/files/uploads/x",
        query="",
        client=key_id,
        ok=False,
        reason="content sha256 mismatch",
        body_bytes=12,
    )

    lines = (state_dir / api_keys.AUDIT_FILE_NAME).read_text().splitlines()
    assert len(lines) == 3
    entries = [json.loads(line) for line in lines]

    assert entries[0]["ok"] is True and entries[0]["path"] == "/api/v1/envs"
    assert entries[0]["query"] == "a=1" and entries[0]["method"] == "GET"
    assert entries[0]["client"] == key_id and entries[0]["reason"] == ""
    assert entries[0]["bytes"] == 0
    assert entries[1]["ok"] is False and entries[1]["reason"] == "missing headers"
    assert entries[2]["reason"] == "content sha256 mismatch" and entries[2]["bytes"] == 12
    assert all(isinstance(e["ts"], float) for e in entries)


# ----------------------------------------------------------------------
# Streaming content hashes
# ----------------------------------------------------------------------


def test_streaming_hex_content_hash(state_dir: Path, keypair) -> None:
    key_id, pem = keypair
    body_hash = hashlib.sha256(b"payload").hexdigest()
    request = signed_request(
        key_id, pem, "PUT", "/api/v1/envs/e1/files/uploads/a.txt", content_sha256=body_hash
    )
    result = verify_ed25519_request(request, state_dir, allow_streaming_hash=True)
    assert result.ok is True
    assert result.expected_content_sha256 == body_hash


def test_streaming_unsigned_payload(state_dir: Path, keypair) -> None:
    key_id, pem = keypair
    request = signed_request(
        key_id, pem, "PUT", "/api/v1/envs/e1/files/uploads/a.bin",
        content_sha256=UNSIGNED_PAYLOAD,
    )
    result = verify_ed25519_request(request, state_dir, allow_streaming_hash=True)
    assert result.ok is True
    assert result.expected_content_sha256 is None


def test_streaming_invalid_hash_rejected_and_absent_header_falls_back(
    state_dir: Path, keypair
) -> None:
    key_id, pem = keypair

    for bogus in ("deadbeef", "Z" * 64, "A" * 64, "not-a-hash"):
        request = signed_request(
            key_id, pem, "PUT", "/api/v1/envs/e1/files/uploads/a.txt", content_sha256=bogus
        )
        result = verify_ed25519_request(request, state_dir, allow_streaming_hash=True)
        assert result.ok is False and result.reason == "bad content sha256"

    # No X-Content-SHA256 header: falls back to hashing the small body.
    request = signed_request(
        key_id, pem, "PUT", "/api/v1/envs/e1/files/uploads/small.txt", body=b"small"
    )
    assert "x-content-sha256" not in {k.lower() for k in request.headers}
    result = verify_ed25519_request(
        request, state_dir, b"small", allow_streaming_hash=True
    )
    assert result.ok is True and result.expected_content_sha256 is None


def test_content_hash_header_ignored_when_streaming_not_allowed(
    state_dir: Path, keypair
) -> None:
    key_id, pem = keypair
    # Signed over the body hash, with an extra (unsigned/redundant) header.
    request = signed_request(
        key_id, pem, "PUT", "/api/v1/envs/e1/files/uploads/a.txt",
        body=b"body", extra_headers={api_keys.HEADER_CONTENT_SHA256: "UNSIGNED-PAYLOAD"},
    )
    result = verify_ed25519_request(request, state_dir, b"body")
    assert result.ok is True and result.expected_content_sha256 is None


# ----------------------------------------------------------------------
# Client SDK
# ----------------------------------------------------------------------


def test_client_signs_headers_and_encodes_query(state_dir: Path, keypair) -> None:
    key_id, pem = keypair
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        # Verify with the server implementation directly on the httpx request.
        result = verify_ed25519_request(request, state_dir, request.read())
        if not result.ok:
            return httpx.Response(401, json={"error": result.reason})
        return httpx.Response(200, json={"ok": True})

    from ghostdesk.api_client import GhostDeskClient

    with GhostDeskClient(
        "http://api.test",
        key_id,
        pem,
        transport=httpx.MockTransport(handler),
        lock_token="lock-123",
    ) as client:
        response = client.request(
            "GET", "/api/v1/envs", params={"limit": 5, "q": "a b"}
        )

    assert response.json() == {"ok": True}
    sent = seen[0]
    assert sent.headers["x-client-id"] == key_id
    assert sent.headers["x-lock-token"] == "lock-123"
    assert sent.headers["x-sig"]
    # Query survived signing and is percent-encoded once (space -> + / %20).
    raw_query = sent.url.query
    query_text = raw_query.decode() if isinstance(raw_query, bytes) else raw_query
    assert query_text
    assert "limit=5" in query_text
    assert "q=a+b" in query_text or "q=a%20b" in query_text


def test_client_call_tool_and_list_tools(state_dir: Path, keypair) -> None:
    key_id, pem = keypair
    bodies: list[bytes] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = request.read()
        result = verify_ed25519_request(request, state_dir, body)
        assert result.ok, result.reason
        bodies.append(body)
        if request.url.path.endswith("/tools"):
            return httpx.Response(200, json={"tools": ["observe"]})
        return httpx.Response(200, json={"path": request.url.path, "body": body.decode()})

    from ghostdesk.api_client import GhostDeskClient

    with GhostDeskClient(
        "http://api.test", key_id, pem, transport=httpx.MockTransport(handler)
    ) as client:
        assert client.list_tools() == {"tools": ["observe"]}
        result = client.call_tool("observe", {"mode": "markdown"}, lock_token="tk")

    assert result["path"] == "/api/v1/tools/observe"
    assert json.loads(result["body"]) == {"mode": "markdown"}
    assert len(bodies) == 2


def test_client_upload_file_streams_signed_hash(state_dir: Path, keypair, tmp_path: Path) -> None:
    key_id, pem = keypair
    source = tmp_path / "payload.bin"
    data = os.urandom(300_000)
    source.write_bytes(data)
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        body = request.read()
        captured["body"] = body
        captured["content_sha256"] = request.headers.get("x-content-sha256")
        # Streaming mode: sign over the declared digest, not the body bytes.
        result = verify_ed25519_request(request, state_dir, allow_streaming_hash=True)
        assert result.ok, result.reason
        assert result.expected_content_sha256 == hashlib.sha256(body).hexdigest()
        return httpx.Response(200, json={"ok": True, "bytes": len(body)})

    from ghostdesk.api_client import GhostDeskClient

    with GhostDeskClient(
        "http://api.test", key_id, pem, transport=httpx.MockTransport(handler)
    ) as client:
        result = client.upload_file("e1", "uploads", "payload.bin", source)

    assert result["ok"] is True
    assert captured["body"] == data
    assert captured["content_sha256"] == hashlib.sha256(data).hexdigest()


def test_client_upload_file_unsigned_payload(state_dir: Path, keypair, tmp_path: Path) -> None:
    key_id, pem = keypair
    source = tmp_path / "big.bin"
    source.write_bytes(b"x" * 10)
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["sha"] = request.headers.get("x-content-sha256", "")
        result = verify_ed25519_request(request, state_dir, allow_streaming_hash=True)
        assert result.ok, result.reason
        assert result.expected_content_sha256 is None
        return httpx.Response(200, json={"ok": True})

    from ghostdesk.api_client import GhostDeskClient

    with GhostDeskClient(
        "http://api.test", key_id, pem, transport=httpx.MockTransport(handler)
    ) as client:
        assert client.upload_file(
            "e1", "uploads", "big.bin", source, signed_hash=False
        ) == {"ok": True}
    assert seen["sha"] == UNSIGNED_PAYLOAD


def test_client_download_file_writes_destination(
    state_dir: Path, keypair, tmp_path: Path
) -> None:
    key_id, pem = keypair

    def handler(request: httpx.Request) -> httpx.Response:
        result = verify_ed25519_request(request, state_dir, request.read())
        assert result.ok, result.reason
        return httpx.Response(200, content=b"file-bytes")

    from ghostdesk.api_client import GhostDeskClient

    dest = tmp_path / "out" / "got.bin"
    with GhostDeskClient(
        "http://api.test", key_id, pem, transport=httpx.MockTransport(handler)
    ) as client:
        written = client.download_file("e1", "downloads", "x.bin", dest)

    assert written == dest
    assert dest.read_bytes() == b"file-bytes"


def test_client_raises_on_error_status(state_dir: Path, keypair) -> None:
    key_id, pem = keypair

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"error": "nope"})

    from ghostdesk.api_client import GhostDeskClient, GhostDeskClientError

    with GhostDeskClient(
        "http://api.test", key_id, pem, transport=httpx.MockTransport(handler)
    ) as client:
        with pytest.raises(GhostDeskClientError) as excinfo:
            client.list_tools()
    assert excinfo.value.status_code == 403
    assert "nope" in excinfo.value.body


# ----------------------------------------------------------------------
# CLI `api-key`
# ----------------------------------------------------------------------




def test_cli_api_key_create_list_revoke_rotate(
    state_dir: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("GHOSTDESK_STATE_DIR", str(state_dir))
    monkeypatch.setenv("GHOSTDESK_CONFIG", str(state_dir / "config.toml"))
    pem = tmp_path / "keys" / "mine.pem"
    assert cli_main(
        [
            "api-key", "create",
            "--label", "laptop",
            "--allowed-envs", "e1,e2",
            "--key-out", str(pem),
        ]
    ) == 0
    created = json.loads(capsys.readouterr().out)

    assert created["ok"] is True
    assert created["key_id"].startswith("laptop-")
    assert created["private_key_path"] == str(pem)
    assert created["allowed_envs"] == ["e1", "e2"]
    assert len(created["public_key"]) == 44  # base64 of 32 raw bytes
    assert pem.is_file() and oct(pem.stat().st_mode & 0o777) == oct(0o600)

    key_id = created["key_id"]
    registry = json.loads((state_dir / "api_keys.json").read_text())
    assert [r["id"] for r in registry] == [key_id]
    assert registry[0]["enabled"] is True
    assert "PRIVATE" not in (state_dir / "api_keys.json").read_text()

    # list
    monkeypatch.setenv("GHOSTDESK_STATE_DIR", str(state_dir))
    assert cli_main(["api-key", "list"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert listed["count"] == 1
    assert listed["keys"][0]["id"] == key_id
    assert listed["keys"][0]["enabled"] is True

    # rotate
    new_pem = tmp_path / "keys" / "rotated.pem"
    assert cli_main(["api-key", "rotate", key_id, "--key-out", str(new_pem)]) == 0
    rotated = json.loads(capsys.readouterr().out)
    assert rotated["old_key_id"] == key_id
    assert rotated["key_id"] != key_id
    assert rotated["allowed_envs"] == ["e1", "e2"]
    assert rotated["label"] == "laptop"
    assert new_pem.is_file()
    store = ApiKeyStore(state_dir)
    assert store.get_active_key(key_id) is None
    assert store.get_active_key(rotated["key_id"]) is not None

    # revoke
    assert cli_main(["api-key", "revoke", rotated["key_id"]]) == 0
    revoked = json.loads(capsys.readouterr().out)
    assert revoked == {"ok": True, "key_id": rotated["key_id"], "enabled": False}
    assert ApiKeyStore(state_dir).get_active_key(rotated["key_id"]) is None

    # unknown key id is a clean non-zero failure
    assert cli_main(["api-key", "revoke", "nope-1-2"]) == 1
    failed = json.loads(capsys.readouterr().out)
    assert failed["ok"] is False and failed["error"] == "unknown_key"


def test_cli_api_key_create_defaults_to_home_keys_dir(
    state_dir: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("GHOSTDESK_STATE_DIR", str(state_dir))
    keys_dir = tmp_path / "home-keys"
    assert cli_main(["api-key", "create", "--keys-dir", str(keys_dir)]) == 0
    created = json.loads(capsys.readouterr().out)
    assert created["key_id"].startswith("gd-")
    assert created["allowed_envs"] == ["*"]
    assert Path(created["private_key_path"]) == keys_dir / f"{created['key_id']}.pem"
    assert Path(created["private_key_path"]).is_file()


def test_api_key_parser_shapes() -> None:
    parser = build_parser()
    args = parser.parse_args(["api-key", "create", "--label", "l", "--allowed-envs", "a,b"])
    assert args.subcommand == "api-key" and args.api_key_action == "create"
    assert args.label == "l" and args.allowed_envs == "a,b" and args.key_out == ""
    assert parser.parse_args(["api-key", "list"]).api_key_action == "list"
    assert parser.parse_args(["api-key", "revoke", "k"]).key_id == "k"
    rotate = parser.parse_args(["api-key", "rotate", "k", "--key-out", "/tmp/n.pem"])
    assert rotate.key_id == "k" and rotate.key_out == "/tmp/n.pem"


def test_api_key_handler_rejects_missing_key_id(
    state_dir: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from ghostdesk.host import cli

    cfg = GhostDeskConfig(state_dir=state_dir)
    for action in ("revoke", "rotate"):
        args = build_parser().parse_args(["api-key", action, "placeholder"])
        args.key_id = ""
        assert cli._handle_api_key(cfg, args) == 1
    assert "requires a key id" in capsys.readouterr().err


# ----------------------------------------------------------------------
# Config: TLS fields
# ----------------------------------------------------------------------


def test_config_ssl_fields_defaults_and_roundtrip(tmp_path: Path) -> None:
    cfg = GhostDeskConfig(state_dir=tmp_path / "state")
    assert cfg.gateway_ssl_certfile == ""
    assert cfg.gateway_ssl_keyfile == ""

    cfg.gateway_ssl_certfile = "/etc/ssl/gd.crt"
    cfg.gateway_ssl_keyfile = "/etc/ssl/gd.key"
    target = cfg.save()
    assert target == cfg.state_dir / "config.toml"
    text = target.read_text()
    assert 'gateway_ssl_certfile = "/etc/ssl/gd.crt"' in text
    assert 'gateway_ssl_keyfile = "/etc/ssl/gd.key"' in text

    reloaded = load_config(target)
    assert reloaded.gateway_ssl_certfile == "/etc/ssl/gd.crt"
    assert reloaded.gateway_ssl_keyfile == "/etc/ssl/gd.key"
    # Hand-written values are whitespace-normalised on load.
    stripped = GhostDeskConfig.from_dict(
        {
            "state_dir": str(tmp_path / "state"),
            "gateway_ssl_certfile": "  /a.pem  ",
            "gateway_ssl_keyfile": "  /b.pem ",
        }
    )
    assert stripped.gateway_ssl_certfile == "/a.pem"
    assert stripped.gateway_ssl_keyfile == "/b.pem"


def test_config_ssl_fields_env_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GHOSTDESK_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("GHOSTDESK_GATEWAY_SSL_CERTFILE", "/env/cert.pem")
    monkeypatch.setenv("GHOSTDESK_GATEWAY_SSL_KEYFILE", "/env/key.pem")
    monkeypatch.setenv("GHOSTDESK_CONFIG", str(tmp_path / "missing.toml"))
    cfg = load_config()
    assert cfg.gateway_ssl_certfile == "/env/cert.pem"
    assert cfg.gateway_ssl_keyfile == "/env/key.pem"


def test_gateway_falls_back_to_config_tls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from ghostdesk.host import cli

    cfg = GhostDeskConfig(state_dir=tmp_path / "state")
    cfg.gateway_ssl_certfile = "/cfg/cert.pem"
    cfg.gateway_ssl_keyfile = "/cfg/key.pem"

    kwargs: dict = {}
    monkeypatch.setattr(cli, "create_gateway_app", lambda c: object())
    monkeypatch.setattr(cli.uvicorn, "run", lambda app, **kw: kwargs.update(kw))

    assert cli._handle_gateway(cfg, build_parser().parse_args(["gateway"])) == 0
    assert kwargs["ssl_certfile"] == "/cfg/cert.pem"
    assert kwargs["ssl_keyfile"] == "/cfg/key.pem"

    # Explicit CLI flags still win over the config.
    kwargs.clear()
    args = build_parser().parse_args(
        ["gateway", "--ssl-certfile", "/cli/cert.pem", "--ssl-keyfile", "/cli/key.pem"]
    )
    assert cli._handle_gateway(cfg, args) == 0
    assert kwargs["ssl_certfile"] == "/cli/cert.pem"
    assert kwargs["ssl_keyfile"] == "/cli/key.pem"


def test_gateway_rejects_half_config_tls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from ghostdesk.host import cli

    cfg = GhostDeskConfig(state_dir=tmp_path / "state")
    cfg.gateway_ssl_certfile = "/cfg/cert.pem"  # key missing
    called: list[str] = []
    monkeypatch.setattr(cli, "create_gateway_app", lambda c: object())
    monkeypatch.setattr(cli.uvicorn, "run", lambda app, **kw: called.append("run"))

    assert cli._handle_gateway(cfg, build_parser().parse_args(["gateway"])) == 1
    assert called == []
