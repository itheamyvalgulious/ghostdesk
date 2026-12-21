"""Hardening tests: gateway proxy trust, rate limiting, OAuth CSRF / PKCE / redirect allowlist.

Covers the rules that make the gateway safe to expose through Tailscale Funnel:
1. `X-Forwarded-*` is honoured only from loopback peers (spoofing ignored).
2. The in-memory sliding-window `RateLimiter` and the endpoint buckets.
3. OAuth `redirect_uri` allowlist (exact match, loopback-only fallback).
4. One-time CSRF token on the consent form (cookie + hidden field).
5. PKCE `S256` only (`plain` / missing challenge rejected) at route + store layer.
"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import re
import secrets
import sqlite3
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from ghostdesk.host import gateway as gateway_mod
from ghostdesk.host import oauth
from ghostdesk.host.config import GhostDeskConfig

CSRF_INPUT_RE = re.compile(r'name="csrf_token" value="([^"]+)"')


def _make_app(tmp_path: Path) -> tuple[Any, GhostDeskConfig]:
    cfg = GhostDeskConfig(state_dir=tmp_path / "state")
    cfg.ensure_dirs()
    return gateway_mod.create_gateway_app(cfg), cfg


def _request(peer: str, headers: dict[str, str] | None = None) -> Request:
    raw_headers = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": "/",
        "raw_path": b"/",
        "query_string": b"",
        "root_path": "",
        "headers": raw_headers,
        "client": (peer, 54321),
        "server": ("127.0.0.1", 18080),
    }
    return Request(scope)


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("utf-8")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    return verifier, challenge


def _authorize_params(
    client_id: str, redirect_uri: str, challenge: str, method: str = "S256"
) -> dict[str, str]:
    return {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_challenge": challenge,
        "code_challenge_method": method,
        "state": "state-nonce",
        "scope": "mcp",
    }


# ---------------------------------------------------------------------------
# Proxy trust
# ---------------------------------------------------------------------------


def test_forwarded_headers_ignored_for_non_loopback_peer() -> None:
    spoofed = {
        "x-forwarded-proto": "https",
        "x-forwarded-host": "evil.example",
        "x-forwarded-for": "1.2.3.4",
    }
    req = _request("203.0.113.9", spoofed)
    assert gateway_mod._trusts_forwarded_headers(req) is False
    assert gateway_mod._origin(req) == "http://127.0.0.1:18080"
    assert gateway_mod._is_https(req) is False
    assert gateway_mod._client_ip(req) == "203.0.113.9"


@pytest.mark.parametrize("peer", ["127.0.0.1", "::1", "localhost", "testclient"])
def test_forwarded_headers_trusted_for_loopback_peers(peer: str) -> None:
    forwarded = {
        "x-forwarded-proto": "https",
        "x-forwarded-host": "gd-example.tailnet.ts.net",
        "x-forwarded-for": "203.0.113.7, 10.0.0.1",
    }
    req = _request(peer, forwarded)
    assert gateway_mod._trusts_forwarded_headers(req) is True
    assert gateway_mod._origin(req) == "https://gd-example.tailnet.ts.net"
    assert gateway_mod._is_https(req) is True
    # Left-most XFF entry is the real client, not the proxy hop.
    assert gateway_mod._client_ip(req) == "203.0.113.7"


@pytest.mark.parametrize(
    "bad_host",
    ["evil.example/path", 'evil"host', "evil host", "evil.example;drop", "<script>"],
)
def test_forwarded_host_injection_falls_back_to_real_host(bad_host: str) -> None:
    req = _request("127.0.0.1", {"x-forwarded-host": bad_host, "x-forwarded-proto": "https"})
    origin = gateway_mod._origin(req)
    assert origin == "https://127.0.0.1:18080", origin


def test_forwarded_proto_only_accepts_http_schemes() -> None:
    req = _request("127.0.0.1", {"x-forwarded-proto": "file"})
    assert gateway_mod._is_https(req) is False
    assert gateway_mod._origin(req).startswith("http://")


def test_discovery_metadata_ignores_spoofed_headers_via_request_scope() -> None:
    """The issuer must stay the real origin for a remote peer that spoofs headers."""
    req = _request(
        "198.51.100.23",
        {
            "x-forwarded-proto": "https",
            "x-forwarded-host": "attacker.example",
        },
    )
    assert gateway_mod._origin(req) == "http://127.0.0.1:18080"


# ---------------------------------------------------------------------------
# Rate limiter
# ---------------------------------------------------------------------------


def test_rate_limiter_sliding_window_and_reset() -> None:
    now = [100.0]
    limiter = gateway_mod.RateLimiter(clock=lambda: now[0])
    assert limiter.check("bucket:ip", 2, 10.0) == (True, 0.0)
    assert limiter.check("bucket:ip", 2, 10.0) == (True, 0.0)
    allowed, retry_after = limiter.check("bucket:ip", 2, 10.0)
    assert allowed is False
    assert 0.0 < retry_after <= 10.0
    # A different key has its own window.
    assert limiter.check("bucket:other", 2, 10.0)[0] is True
    # Sliding window expires the oldest hit.
    now[0] = 110.5
    assert limiter.check("bucket:ip", 2, 10.0)[0] is True
    limiter.reset("bucket:")
    assert limiter.check("bucket:ip", 2, 10.0)[0] is True


def test_rate_limiter_is_thread_safe() -> None:
    limiter = gateway_mod.RateLimiter()
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: limiter.check("concurrent", 100, 60.0)[0], range(400)))
    assert sum(1 for allowed in results if allowed) == 100


def test_token_endpoint_rate_limited_with_retry_after(tmp_path: Path) -> None:
    app, _cfg = _make_app(tmp_path)
    app.state.rate_limits = {"oauth_token": (3, 60.0)}
    with TestClient(app) as client:
        for _ in range(3):
            resp = client.post(
                "/oauth/token",
                data={"grant_type": "client_credentials", "client_id": "x", "client_secret": "y"},
            )
            assert resp.status_code == 401
        limited = client.post(
            "/oauth/token",
            data={"grant_type": "client_credentials", "client_id": "x", "client_secret": "y"},
        )
        assert limited.status_code == 429
        assert limited.json()["error"] == "rate_limited"
        assert limited.headers["retry-after"].isdigit()
        assert 1 <= int(limited.headers["retry-after"]) <= 60


def test_failed_token_auth_has_stricter_bucket(tmp_path: Path) -> None:
    app, _cfg = _make_app(tmp_path)
    app.state.rate_limits = {"oauth_token": (100, 60.0), "oauth_token_failed": (2, 60.0)}
    with TestClient(app) as client:
        for _ in range(2):
            resp = client.post(
                "/oauth/token",
                data={"grant_type": "client_credentials", "client_id": "bad", "client_secret": "bad"},
            )
            assert resp.status_code == 401
        limited = client.post(
            "/oauth/token",
            data={"grant_type": "client_credentials", "client_id": "bad", "client_secret": "bad"},
        )
        assert limited.status_code == 429


def test_authorize_endpoint_rate_limited(tmp_path: Path) -> None:
    app, cfg = _make_app(tmp_path)
    app.state.rate_limits = {"oauth_authorize": (2, 60.0)}
    cid, _secret = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    _verifier, challenge = _pkce()
    params = _authorize_params(cid, "http://127.0.0.1:4545/cb", challenge)
    with TestClient(app) as client:
        assert client.get("/oauth/authorize", params=params).status_code == 200
        assert client.get("/oauth/authorize", params=params).status_code == 200
        limited = client.get("/oauth/authorize", params=params)
        assert limited.status_code == 429
        assert "retry-after" in limited.headers


def test_ui_bootstrap_exchange_rate_limited(tmp_path: Path) -> None:
    app, _cfg = _make_app(tmp_path)
    app.state.rate_limits = {"ui_bootstrap": (2, 60.0)}
    with TestClient(app) as client:
        for _ in range(2):
            assert client.get("/ui?token=bogus-token").status_code == 401
        limited = client.get("/ui?token=bogus-token")
        assert limited.status_code == 429


# ---------------------------------------------------------------------------
# Redirect URI allowlist
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "uri,expected",
    [
        ("http://127.0.0.1:4545/callback", True),
        ("http://127.0.0.1/callback", True),
        ("http://localhost:8080/cb", True),
        ("http://localhost/cb", True),
        ("http://[::1]:9000/cb", True),
        ("http://[::1]/cb", True),
        ("https://127.0.0.1:4545/cb", False),
        ("http://evil.example/cb", False),
        ("http://127.0.0.1.evil.example/cb", False),
        ("http://127.0.0.1@evil.example/cb", False),
        ("javascript:alert(1)", False),
        ("data:text/html,<script>alert(1)</script>", False),
        ("file:///tmp/x", False),
        ("com.example.app:/oauth", False),
        ("http://127.0.0.1:99999/cb", False),
        ("", False),
    ],
)
def test_is_loopback_redirect_uri(uri: str, expected: bool) -> None:
    assert oauth.is_loopback_redirect_uri(uri) is expected


def test_unregistered_client_may_only_use_loopback_redirect(tmp_path: Path) -> None:
    _app, cfg = _make_app(tmp_path)
    cid, _secret = oauth.create_client(cfg, allowed_envs=[cfg.default_env], label="no-redirects")
    assert oauth.get_client(cfg, cid)["redirect_uris"] == []
    _verifier, challenge = _pkce()
    with TestClient(_app) as client:
        for bad in (
            "https://claude.ai/api/mcp/auth_callback",
            "javascript:alert(1)",
            "data:text/html,x",
            "http://evil.example/cb",
        ):
            resp = client.get(
                "/oauth/authorize", params=_authorize_params(cid, bad, challenge)
            )
            assert resp.status_code == 400, (bad, resp.status_code, resp.text)
            assert "redirect_uri" in resp.json()["error_description"]
        ok = client.get(
            "/oauth/authorize",
            params=_authorize_params(cid, "http://127.0.0.1:4545/callback", challenge),
        )
        assert ok.status_code == 200


def test_registered_redirect_uris_require_exact_match(tmp_path: Path) -> None:
    _app, cfg = _make_app(tmp_path)
    registered = "https://claude.ai/api/mcp/auth_callback"
    cid, _secret = oauth.create_client(
        cfg, allowed_envs=[cfg.default_env], label="claude", redirect_uris=[registered]
    )
    assert oauth.get_client(cfg, cid)["redirect_uris"] == [registered]
    _verifier, challenge = _pkce()
    with TestClient(_app) as client:
        exact = client.get("/oauth/authorize", params=_authorize_params(cid, registered, challenge))
        assert exact.status_code == 200
        for near in (
            "https://claude.ai/api/mcp/auth_callback2",
            "https://claude.ai/api/mcp/auth_callback/../evil",
            "https://claude.ai/api/mcp/other_callback",
            "http://127.0.0.1:4545/callback",
        ):
            resp = client.get("/oauth/authorize", params=_authorize_params(cid, near, challenge))
            assert resp.status_code == 400, (near, resp.status_code)


# ---------------------------------------------------------------------------
# PKCE hardening
# ---------------------------------------------------------------------------


def test_metadata_advertises_s256_pkce_only(tmp_path: Path) -> None:
    app, _cfg = _make_app(tmp_path)
    with TestClient(app) as client:
        meta = client.get("/.well-known/oauth-authorization-server").json()
    assert meta["code_challenge_methods_supported"] == ["S256"]


def test_authorize_rejects_plain_or_missing_pkce(tmp_path: Path) -> None:
    app, cfg = _make_app(tmp_path)
    cid, _secret = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    verifier, challenge = _pkce()
    redirect_uri = "http://127.0.0.1:4545/cb"
    with TestClient(app) as client:
        plain = client.get(
            "/oauth/authorize",
            params=_authorize_params(cid, redirect_uri, verifier, method="plain"),
        )
        assert plain.status_code == 400
        assert "S256" in plain.json()["error_description"]

        missing = _authorize_params(cid, redirect_uri, challenge)
        missing.pop("code_challenge")
        missing.pop("code_challenge_method")
        no_pkce = client.get("/oauth/authorize", params=missing)
        assert no_pkce.status_code == 400
        assert "code_challenge" in no_pkce.json()["error_description"]


def test_store_layer_rejects_plain_or_missing_pkce(tmp_path: Path) -> None:
    _app, cfg = _make_app(tmp_path)
    cid, _secret = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    client = oauth.get_client(cfg, cid)
    with pytest.raises(ValueError):
        oauth.create_code(cfg, client, "http://127.0.0.1:4545/cb", "challenge", "plain")
    with pytest.raises(ValueError):
        oauth.create_code(cfg, client, "http://127.0.0.1:4545/cb", "", "S256")


def test_consume_code_refuses_legacy_plain_row(tmp_path: Path) -> None:
    _app, cfg = _make_app(tmp_path)
    cid, _secret = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    conn = oauth._db(cfg)
    try:
        conn.execute(
            "INSERT INTO oauth_codes VALUES (?,?,?,?,?,?,?,0)",
            (
                oauth._sha256("legacy-plain-code"),
                cid,
                cfg.default_env,
                "http://127.0.0.1:4545/cb",
                "plaintext-verifier",
                "plain",
                __import__("time").time() + 600,
            ),
        )
        conn.commit()
    finally:
        conn.close()
    consumed = oauth.consume_code(
        cfg, "legacy-plain-code", cid, "http://127.0.0.1:4545/cb", "plaintext-verifier"
    )
    assert consumed is None


# ---------------------------------------------------------------------------
# CSRF on the consent form
# ---------------------------------------------------------------------------


def test_consent_form_sets_csrf_cookie_and_hidden_field(tmp_path: Path) -> None:
    app, cfg = _make_app(tmp_path)
    cid, _secret = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    _verifier, challenge = _pkce()
    with TestClient(app) as client:
        resp = client.get(
            "/oauth/authorize",
            params=_authorize_params(cid, "http://127.0.0.1:4545/cb", challenge),
        )
        assert resp.status_code == 200
        set_cookie = resp.headers["set-cookie"]
        assert oauth.OAUTH_CSRF_COOKIE in set_cookie
        assert "HttpOnly" in set_cookie
        assert "SameSite=strict" in set_cookie.lower() or "samesite=strict" in set_cookie.lower()
        assert "Path=/oauth/authorize" in set_cookie
        match = CSRF_INPUT_RE.search(resp.text)
        assert match is not None, "consent form must embed the hidden csrf_token field"
        assert client.cookies.get(oauth.OAUTH_CSRF_COOKIE) == match.group(1)


def test_authorize_post_requires_matching_csrf(tmp_path: Path) -> None:
    app, cfg = _make_app(tmp_path)
    cid, _secret = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    verifier, challenge = _pkce()
    redirect_uri = "http://127.0.0.1:4545/cb"
    form = {
        **_authorize_params(cid, redirect_uri, challenge),
        "approve": "1",
    }
    with TestClient(app) as client:
        # No consent GET at all -> no cookie, no token.
        resp = client.post("/oauth/authorize", data=form, follow_redirects=False)
        assert resp.status_code == 403
        assert "CSRF" in resp.json()["error_description"]

        # Legit cookie, but the form token is wrong.
        page = client.get("/oauth/authorize", params=form)
        assert page.status_code == 200
        bad = client.post(
            "/oauth/authorize", data={**form, "csrf_token": "wrong-token"}, follow_redirects=False
        )
        assert bad.status_code == 403

        # Cookie present but the form omits the token entirely.
        missing = client.post("/oauth/authorize", data=form, follow_redirects=False)
        assert missing.status_code == 403

        # Tampered redirect_uri (client registered none) is rejected, not redirected.
        token = CSRF_INPUT_RE.search(page.text).group(1)
        tampered = client.post(
            "/oauth/authorize",
            data={**form, "redirect_uri": "https://evil.example/cb", "csrf_token": token},
            follow_redirects=False,
        )
        assert tampered.status_code == 400
        assert "location" not in {k.lower() for k in tampered.headers}


def test_authorize_post_happy_path_issues_code_and_rotates_csrf(tmp_path: Path) -> None:
    app, cfg = _make_app(tmp_path)
    cid, secret = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    verifier, challenge = _pkce()
    redirect_uri = "http://127.0.0.1:4545/cb"
    form = {**_authorize_params(cid, redirect_uri, challenge), "approve": "1"}
    with TestClient(app) as client:
        page = client.get("/oauth/authorize", params=form)
        token = CSRF_INPUT_RE.search(page.text).group(1)
        approved = client.post(
            "/oauth/authorize", data={**form, "csrf_token": token}, follow_redirects=False
        )
        assert approved.status_code == 302
        location = urlparse(approved.headers["location"])
        assert f"{location.scheme}://{location.netloc}{location.path}" == redirect_uri
        query = parse_qs(location.query)
        assert query["state"][0] == "state-nonce"
        code = query["code"][0]

        token_resp = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
                "client_id": cid,
                "client_secret": secret,
                "code_verifier": verifier,
            },
        )
        assert token_resp.status_code == 200, token_resp.text
        assert token_resp.json()["access_token"]
        assert oauth.verify_token(cfg, token_resp.json()["access_token"]) is not None

        replay = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
                "client_id": cid,
                "client_secret": secret,
                "code_verifier": verifier,
            },
        )
        assert replay.status_code == 400
        assert replay.json()["error"] == "invalid_grant"


def test_authorize_deny_redirects_with_access_denied(tmp_path: Path) -> None:
    app, cfg = _make_app(tmp_path)
    cid, _secret = oauth.create_client(cfg, allowed_envs=[cfg.default_env])
    _verifier, challenge = _pkce()
    redirect_uri = "http://127.0.0.1:4545/cb"
    form = {**_authorize_params(cid, redirect_uri, challenge), "approve": ""}
    with TestClient(app) as client:
        page = client.get("/oauth/authorize", params=form)
        token = CSRF_INPUT_RE.search(page.text).group(1)
        denied = client.post(
            "/oauth/authorize", data={**form, "csrf_token": token}, follow_redirects=False
        )
        assert denied.status_code == 302
        query = parse_qs(urlparse(denied.headers["location"]).query)
        assert query["error"][0] == "access_denied"
        assert "code" not in query


def test_token_endpoint_rejects_unregistered_redirect_uri(tmp_path: Path) -> None:
    app, cfg = _make_app(tmp_path)
    registered = "https://claude.ai/api/mcp/auth_callback"
    cid, secret = oauth.create_client(
        cfg, allowed_envs=[cfg.default_env], redirect_uris=[registered]
    )
    verifier, challenge = _pkce()
    form = {**_authorize_params(cid, registered, challenge), "approve": "1"}
    with TestClient(app) as client:
        page = client.get("/oauth/authorize", params=form)
        token = CSRF_INPUT_RE.search(page.text).group(1)
        approved = client.post(
            "/oauth/authorize", data={**form, "csrf_token": token}, follow_redirects=False
        )
        code = parse_qs(urlparse(approved.headers["location"]).query)["code"][0]

        swapped = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "https://evil.example/cb",
                "client_id": cid,
                "client_secret": secret,
                "code_verifier": verifier,
            },
        )
        assert swapped.status_code == 400
        assert swapped.json()["error"] == "invalid_grant"

        ok = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": registered,
                "client_id": cid,
                "client_secret": secret,
                "code_verifier": verifier,
            },
        )
        assert ok.status_code == 200, ok.text


# ---------------------------------------------------------------------------
# Client store: backward compatibility & migration
# ---------------------------------------------------------------------------


def test_create_client_defaults_and_persists_redirect_uris(tmp_path: Path) -> None:
    _app, cfg = _make_app(tmp_path)
    legacy_id, _secret = oauth.create_client(cfg, allowed_envs=[cfg.default_env], label="legacy")
    assert oauth.get_client(cfg, legacy_id)["redirect_uris"] == []
    listed = {c["client_id"]: c for c in oauth.list_clients(cfg)}
    assert listed[legacy_id]["redirect_uris"] == []

    cid, _secret2 = oauth.create_client(
        cfg,
        allowed_envs=[cfg.default_env], 
        redirect_uris=["http://127.0.0.1:1234/cb", "http://127.0.0.1:1234/cb", "https://a.example/cb"],
    )
    assert oauth.get_client(cfg, cid)["redirect_uris"] == [
        "http://127.0.0.1:1234/cb",
        "https://a.example/cb",
    ]


def test_schema_migration_adds_redirect_uris_column(tmp_path: Path) -> None:
    _app, cfg = _make_app(tmp_path)
    db_path = cfg.oauth_db_path
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.execute(
        """CREATE TABLE mcp_clients (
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
        "INSERT INTO mcp_clients VALUES ('legacy-client','h','s','default','old',1,0)"
    )
    conn.commit()
    conn.close()

    oauth._SCHEMA_INITED.discard(str(db_path.expanduser().resolve()))
    clients = oauth.list_clients(cfg)
    assert [c["client_id"] for c in clients] == ["legacy-client"]
    assert clients[0]["redirect_uris"] == []

    probe = oauth._db(cfg)
    try:
        columns = {row[1] for row in probe.execute("PRAGMA table_info(mcp_clients)")}
    finally:
        probe.close()
    assert "redirect_uris" in columns


def test_redirect_uri_allowlist_accepts_json_round_trip(tmp_path: Path) -> None:
    """A registered allowlist survives storage as a JSON array and stays authoritative."""
    _app, cfg = _make_app(tmp_path)
    cid, _secret = oauth.create_client(
        cfg, allowed_envs=[cfg.default_env], redirect_uris=["http://localhost:7777/oauth"]
    )
    raw = json.loads(
        oauth._db(cfg)
        .execute("SELECT redirect_uris FROM mcp_clients WHERE client_id=?", (cid,))
        .fetchone()[0]
    )
    assert raw == ["http://localhost:7777/oauth"]
    client = oauth.get_client(cfg, cid)
    assert oauth.redirect_uri_allowed(client, "http://localhost:7777/oauth") is True
    assert oauth.redirect_uri_allowed(client, "http://localhost:7777/other") is False
    assert oauth.redirect_uri_allowed(client, "http://127.0.0.1:7777/oauth") is False


# ---------------------------------------------------------------------------
# Safe `https://.../*` redirect URI prefix patterns
# ---------------------------------------------------------------------------


def test_https_prefix_pattern_matches_google_redirect_callbacks(tmp_path: Path) -> None:
    _app, cfg = _make_app(tmp_path)
    cid, _secret = oauth.create_client(
        cfg,
        redirect_uris=[
            "https://oauth-redirect.googleusercontent.com/r/*",
            "https://oauth-redirect.googleusercontent.com/a/*",
            "https://claude.ai/api/mcp/auth_callback",
        ],
    )
    client = oauth.get_client(cfg, cid)
    for ok in (
        "https://oauth-redirect.googleusercontent.com/r/gemini-task",
        "https://oauth-redirect.googleusercontent.com/r/123456789/abc",
        "https://oauth-redirect.googleusercontent.com/a/abcdef",
        "https://claude.ai/api/mcp/auth_callback",
    ):
        assert oauth.redirect_uri_allowed(client, ok) is True, ok
    for bad in (
        "http://oauth-redirect.googleusercontent.com/r/x",
        "https://oauth-redirect.googleusercontent.com/rx/y",
        "https://oauth-redirect.googleusercontent.com:8443/r/x",
        "https://evil.example/r/x",
        "https://evil.example/a/x",
        "https://oauth-redirect.googleusercontent.com/b/x",
        "https://oauth-redirect.googleusercontent.com/r/x#frag",
        "https://oauth-redirect.googleusercontent.com/r/../etc",
        "https://claude.ai/api/mcp/auth_callback2",
        "http://127.0.0.1:4545/cb",
    ):
        assert oauth.redirect_uri_allowed(client, bad) is False, bad


def test_https_prefix_pattern_authorize_route(tmp_path: Path) -> None:
    app, cfg = _make_app(tmp_path)
    cid, _secret = oauth.create_client(
        cfg, redirect_uris=["https://oauth-redirect.googleusercontent.com/r/*"]
    )
    _verifier, challenge = _pkce()
    callback = "https://oauth-redirect.googleusercontent.com/r/gemini-task"
    with TestClient(app) as client:
        ok = client.get("/oauth/authorize", params=_authorize_params(cid, callback, challenge))
        assert ok.status_code == 200, ok.text
        outside = client.get(
            "/oauth/authorize",
            params=_authorize_params(
                cid, "https://oauth-redirect.googleusercontent.com/a/gemini-task", challenge
            ),
        )
        assert outside.status_code == 400
        assert "redirect_uri" in outside.json()["error_description"]


@pytest.mark.parametrize(
    "pattern",
    [
        "https://*.example.com/*",
        "https://example.com/path*",
        "http://example.com/*",
        "https://example.com/*?query=1",
        "https://example.com/*#frag",
        "https://user:pass@example.com/*",
        "https://example.com/a/../*",
    ],
)
def test_invalid_wildcard_redirect_patterns_rejected(tmp_path: Path, pattern: str) -> None:
    _app, cfg = _make_app(tmp_path)
    with pytest.raises(ValueError):
        oauth.create_client(cfg, redirect_uris=[pattern])


def test_exact_https_redirect_still_works_without_wildcard(tmp_path: Path) -> None:
    _app, cfg = _make_app(tmp_path)
    uri = "https://oauth-redirect.googleusercontent.com/r/gemini-task"
    cid, _secret = oauth.create_client(cfg, redirect_uris=[uri])
    client = oauth.get_client(cfg, cid)
    assert oauth.redirect_uri_allowed(client, uri) is True
    assert oauth.redirect_uri_allowed(client, uri + "2") is False


# ---------------------------------------------------------------------------
# Global clients: default `["*"]`, token env, delete / prune / list
# ---------------------------------------------------------------------------


def test_global_client_defaults_to_all_envs_and_issues_empty_env_token(tmp_path: Path) -> None:
    _app, cfg = _make_app(tmp_path)
    cid, secret = oauth.create_client(cfg, label="global")
    client = oauth.get_client(cfg, cid)
    assert client["env"] == ""
    assert client["allowed_envs"] == ["*"]
    assert oauth.client_allowed_envs(cfg, cid) == ["*"]
    assert oauth.client_can_access_env(cfg, cid, cfg.default_env) is True
    assert oauth.client_can_access_env(cfg, cid, "any-other-env") is True
    assert oauth.verify_client(cfg, cid, secret)["allowed_envs"] == ["*"]

    token, _ttl = oauth.issue_token(cfg, client)
    info = oauth.verify_token(cfg, token)
    assert info is not None and info["env"] == ""

    scoped_env = cfg.default_env
    env_token, _ttl2 = oauth.issue_token(cfg, client, env_name=scoped_env)
    env_info = oauth.verify_token(cfg, env_token)
    assert env_info is not None and env_info["env"] == scoped_env


def test_list_clients_hides_disabled_by_default(tmp_path: Path) -> None:
    _app, cfg = _make_app(tmp_path)
    keep, _ = oauth.create_client(cfg, label="keep")
    gone, _ = oauth.create_client(cfg, label="gone")
    assert oauth.revoke_client(cfg, gone) is True

    listed = {c["client_id"] for c in oauth.list_clients(cfg)}
    assert keep in listed and gone not in listed
    all_listed = {c["client_id"] for c in oauth.list_clients(cfg, include_disabled=True)}
    assert keep in all_listed and gone in all_listed


def test_delete_client_removes_tokens_and_refuses_local_stdio(tmp_path: Path) -> None:
    _app, cfg = _make_app(tmp_path)
    cid, _secret = oauth.create_client(cfg)
    token, _ttl = oauth.issue_token(cfg, oauth.get_client(cfg, cid))
    assert oauth.verify_token(cfg, token) is not None

    assert oauth.delete_client(cfg, cid) is True
    assert oauth.verify_token(cfg, token) is None
    assert oauth.get_client(cfg, cid) is None
    assert oauth.delete_client(cfg, cid) is False

    oauth.ensure_local_client(cfg, env_name=cfg.default_env)
    assert oauth.delete_client(cfg, "local-stdio") is False
    assert any(
        c["client_id"] == "local-stdio" for c in oauth.list_clients(cfg)
    )


def test_global_client_token_reaches_mcp_with_default_env(tmp_path: Path) -> None:
    """A global client's token carries `env == ""` and must still reach `/mcp`."""
    app, cfg = _make_app(tmp_path)
    cid, secret = oauth.create_client(cfg, label="global")
    with TestClient(app) as client:
        token_resp = client.post(
            "/oauth/token",
            data={
                "grant_type": "client_credentials",
                "client_id": cid,
                "client_secret": secret,
            },
        )
        assert token_resp.status_code == 200, token_resp.text
        access_token = token_resp.json()["access_token"]
        info = oauth.verify_token(cfg, access_token)
        assert info is not None and info["env"] == ""

        resp = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            headers={"Authorization": f"Bearer {access_token}"},
        )
    assert resp.status_code == 200, resp.text
    assert resp.json()["result"]["tools"]


def test_mcp_keeps_working_when_config_reload_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unreadable/corrupt `config.toml` must never look like a bad token.

    Regression: `POST /mcp` reloads config from disk before dispatch and used
    to answer `401 invalid_token` for *any* reload failure. A root-owned
    `config.toml` therefore made every Google Gemini MCP request fail with
    "cannot connect to this server" right after a successful
    `/oauth/token` exchange, hiding the real file-permission problem.
    """
    app, cfg = _make_app(tmp_path)
    cid, secret = oauth.create_client(cfg, label="global")
    with TestClient(app) as client:
        token_resp = client.post(
            "/oauth/token",
            data={
                "grant_type": "client_credentials",
                "client_id": cid,
                "client_secret": secret,
            },
        )
        assert token_resp.status_code == 200, token_resp.text
        access_token = token_resp.json()["access_token"]

        def _unreadable(*_args: Any, **_kwargs: Any) -> None:
            raise PermissionError(13, "Permission denied", str(cfg.state_dir / "config.toml"))

        monkeypatch.setattr(cfg, "reload", _unreadable)
        resp = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            headers={"Authorization": f"Bearer {access_token}"},
        )
    assert resp.status_code == 200, resp.text
    assert resp.json()["result"]["tools"]


def test_scoped_client_token_resolves_to_an_allowed_env(tmp_path: Path) -> None:
    """A scoped client's empty token env never resolves to a denied env."""
    app, cfg = _make_app(tmp_path)
    cfg.create_env("alpha")
    cfg.save()
    cid, secret = oauth.create_client(cfg, allowed_envs=["alpha"])
    with TestClient(app) as client:
        token_resp = client.post(
            "/oauth/token",
            data={
                "grant_type": "client_credentials",
                "client_id": cid,
                "client_secret": secret,
            },
        )
        assert token_resp.status_code == 200, token_resp.text
        access_token = token_resp.json()["access_token"]
        resp = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "env_list", "arguments": {}},
            },
            headers={"Authorization": f"Bearer {access_token}"},
        )
    assert resp.status_code == 200, resp.text
    payload = json.loads(resp.json()["result"]["content"][0]["text"])
    assert payload["current_env"] == "alpha"
    assert payload["allowed_envs"] == ["alpha"]
    assert [e["name"] for e in payload["environments"]] == ["alpha"]


def test_env_list_handles_empty_token_env(tmp_path: Path) -> None:
    """`env_list` tolerates a global client's empty token env and still reports cleanly."""
    import asyncio

    from ghostdesk.host import mcp_env_tools

    cfg = GhostDeskConfig(state_dir=tmp_path / "state")
    cfg.ensure_dirs()
    cid, _secret = oauth.create_client(cfg)
    result = asyncio.run(mcp_env_tools.handle_env_list(cfg, env_name="", client_id=cid))
    payload = json.loads(result["content"][0]["text"])
    assert payload["current_env"] == cfg.default_env
    assert payload["allowed_envs"] == ["*"]
    assert payload["count"] >= 1
    assert payload["runtime_driver"]
    names = {e["name"] for e in payload["environments"]}
    assert cfg.default_env in names


def test_prune_disabled_clients_deletes_rows_and_credentials(tmp_path: Path) -> None:
    _app, cfg = _make_app(tmp_path)
    keep, _ = oauth.create_client(cfg, label="keep")
    disabled = [oauth.create_client(cfg, label=f"old-{i}")[0] for i in range(3)]
    for cid in disabled:
        token, _ttl = oauth.issue_token(cfg, oauth.get_client(cfg, cid))
        assert oauth.verify_token(cfg, token) is not None
        assert oauth.revoke_client(cfg, cid) is True

    assert oauth.prune_disabled_clients(cfg) == 3
    remaining = {c["client_id"] for c in oauth.list_clients(cfg, include_disabled=True)}
    assert remaining == {keep}
    assert oauth.prune_disabled_clients(cfg) == 0
    for cid in disabled:
        assert oauth.get_client(cfg, cid) is None

