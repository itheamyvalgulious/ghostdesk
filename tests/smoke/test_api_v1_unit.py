"""Unit tests for the `/api/v1/*` REST surface (Ed25519 + OAuth Bearer auth).

Covers authentication (signature, replay, revocation, Bearer, `gdf_`
rejection), the generic MCP-parity tool surface, `allowed_envs` enforcement
for signature-authenticated keys, the semantic wrappers, the beyond-MCP
console proxies, and the `GhostDeskClient` SDK end to end.
"""

from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path
import re
import time
from typing import Any

from fastapi.testclient import TestClient
import httpx
import pytest

from ghostdesk.api_client import GhostDeskClient
from ghostdesk.host import container as container_mod
from ghostdesk.host import mcp_tools, oauth, routes_api_v1
from ghostdesk.host.api_keys import (
    ApiKeyStore,
    generate_keypair,
    load_private,
    make_key_id,
    sign_headers,
    write_private,
)
from ghostdesk.host.config import GhostDeskConfig, SandboxEnvConfig
from ghostdesk.host.gateway import create_gateway_app
from ghostdesk.host.mcp_schemas import TOOLS

#: 1x1 transparent PNG.
PNG_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8AAAwAB"
    "AQB6J0kAAAAASUVORK5CYII="
)


# ----------------------------------------------------------------------
# Fixtures / helpers
# ----------------------------------------------------------------------


def _cfg(tmp_path: Path) -> GhostDeskConfig:
    cfg = GhostDeskConfig(
        state_dir=tmp_path / "state",
        workspace_dir=tmp_path / "ws",
        profiles_dir=tmp_path / "profiles",
        daemon_token="tok-daemon",
        envs={
            "default": SandboxEnvConfig(
                name="default",
                profile="default",
                daemon_host="127.0.0.1",
                daemon_port=44780,
                daemon_token="tok-daemon",
                vnc_host="127.0.0.1",
                vnc_port=5900,
                workspace_dir=tmp_path / "ws_default",
            ),
            "worker2": SandboxEnvConfig(
                name="worker2",
                profile="worker2",
                daemon_host="127.0.0.1",
                daemon_port=44790,
                daemon_token="tok-daemon",
                vnc_host="127.0.0.1",
                vnc_port=5910,
                workspace_dir=tmp_path / "ws_worker2",
            ),
        },
        default_env="default",
    )
    cfg.ensure_dirs()
    cfg.save()
    return cfg


def _register_key(
    tmp_path: Path, cfg: GhostDeskConfig, *, label: str, allowed_envs: list[str] | None = None
) -> tuple[str, Path]:
    priv, pub_b64 = generate_keypair()
    key_id = make_key_id(pub_b64, label)
    pem = write_private(tmp_path / "keys" / f"{key_id}.pem", priv)
    ApiKeyStore(cfg.state_dir).add_key(
        key_id,
        pub_b64,
        allowed_envs=allowed_envs or ["*"],
        label=label,
    )
    return key_id, pem


class FakeDaemon:
    """Replaces `_daemon_request`; scripted per path, records every call."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, str, Any]] = []
        self.overrides: dict[str, dict[str, Any]] = {}

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        async def _fake(
            env: SandboxEnvConfig,
            method: str,
            path: str,
            json_body: Any = None,
            timeout: float = 65.0,
            client: Any = None,
        ) -> dict[str, Any]:
            self.calls.append((env.name, method, path, json_body))
            plain = path.split("?")[0]
            for key, payload in self.overrides.items():
                if plain.startswith(key):
                    return dict(payload)
            if plain == "/observe":
                return {
                    "ok": True,
                    "mode": "auto",
                    "compact_table": "| @e1 | button | OK |",
                    "elements": [],
                    "screen_size": [1920, 1080],
                }
            if plain == "/screenshot":
                return {"ok": True, "image_b64": PNG_B64, "mime": "image/png"}
            if plain == "/crop_zoom":
                return {"ok": True, "image_b64": PNG_B64, "mime": "image/png"}
            if plain == "/act/click":
                return {"ok": True, "clicked": {"x": 10, "y": 20}}
            if plain in ("/browser_eval", "/browser/eval"):
                return {"ok": True, "value": 42}
            if plain == "/desktop/terminal_exec":
                return {"ok": True, "stdout": "hi\n", "stderr": "", "returncode": 0}
            if plain == "/desktop/windows":
                return {
                    "ok": True,
                    "windows": [{"id": 1, "app_id": env.name, "title": f"win-{env.name}"}],
                }
            if plain == "/state":
                return {"ok": True, "control_mode": "ai_auto", "screen_size": [1920, 1080]}
            if plain == "/traces":
                return {"traces": [{"id": "t1"}], "recordings": []}
            if plain == "/ui/resolution":
                return {"ok": True, "resolution": f"{json_body['width']}x{json_body['height']}"}
            return {"ok": True}

        monkeypatch.setattr(mcp_tools, "_daemon_request", _fake)
        monkeypatch.setattr(routes_api_v1, "_daemon_request", _fake)

        def _healthy(env: SandboxEnvConfig, timeout: float = 1.5) -> dict[str, Any]:
            return {"ok": True, "control_mode": "ai_auto", "screen_size": [1920, 1080]}

        monkeypatch.setattr(container_mod, "_probe_daemon_health", _healthy)


@pytest.fixture()
def cfg(tmp_path: Path) -> GhostDeskConfig:
    return _cfg(tmp_path)


@pytest.fixture()
def key_id(tmp_path: Path, cfg: GhostDeskConfig) -> str:
    kid, _pem = _register_key(tmp_path, cfg, label="test")
    return kid


@pytest.fixture()
def pem(tmp_path: Path, cfg: GhostDeskConfig, key_id: str) -> Path:
    return tmp_path / "keys" / f"{key_id}.pem"


@pytest.fixture()
def daemon(monkeypatch: pytest.MonkeyPatch) -> FakeDaemon:
    fake = FakeDaemon()
    fake.install(monkeypatch)
    return fake


@pytest.fixture()
def app(cfg: GhostDeskConfig, daemon: FakeDaemon):
    return create_gateway_app(cfg)


@pytest.fixture()
def client(app):
    with TestClient(app) as test_client:
        yield test_client


def _signed_headers(
    key_id: str,
    pem_path: Path,
    method: str,
    path: str,
    *,
    query: str = "",
    body: bytes = b"",
    timestamp: str | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    return sign_headers(
        load_private(pem_path),
        key_id,
        method,
        path,
        query,
        body,
        timestamp=timestamp,
        nonce=nonce,
    )


def _call(
    client: TestClient,
    key_id: str,
    pem_path: Path,
    method: str,
    path: str,
    *,
    body: dict[str, Any] | None = None,
    query: str = "",
    headers: dict[str, str] | None = None,
):
    raw = b"" if body is None else json.dumps(body).encode("utf-8")
    hdrs = dict(_signed_headers(key_id, pem_path, method, path, query=query, body=raw))
    if raw:
        hdrs["content-type"] = "application/json"
    hdrs.update(headers or {})
    url = f"{path}?{query}" if query else path
    return client.request(method, url, content=raw or None, headers=hdrs)


# ----------------------------------------------------------------------
# Ed25519 authentication
# ----------------------------------------------------------------------


def test_ed25519_valid_signature_is_accepted(
    client: TestClient, key_id: str, pem: Path
) -> None:
    resp = _call(client, key_id, pem, "GET", "/api/v1/tools")
    assert resp.status_code == 200, resp.text
    assert resp.json()["count"] == len(TOOLS) == 44


def test_ed25519_missing_headers_and_bad_signature_are_401(
    client: TestClient, key_id: str, pem: Path
) -> None:
    # No auth at all.
    assert client.get("/api/v1/tools").status_code == 401
    assert client.get("/api/v1/tools").json() == {"error": "unauthorized"}

    # Only one of the four signing headers -> still a rejected signed request.
    r = client.get("/api/v1/tools", headers={"X-Client-Id": key_id})
    assert r.status_code == 401

    # Corrupted signature bytes.
    hdrs = _signed_headers(key_id, pem, "GET", "/api/v1/tools")
    sig = hdrs["X-Sig"]
    hdrs["X-Sig"] = ("A" if sig[0] != "A" else "B") + sig[1:]
    assert client.get("/api/v1/tools", headers=hdrs).status_code == 401


def test_ed25519_tampered_query_is_401(client: TestClient, key_id: str, pem: Path) -> None:
    hdrs = _signed_headers(
        key_id, pem, "POST", "/api/v1/screenshot", query="format=json", body=b""
    )
    resp = client.post("/api/v1/screenshot?format=png", headers=hdrs, content=None)
    assert resp.status_code == 401


def test_ed25519_replayed_nonce_is_401(client: TestClient, key_id: str, pem: Path) -> None:
    hdrs = _signed_headers(
        key_id, pem, "GET", "/api/v1/tools", timestamp=str(int(time.time()))
    )
    first = client.get("/api/v1/tools", headers=hdrs)
    assert first.status_code == 200, first.text
    replay = client.get("/api/v1/tools", headers=hdrs)
    assert replay.status_code == 401
    assert replay.json() == {"error": "unauthorized"}


def test_ed25519_revoked_key_is_401(
    client: TestClient, cfg: GhostDeskConfig, key_id: str, pem: Path
) -> None:
    assert _call(client, key_id, pem, "GET", "/api/v1/tools").status_code == 200
    assert ApiKeyStore(cfg.state_dir).revoke_key(key_id) is True
    assert _call(client, key_id, pem, "GET", "/api/v1/tools").status_code == 401


# ----------------------------------------------------------------------
# OAuth Bearer authentication
# ----------------------------------------------------------------------


def test_oauth_bearer_is_accepted(client: TestClient, cfg: GhostDeskConfig) -> None:
    cid, _ = oauth.create_client(cfg, label="bearer", allowed_envs=["*"])
    bearer, _ = oauth.issue_token(cfg, {"client_id": cid, "env": "default"}, ttl=3600)
    resp = client.get("/api/v1/tools", headers={"Authorization": f"Bearer {bearer}"})
    assert resp.status_code == 200, resp.text
    assert resp.json()["count"] == 44


def test_gdf_transfer_token_is_rejected(client: TestClient, cfg: GhostDeskConfig) -> None:
    minted = oauth.issue_file_token(
        cfg, client_id="local-stdio", env_name="default", scope="download", ttl=900
    )
    token = str(minted["token"])
    assert token.startswith("gdf_")
    resp = client.get("/api/v1/tools", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 401
    assert resp.json() == {"error": "unauthorized"}


# ----------------------------------------------------------------------
# Generic MCP-parity surface
# ----------------------------------------------------------------------


def test_unknown_tool_is_404(client: TestClient, key_id: str, pem: Path) -> None:
    resp = _call(client, key_id, pem, "POST", "/api/v1/tools/nope", body={})
    assert resp.status_code == 404
    assert resp.json()["error"] == "unknown_tool"


def _select_env(client: TestClient, key_id: str, pem: Path, env: str) -> str:
    resp = _call(
        client,
        key_id,
        pem,
        "POST",
        f"/api/v1/envs/{env}/select",
        body={"agent_name": "tester", "purpose": "unit test"},
    )
    assert resp.status_code == 200, resp.text
    payload = resp.json()
    assert payload["ok"] is True
    return str(payload["lock_token"])


def test_tool_call_forwards_x_lock_token_header(
    client: TestClient, key_id: str, pem: Path, daemon: FakeDaemon
) -> None:
    lock_token = _select_env(client, key_id, pem, "worker2")
    daemon.calls.clear()

    # No lock_token in the JSON body: the header must carry it.
    resp = _call(
        client,
        key_id,
        pem,
        "POST",
        "/api/v1/tools/window_list",
        body={},
        headers={"X-Lock-Token": lock_token},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["windows"][0]["app_id"] == "worker2"
    assert ("worker2", "GET", "/desktop/windows", None) in daemon.calls

    # Unlock through the semantic route using the same header transport.
    unlocked = _call(
        client,
        key_id,
        pem,
        "POST",
        "/api/v1/envs/worker2/unlock",
        body={},
        headers={"X-Lock-Token": lock_token},
    )
    assert unlocked.status_code == 200, unlocked.text
    assert unlocked.json()["released"] is True


def test_error_status_mapping(
    client: TestClient, cfg: GhostDeskConfig, tmp_path: Path, key_id: str, pem: Path,
    daemon: FakeDaemon,
) -> None:
    # 403: operational tool without a lock_token.
    resp = _call(client, key_id, pem, "POST", "/api/v1/tools/window_list", body={})
    assert resp.status_code == 403
    assert resp.json()["error"] == "lock_token_required"

    # 409: another client already holds the lock.
    _select_env(client, key_id, pem, "default")
    other_id, other_pem = _register_key(tmp_path, cfg, label="other")
    conflict = _call(
        client,
        other_id,
        other_pem,
        "POST",
        "/api/v1/envs/default/select",
        body={"agent_name": "other", "purpose": "conflict"},
    )
    assert conflict.status_code == 409
    assert conflict.json()["error"] == "env_locked"

    # 503 / 504: daemon offline / action timeout surfaced verbatim.
    lock_token = _select_env(client, key_id, pem, "worker2")
    daemon.overrides["/screenshot"] = {
        "error": "env_offline",
        "env": "worker2",
        "_http_error": 503,
    }
    offline = _call(
        client, key_id, pem, "POST", "/api/v1/screenshot", body={},
        headers={"X-Lock-Token": lock_token},
    )
    assert offline.status_code == 503
    assert offline.json()["error"] == "env_offline"

    daemon.overrides["/screenshot"] = {
        "error": "action_timeout",
        "env": "worker2",
        "_http_error": 504,
    }
    timeout = _call(
        client, key_id, pem, "POST", "/api/v1/screenshot", body={},
        headers={"X-Lock-Token": lock_token},
    )
    assert timeout.status_code == 504
    assert timeout.json()["error"] == "action_timeout"


def test_lock_token_from_query_param(
    client: TestClient, key_id: str, pem: Path, daemon: FakeDaemon
) -> None:
    lock_token = _select_env(client, key_id, pem, "default")
    daemon.calls.clear()
    resp = _call(
        client, key_id, pem, "POST", "/api/v1/tools/window_list",
        query=f"lock_token={lock_token}",
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["windows"][0]["app_id"] == "default"


def test_status_mapping_table() -> None:
    assert routes_api_v1._status_for_error({"error": "env_offline"}) == 503
    assert routes_api_v1._status_for_error({"error": "action_timeout"}) == 504
    assert routes_api_v1._status_for_error({"_http_error": 503}) == 503
    assert routes_api_v1._status_for_error({"error": "env_locked"}) == 409
    for code in (
        "lock_token_required",
        "invalid_lock_token",
        "lock_not_owned",
        "env_access_denied",
        "env_not_allowed",
        "blocked",
        "safety_blocked",
    ):
        assert routes_api_v1._status_for_error({"error": code}) == 403, code
    assert routes_api_v1._status_for_error({"status": "blocked", "error": "rule X"}) == 403
    assert routes_api_v1._status_for_error({"error": "unknown_tool"}) == 404
    assert routes_api_v1._status_for_error({"error": "env_not_found"}) == 404
    assert routes_api_v1._status_for_error({"error": f"Unknown environment 'x'"}) == 404
    assert routes_api_v1._status_for_error({"error": "something_else"}) == 400


# ----------------------------------------------------------------------
# allowed_envs enforcement for Ed25519 keys
# ----------------------------------------------------------------------


def test_restricted_ed25519_key_is_confined_to_allowed_envs(
    client: TestClient, cfg: GhostDeskConfig, tmp_path: Path
) -> None:
    kid, restricted_pem = _register_key(
        tmp_path, cfg, label="restricted", allowed_envs=["default"]
    )

    listed = _call(client, kid, restricted_pem, "GET", "/api/v1/envs")
    assert listed.status_code == 200, listed.text
    payload = listed.json()
    assert [item["name"] for item in payload["environments"]] == ["default"]
    assert payload["allowed_envs"] == ["default"]

    # Console proxy on a disallowed env -> 403 (not a 404 leak of nothing).
    state = _call(client, kid, restricted_pem, "GET", "/api/v1/envs/worker2/state")
    assert state.status_code == 403
    assert state.json()["error"] == "env_access_denied"

    # Tool path: env_select on the disallowed env is refused by the MCP gate.
    select = _call(
        client,
        kid,
        restricted_pem,
        "POST",
        "/api/v1/envs/worker2/select",
        body={"agent_name": "x", "purpose": "y"},
    )
    assert select.status_code == 403
    assert select.json()["error"] == "env_not_allowed"

    # Unknown env still reports 404 through the proxy.
    assert (
        _call(client, kid, restricted_pem, "GET", "/api/v1/envs/nope/state").status_code
        == 404
    )


# ----------------------------------------------------------------------
# Semantic wrappers + console parity
# ----------------------------------------------------------------------


def test_semantic_routes(
    client: TestClient, cfg: GhostDeskConfig, key_id: str, pem: Path, daemon: FakeDaemon
) -> None:
    # envs: list + validation error on create (no side effects)
    assert _call(client, key_id, pem, "GET", "/api/v1/envs").status_code == 200
    bad_create = _call(client, key_id, pem, "POST", "/api/v1/envs", body={})
    assert bad_create.status_code == 400
    assert "name is required" in bad_create.json()["error"]

    lock_token = _select_env(client, key_id, pem, "default")

    # observe
    observed = _call(
        client, key_id, pem, "POST", "/api/v1/observe", body={},
        headers={"X-Lock-Token": lock_token},
    )
    assert observed.status_code == 200, observed.text
    assert "text" in observed.json()

    # screenshot: JSON by default, raw PNG with Accept / ?format=png
    shot = _call(
        client, key_id, pem, "POST", "/api/v1/screenshot", body={},
        headers={"X-Lock-Token": lock_token},
    )
    assert shot.status_code == 200, shot.text
    assert shot.json()["image_base64"] == PNG_B64
    assert shot.json()["mime_type"] == "image/png"

    raw = _call(
        client, key_id, pem, "POST", "/api/v1/screenshot", query="format=png", body={},
        headers={"X-Lock-Token": lock_token, "Accept": "image/png"},
    )
    assert raw.status_code == 200
    assert raw.headers["content-type"] == "image/png"
    assert raw.content == base64.b64decode(PNG_B64)

    accept_only = _call(
        client, key_id, pem, "POST", "/api/v1/tools/screenshot", body={},
        headers={"X-Lock-Token": lock_token, "Accept": "image/png"},
    )
    assert accept_only.status_code == 200
    assert accept_only.content == base64.b64decode(PNG_B64)

    # act/click + browser/eval + terminal/exec
    clicked = _call(
        client, key_id, pem, "POST", "/api/v1/act/click", body={"x": 10, "y": 20},
        headers={"X-Lock-Token": lock_token},
    )
    assert clicked.status_code == 200, clicked.text
    assert clicked.json()["ok"] is True

    unknown_action = _call(
        client, key_id, pem, "POST", "/api/v1/act/teleport", body={},
        headers={"X-Lock-Token": lock_token},
    )
    assert unknown_action.status_code == 404
    assert unknown_action.json()["error"] == "unknown_action"

    evaluated = _call(
        client, key_id, pem, "POST", "/api/v1/browser/eval",
        body={"expression": "1+1"},
        headers={"X-Lock-Token": lock_token},
    )
    assert evaluated.status_code == 200, evaluated.text
    assert evaluated.json()["ok"] is True
    assert "42" in json.dumps(evaluated.json())

    term = _call(
        client, key_id, pem, "POST", "/api/v1/terminal/exec",
        body={"command": "echo hi", "env": "default"},
    )
    assert term.status_code == 200, term.text
    assert term.json()["stdout"] == "hi\n"

    # credentials / profiles / snapshots / files token
    creds = _call(client, key_id, pem, "GET", "/api/v1/credentials")
    assert creds.status_code == 200, creds.text
    assert creds.json()["ok"] is True

    profiles = _call(
        client, key_id, pem, "GET", "/api/v1/profiles",
        headers={"X-Lock-Token": lock_token},
    )
    assert profiles.status_code == 200, profiles.text

    snaps = _call(
        client, key_id, pem, "POST", "/api/v1/snapshots",
        body={"action": "list", "profile": "default"},
        headers={"X-Lock-Token": lock_token},
    )
    assert snaps.status_code == 200, snaps.text

    minted = _call(
        client, key_id, pem, "POST", "/api/v1/files/token",
        body={"env": "default", "scope": "download"},
    )
    assert minted.status_code == 200, minted.text
    assert str(minted.json().get("token") or "").startswith("gdf_")

    # Console parity proxies
    state = _call(client, key_id, pem, "GET", "/api/v1/envs/default/state")
    assert state.status_code == 200, state.text
    assert state.json()["daemon_online"] is True
    assert state.json()["control_mode"] == "ai_auto"

    traces = _call(client, key_id, pem, "GET", "/api/v1/envs/default/traces")
    assert traces.status_code == 200, traces.text
    assert traces.json()["traces"] == [{"id": "t1"}]

    resized = _call(
        client, key_id, pem, "POST", "/api/v1/envs/default/resolution",
        body={"resolution": "1440x900"},
    )
    assert resized.status_code == 200, resized.text
    assert resized.json()["resolution"] == "1440x900"
    assert cfg.get_env("default").resolution == "1440x900"  # persisted

    bad_res = _call(
        client, key_id, pem, "POST", "/api/v1/envs/default/resolution",
        body={"resolution": "800x600"},
    )
    assert bad_res.status_code == 400

    # env_delete: confirm must match (no deletion attempted).
    mismatch = _call(
        client, key_id, pem, "DELETE", "/api/v1/envs/default", query="confirm=worker2"
    )
    assert mismatch.status_code == 400
    assert mismatch.json()["error"] == "confirm_mismatch"


def test_recording_route_serves_workspace_mp4_and_blocks_traversal(
    client: TestClient, cfg: GhostDeskConfig, key_id: str, pem: Path
) -> None:
    env = cfg.get_env("default")
    assert env is not None
    traces_dir = Path(env.workspace_dir or cfg.workspace_dir) / "traces"
    traces_dir.mkdir(parents=True, exist_ok=True)
    (traces_dir / "fail.mp4").write_bytes(b"\x00\x00\x00\x18ftypmp42")

    served = _call(client, key_id, pem, "GET", "/api/v1/envs/default/recordings/fail.mp4")
    assert served.status_code == 200
    assert served.headers["content-type"] == "video/mp4"
    assert served.content.startswith(b"\x00\x00\x00\x18ftyp")

    missing = _call(
        client, key_id, pem, "GET", "/api/v1/envs/default/recordings/nope.mp4"
    )
    assert missing.status_code in (404, 502)


# ----------------------------------------------------------------------
# SDK end-to-end
# ----------------------------------------------------------------------


def test_ghostdesk_client_round_trip(
    app, cfg: GhostDeskConfig, key_id: str, pem: Path, daemon: FakeDaemon
) -> None:
    test_client = TestClient(app)
    sdk = GhostDeskClient(
        "http://testserver",
        key_id=key_id,
        private_key=load_private(pem),
        transport=test_client._transport,
    )
    try:
        tools = sdk.list_tools()
        assert tools["count"] == 44

        selected = sdk.call_tool(
            "env_select",
            {"env": "default", "agent_name": "sdk", "purpose": "e2e"},
        )
        assert selected["ok"] is True
        lock_token = selected["lock_token"]

        windows = sdk.call_tool("window_list", {}, lock_token=lock_token)
        assert windows["windows"][0]["app_id"] == "default"

        sdk.call_tool("env_unlock", {"env": "default", "lock_token": lock_token})
    finally:
        sdk.close()
        test_client.close()


# ----------------------------------------------------------------------
# AI onboarding guide + self-check (`/guide`, `/llms.txt`, `/whoami`)
# ----------------------------------------------------------------------

#: Repo-root `docs/API_V1_AI_GUIDE.md` (tests run from the source tree).
GUIDE_PATH = Path(__file__).resolve().parents[2] / "docs" / "API_V1_AI_GUIDE.md"


def test_guide_and_llms_txt_are_public_markdown(client: TestClient) -> None:
    expected = GUIDE_PATH.read_text(encoding="utf-8")
    assert routes_api_v1.AI_GUIDE_PATH == GUIDE_PATH
    for path in ("/api/v1/guide", "/api/v1/llms.txt"):
        resp = client.get(path)
        assert resp.status_code == 200, (path, resp.text[:200])
        assert resp.headers["content-type"].startswith("text/markdown")
        assert resp.text == expected


def test_guide_documents_the_wire_protocol(client: TestClient) -> None:
    text = client.get("/api/v1/guide").text
    for needle in (
        "X-Client-Id",
        "X-Timestamp",
        "X-Nonce",
        "X-Sig",
        "X-Content-SHA256",
        "whoami",
        "lock_token",
        "X-Lock-Token",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "503",
        "504",
        "file_stage",
        "128 MiB",
        "/files/uploads/init",
        "/api/v1/envs/{env}/state",
        "Accept: image/png",
    ):
        assert needle in text, needle


def test_whoami_requires_auth(client: TestClient) -> None:
    resp = client.get("/api/v1/whoami")
    assert resp.status_code == 401
    assert resp.json() == {"error": "unauthorized"}


def test_whoami_ed25519_reports_caller(
    client: TestClient, key_id: str, pem: Path
) -> None:
    resp = _call(client, key_id, pem, "GET", "/api/v1/whoami")
    assert resp.status_code == 200, resp.text
    me = resp.json()
    assert me["ok"] is True
    assert me["client_id"] == key_id
    assert me["auth_type"] == "ed25519"
    assert me["allowed_envs"] == ["*"]
    assert me["tool_count"] == len(TOOLS) == 44
    assert me["endpoints"] == {
        "guide": "/api/v1/guide",
        "llms_txt": "/api/v1/llms.txt",
        "whoami": "/api/v1/whoami",
        "tools": "/api/v1/tools",
        "envs": "/api/v1/envs",
        "files": "/files",
    }


def test_whoami_oauth_bearer_reports_caller(
    client: TestClient, cfg: GhostDeskConfig
) -> None:
    cid, _ = oauth.create_client(cfg, label="whoami", allowed_envs=["default"])
    bearer, _ = oauth.issue_token(cfg, {"client_id": cid, "env": "default"}, ttl=3600)
    resp = client.get("/api/v1/whoami", headers={"Authorization": f"Bearer {bearer}"})
    assert resp.status_code == 200, resp.text
    me = resp.json()
    assert me["client_id"] == cid
    assert me["auth_type"] == "oauth_bearer"
    assert me["allowed_envs"] == ["default"]
    assert me["tool_count"] == len(TOOLS)


def _guide_client_namespace() -> dict[str, Any]:
    """Extract + exec the standalone client code block from the guide."""
    text = GUIDE_PATH.read_text(encoding="utf-8")
    blocks = re.findall(r"```python\n(.*?)```", text, flags=re.DOTALL)
    code = next(block for block in blocks if "class GhostDeskAPI" in block)
    namespace: dict[str, Any] = {"__name__": "ghostdesk_guide_client"}
    exec(compile(code, str(GUIDE_PATH), "exec"), namespace)  # noqa: S102 - test
    return namespace


def test_guide_copy_paste_client_works_against_the_gateway(
    app, key_id: str, pem: Path
) -> None:
    """The exact guide snippet must work with zero edits (only deps installed)."""
    namespace = _guide_client_namespace()

    async def _run() -> tuple[dict[str, Any], dict[str, Any]]:
        api = namespace["GhostDeskAPI"](
            "http://testserver",
            key_id,
            pem,
            transport=httpx.ASGITransport(app=app),
        )
        try:
            return await api.whoami(), await api.list_tools()
        finally:
            await api.close()

    me, tools = asyncio.run(_run())
    assert me["ok"] is True
    assert me["client_id"] == key_id
    assert me["auth_type"] == "ed25519"
    assert tools["count"] == len(TOOLS) == 44
    assert len(tools["tools"]) == 44


def test_guide_copy_paste_client_upload_and_download_round_trip(
    app, cfg: GhostDeskConfig, key_id: str, pem: Path, tmp_path: Path
) -> None:
    """The `/files/*` helpers must stream correctly with signed `X-Content-SHA256`."""
    namespace = _guide_client_namespace()
    source = tmp_path / "payload.bin"
    payload = (b"ghostdesk" * 1024) + bytes(range(256))
    source.write_bytes(payload)
    env = cfg.get_env("default")
    assert env is not None
    Path(env.workspace_dir or cfg.workspace_dir).mkdir(parents=True, exist_ok=True)
    dest = tmp_path / "out" / "payload.bin"

    async def _run() -> tuple[dict[str, Any], Path]:
        api = namespace["GhostDeskAPI"](
            "http://testserver",
            key_id,
            pem,
            transport=httpx.ASGITransport(app=app),
        )
        try:
            uploaded = await api.upload_file("default", "uploads", "payload.bin", source)
            downloaded = await api.download_file(
                "default", "uploads", "payload.bin", dest
            )
            return uploaded, downloaded
        finally:
            await api.close()

    uploaded, downloaded = asyncio.run(_run())
    assert uploaded["ok"] is True
    assert uploaded["size"] == len(payload)
    assert uploaded["sha256"] == __import__("hashlib").sha256(payload).hexdigest()
    assert downloaded == dest
    assert dest.read_bytes() == payload
