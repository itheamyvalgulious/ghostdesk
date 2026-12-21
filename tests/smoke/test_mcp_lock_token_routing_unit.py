"""Unit tests for short `lock_token`-driven MCP routing and parallel subagent isolation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
import pytest

from ghostdesk.host import container as container_mod, env_lock, gateway as gw_mod, mcp_tools, oauth
from ghostdesk.host.config import GhostDeskConfig, SandboxEnvConfig
from ghostdesk.host.gateway import create_gateway_app
from ghostdesk.host.mcp_schemas import ENV_MANAGEMENT_TOOLS, TOOLS


def _cfg_with_two_envs(tmp_path: Path) -> GhostDeskConfig:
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


def _rpc_call(client: TestClient, token: str, tool_name: str, args: dict[str, Any], req_id: int = 1) -> tuple[dict[str, Any], bool]:
    resp = client.post(
        "/mcp",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": args},
        },
    )
    assert resp.status_code == 200, resp.text
    result = resp.json()["result"]
    text = result["content"][0]["text"]
    return json.loads(text), bool(result.get("isError", False))


def test_schemas_require_lock_token_on_desktop_tools_and_terminal_exec_lock_free() -> None:
    for tool in TOOLS:
        name = tool["name"]
        props = tool["inputSchema"]["properties"]
        req = tool["inputSchema"].get("required") or []
        if name in ENV_MANAGEMENT_TOOLS:
            if name == "env_select":
                assert "ttl" not in props
        elif name == "terminal_exec":
            assert "lock_token" in props, "terminal_exec lock_token should stay optional"
            assert "lock_token" not in req, "terminal_exec must not require lock_token"
            assert "env" in props, "terminal_exec should accept an optional env"
        else:
            assert "lock_token" in props, f"{name} missing lock_token property"
            assert "lock_token" in req, f"{name} missing lock_token in required"


def test_parallel_subagents_sharing_single_bearer_route_independently_via_short_lock_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _cfg_with_two_envs(tmp_path)
    cid, _ = oauth.create_client(cfg, label="opencode", allowed_envs=["*"])
    shared_bearer, _ = oauth.issue_token(cfg, {"client_id": cid, "env": "default"}, ttl=3600)

    cid_other, _ = oauth.create_client(cfg, label="other", allowed_envs=["*"])
    other_bearer, _ = oauth.issue_token(cfg, {"client_id": cid_other, "env": "default"}, ttl=3600)

    seen_calls: list[tuple[str, int, str, dict[str, Any] | None]] = []

    async def _fake_daemon(
        env: SandboxEnvConfig,
        method: str,
        path: str,
        json_body: Any = None,
        timeout: float = 65.0,
        client: Any = None,
    ) -> dict[str, Any]:
        seen_calls.append((env.name, env.daemon_port, path, json_body))
        if path == "/healthz":
            return {"ok": True, "control_mode": "ai_auto", "screen_size": [1920, 1080]}
        if path == "/desktop/windows":
            return {"ok": True, "windows": [{"id": 1, "app_id": env.name, "title": f"win-{env.name}"}]}
        return {"ok": True}

    def _fake_health(env: SandboxEnvConfig, timeout: float = 1.5) -> dict[str, Any]:
        return {"ok": True, "control_mode": "ai_auto", "screen_size": [1920, 1080]}

    monkeypatch.setattr(mcp_tools, "_daemon_request", _fake_daemon)
    monkeypatch.setattr(container_mod, "_probe_daemon_health", _fake_health)

    app = create_gateway_app(cfg)
    with TestClient(app) as client:
        # 1. Operational tool without lock_token is rejected
        no_tok, is_err = _rpc_call(client, shared_bearer, "window_list", {})
        assert is_err is True and no_tok["error"] == "lock_token_required"

        # 2. Invalid lock_token is rejected
        bad_tok, is_err = _rpc_call(client, shared_bearer, "window_list", {"lock_token": "bogus12345"})
        assert is_err is True and bad_tok["error"] == "invalid_lock_token"

        # 3. Subagent A locks default, Subagent B locks worker2 using the SAME shared_bearer
        sel_a, err_a = _rpc_call(
            client,
            shared_bearer,
            "env_select",
            {"env": "default", "agent_name": "subagent-a", "purpose": "task a"},
        )
        sel_b, err_b = _rpc_call(
            client,
            shared_bearer,
            "env_select",
            {"env": "worker2", "agent_name": "subagent-b", "purpose": "task b"},
        )
        assert err_a is False and err_b is False
        assert "access_token" not in sel_a and "access_token" not in sel_b
        tok_a = sel_a["lock_token"]
        tok_b = sel_b["lock_token"]
        assert len(tok_a) == 10 and tok_a.isalnum()
        assert len(tok_b) == 10 and tok_b.isalnum()
        assert tok_a != tok_b

        # 4. Calls with the SAME shared_bearer route strictly to the env of the presented lock_token
        seen_calls.clear()
        win_a, err_wa = _rpc_call(client, shared_bearer, "window_list", {"lock_token": tok_a})
        win_b, err_wb = _rpc_call(client, shared_bearer, "window_list", {"lock_token": tok_b})
        assert err_wa is False and err_wb is False
        assert win_a["windows"][0]["app_id"] == "default"
        assert win_b["windows"][0]["app_id"] == "worker2"
        assert ("default", 44780, "/desktop/windows", None) in seen_calls
        assert ("worker2", 44790, "/desktop/windows", None) in seen_calls

        # 5. Another client_id cannot use Subagent A's lock_token
        hijack, err_h = _rpc_call(client, other_bearer, "window_list", {"lock_token": tok_a})
        assert err_h is True and hijack["error"] == "lock_not_owned"

        # 6. Unlock both cleanly
        u_a, err_ua = _rpc_call(client, shared_bearer, "env_unlock", {"env": "default", "lock_token": tok_a})
        u_b, err_ub = _rpc_call(client, shared_bearer, "env_unlock", {"env": "worker2", "lock_token": tok_b})
        assert err_ua is False and u_a["released"] is True
        assert err_ub is False and u_b["released"] is True
        assert env_lock.get_lock_by_token(cfg, tok_a) is None


def _fake_daemon_recorder() -> tuple[list[tuple[str, Any]], Any]:
    calls: list[tuple[str, Any]] = []

    async def _fake_daemon(env, method, path, json_body=None, timeout=65.0, client=None):
        calls.append((env.name, path))
        return {"ok": True, "stdout": f"ran-on-{env.name}", "stderr": "", "returncode": 0}

    return calls, _fake_daemon


def test_terminal_exec_lock_free_without_token_routes_by_env_and_acquires_no_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _cfg_with_two_envs(tmp_path)
    cid, _ = oauth.create_client(cfg, label="opencode", allowed_envs=["*"])
    bearer, _ = oauth.issue_token(cfg, {"client_id": cid, "env": "default"}, ttl=3600)
    calls, fake_daemon = _fake_daemon_recorder()
    monkeypatch.setattr(mcp_tools, "_daemon_request", fake_daemon)

    app = create_gateway_app(cfg)
    with TestClient(app) as client:
        default_res, err = _rpc_call(client, bearer, "terminal_exec", {"command": "echo hi"})
        assert err is False and default_res["ok"] is True
        assert calls[-1] == ("default", "/desktop/terminal_exec")
        assert env_lock.get_lock(cfg, "default") is None

        explicit_res, err = _rpc_call(
            client, bearer, "terminal_exec", {"command": "echo hi", "env": "worker2"}
        )
        assert err is False and explicit_res["ok"] is True
        assert calls[-1] == ("worker2", "/desktop/terminal_exec")
        assert env_lock.get_lock(cfg, "worker2") is None
        assert env_lock.list_locks(cfg) == []


def test_terminal_exec_lock_free_succeeds_while_another_agent_holds_desktop_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _cfg_with_two_envs(tmp_path)
    cid, _ = oauth.create_client(cfg, label="opencode", allowed_envs=["*"])
    bearer, _ = oauth.issue_token(cfg, {"client_id": cid, "env": "default"}, ttl=3600)
    calls, fake_daemon = _fake_daemon_recorder()
    monkeypatch.setattr(mcp_tools, "_daemon_request", fake_daemon)

    acquired = env_lock.acquire(
        cfg, "default", "agent-holder", "agent-A", "holding desktop", lock_token="holder-lock-token"
    )
    assert acquired["ok"] is True

    app = create_gateway_app(cfg)
    with TestClient(app) as client:
        res, err = _rpc_call(client, bearer, "terminal_exec", {"command": "echo hi"})
        assert err is False and res["ok"] is True
        assert calls[-1] == ("default", "/desktop/terminal_exec")
        row = env_lock.get_lock(cfg, "default")
        assert row is not None and row["client_id"] == "agent-holder"
        assert len(env_lock.list_locks(cfg)) == 1


def test_terminal_exec_lock_free_enforces_allowed_envs_unknown_and_delete_claim(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _cfg_with_two_envs(tmp_path)
    cid, _ = oauth.create_client(cfg, label="restricted", allowed_envs=["default"])
    bearer, _ = oauth.issue_token(cfg, {"client_id": cid, "env": "default"}, ttl=3600)
    calls, fake_daemon = _fake_daemon_recorder()
    monkeypatch.setattr(mcp_tools, "_daemon_request", fake_daemon)

    app = create_gateway_app(cfg)
    with TestClient(app) as client:
        denied, err = _rpc_call(
            client, bearer, "terminal_exec", {"command": "echo hi", "env": "worker2"}
        )
        assert err is True and denied["error"] == "env_not_allowed"
        assert calls == []

        unknown, err = _rpc_call(
            client, bearer, "terminal_exec", {"command": "echo hi", "env": "nope"}
        )
        assert err is True and unknown["error"] in {"env_not_found", "env_not_allowed"}
        assert calls == []

        claim = env_lock.begin_delete(cfg, "default", "deleter")
        assert claim["ok"] is True
        claimed, err = _rpc_call(client, bearer, "terminal_exec", {"command": "echo hi"})
        assert err is True and claimed["error"] == "env_locked"
        assert calls == []


def test_terminal_exec_with_lock_token_still_routes_and_desktop_tools_stay_locked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _cfg_with_two_envs(tmp_path)
    cid, _ = oauth.create_client(cfg, label="opencode", allowed_envs=["*"])
    bearer, _ = oauth.issue_token(cfg, {"client_id": cid, "env": "default"}, ttl=3600)
    other_cid, _ = oauth.create_client(cfg, label="other", allowed_envs=["*"])
    other_bearer, _ = oauth.issue_token(cfg, {"client_id": other_cid, "env": "default"}, ttl=3600)
    calls, fake_daemon = _fake_daemon_recorder()
    monkeypatch.setattr(mcp_tools, "_daemon_request", fake_daemon)
    monkeypatch.setattr(
        container_mod,
        "_probe_daemon_health",
        lambda env, timeout=1.5: {"ok": True, "control_mode": "ai_auto"},
    )

    app = create_gateway_app(cfg)
    with TestClient(app) as client:
        sel, err = _rpc_call(
            client,
            bearer,
            "env_select",
            {"env": "worker2", "agent_name": "agent-a", "purpose": "task"},
        )
        assert err is False, sel
        tok = sel["lock_token"]

        res, err = _rpc_call(
            client, bearer, "terminal_exec", {"command": "echo hi", "lock_token": tok}
        )
        assert err is False and res["ok"] is True
        assert calls[-1] == ("worker2", "/desktop/terminal_exec")

        for tool, args in [
            ("click", {"x": 1, "y": 1}),
            ("screenshot", {}),
            ("browser_open", {"url": "https://example.com"}),
            ("observe", {"mode": "auto"}),
        ]:
            unlocked, err = _rpc_call(client, bearer, tool, args)
            assert err is True and unlocked["error"] == "lock_token_required", (tool, unlocked)
            foreign, err = _rpc_call(client, other_bearer, tool, {**args, "lock_token": tok})
            assert err is True and foreign["error"] == "lock_not_owned", (tool, foreign)

        unlocked_term, err = _rpc_call(
            client, other_bearer, "terminal_exec", {"command": "echo hi", "env": "worker2"}
        )
        assert err is False and unlocked_term["ok"] is True
