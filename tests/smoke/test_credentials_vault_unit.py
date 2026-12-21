"""Unit tests for cross-env Browser Credential Vault (domain utils, SQLite store, Pipe CDP auth export/import, MCP, WebUI API, and CLI)."""

from __future__ import annotations

import json
import stat
import time
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
import pytest

from ghostdesk.domain_utils import (
    domain_matches,
    extract_base_domain,
    normalize_domains,
    normalize_site_url,
)
from ghostdesk.host import cli as cli_mod, container as container_mod, credentials as creds_mod, gateway as gw_mod, mcp_tools, oauth
from ghostdesk.host.config import GhostDeskConfig, SandboxEnvConfig
from ghostdesk.host.gateway import create_gateway_app
from ghostdesk.host.mcp_schemas import ENV_MANAGEMENT_TOOLS, TOOLS
from ghostdesk.sandbox.browser.adapter import BrowserAdapter


def _make_cfg(tmp_path: Path) -> GhostDeskConfig:
    cfg = GhostDeskConfig(
        state_dir=tmp_path / "state",
        workspace_dir=tmp_path / "ws",
        profiles_dir=tmp_path / "profiles",
        daemon_token="tok-daemon-secret",
        envs={
            "default": SandboxEnvConfig(
                name="default",
                profile="default",
                daemon_host="127.0.0.1",
                daemon_port=44780,
                daemon_token="tok-daemon-secret",
                vnc_host="127.0.0.1",
                vnc_port=5900,
                workspace_dir=tmp_path / "ws_default",
            ),
            "worker2": SandboxEnvConfig(
                name="worker2",
                profile="worker2",
                daemon_host="127.0.0.1",
                daemon_port=44790,
                daemon_token="tok-daemon-secret",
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


def _rpc_call(
    client: TestClient, token: str, tool_name: str, args: dict[str, Any], req_id: int = 1
) -> tuple[dict[str, Any], bool]:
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
    res = resp.json()["result"]
    return json.loads(res["content"][0]["text"]), bool(res.get("isError", False))


# ---------------------------------------------------------------------------
# 1. Domain utils & SQLite Vault CRUD / zero-leak invariants
# ---------------------------------------------------------------------------


def test_domain_utils_base_domain_and_spoof_resistance() -> None:
    assert extract_base_domain("https://oc.sjtu.edu.cn/courses") == "sjtu.edu.cn"
    assert extract_base_domain("www.zhihu.com") == "zhihu.com"
    assert extract_base_domain("news.bbc.co.uk:8443") == "bbc.co.uk"
    assert extract_base_domain("http://127.0.0.1:8080/login") == "127.0.0.1"
    assert extract_base_domain("localhost:3000") == "localhost"
    assert normalize_site_url("zhihu.com/hot") == "https://zhihu.com/hot"
    assert normalize_domains(None, fallback_site="https://oc.sjtu.edu.cn") == ["sjtu.edu.cn"]

    assert domain_matches(".zhihu.com", ["zhihu.com"]) is True
    assert domain_matches("www.zhihu.com", ["zhihu.com"]) is True
    assert domain_matches("evilzhihu.com", ["zhihu.com"]) is False
    assert domain_matches("oc.sjtu.edu.cn", ["sjtu.edu.cn"]) is True


def test_credential_vault_crud_permissions_and_zero_plaintext_leak(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    secret_cookie = "super-secret-session-cookie-value-XYZ"
    secret_ls_tok = "eyJhbGciOiJIUzI1NiJ9.secret_jwt_payload"

    future_exp = time.time() + 7200
    saved = creds_mod.save_credential(
        cfg,
        title="SJTU Canvas",
        site="https://oc.sjtu.edu.cn",
        account="student01",
        tags=["school", "canvas"],
        notes="fall semester",
        source_env="env-a",
        payload={
            "cookies": [
                {
                    "name": "canvas_session",
                    "value": secret_cookie,
                    "domain": ".oc.sjtu.edu.cn",
                    "path": "/",
                    "httpOnly": True,
                    "secure": True,
                    "expires": future_exp,
                },
                {
                    "name": "session_only_tok",
                    "value": "ephemeral",
                    "domain": "oc.sjtu.edu.cn",
                    "path": "/",
                    "session": True,
                },
            ],
            "origins": [
                {
                    "origin": "https://oc.sjtu.edu.cn",
                    "local_storage": {"auth_token": secret_ls_tok},
                    "session_storage": {},
                }
            ],
        },
    )

    mode = stat.S_IMODE(cfg.credentials_db_path.stat().st_mode)
    assert mode == 0o600
    assert saved["id"].startswith("cred_")
    assert saved["title"] == "SJTU Canvas"
    assert saved["account"] == "student01"
    assert saved["domains"] == ["sjtu.edu.cn"]
    assert saved["cookie_count"] == 2
    assert saved["storage_origins"] == ["https://oc.sjtu.edu.cn"]
    assert saved["expiry_status"] == "expiring_soon"  # 7200s <= 86400s
    assert saved["has_session_cookies"] is True
    assert "payload" not in saved and "payload_json" not in saved
    assert secret_cookie not in json.dumps(saved)
    assert secret_ls_tok not in json.dumps(saved)

    # Filter queries & metadata update
    assert len(creds_mod.list_credentials(cfg, query="student01")) == 1
    assert len(creds_mod.list_credentials(cfg, domain="oc.sjtu.edu.cn")) == 1
    assert len(creds_mod.list_credentials(cfg, tag="canvas")) == 1
    assert len(creds_mod.list_credentials(cfg, query="nonexistent")) == 0

    updated = creds_mod.update_credential(cfg, saved["id"], title="Canvas Main", notes="updated")
    assert updated is not None and updated["title"] == "Canvas Main" and updated["notes"] == "updated"

    # Mark used increments use_count and sets last_used_at
    used = creds_mod.mark_credential_used(cfg, saved["id"])
    assert used is not None and used["use_count"] == 1 and used["last_used_at"] is not None

    # In-place refresh preserves use_count & account when omitted
    refreshed = creds_mod.save_credential(
        cfg,
        credential_id=saved["id"],
        payload={
            "cookies": [
                {
                    "name": "canvas_session",
                    "value": "refreshed-val",
                    "domain": ".oc.sjtu.edu.cn",
                    "expires": time.time() + 10 * 86400,
                }
            ],
            "origins": [],
        },
    )
    assert refreshed["id"] == saved["id"]
    assert refreshed["use_count"] == 1
    assert refreshed["account"] == "student01"
    assert refreshed["expiry_status"] == "valid"

    # Expired credential status
    expired = creds_mod.save_credential(
        cfg,
        title="Old Login",
        site="https://example.com",
        payload={
            "cookies": [{"name": "sid", "value": "old", "domain": "example.com", "expires": time.time() - 60}],
            "origins": [],
        },
    )
    assert expired["expiry_status"] == "expired"
    assert creds_mod.delete_credential(cfg, expired["id"]) is True
    assert creds_mod.get_credential(cfg, expired["id"]) is None


# ---------------------------------------------------------------------------
# 2. BrowserAuthMixin (Fake Pipe CDP, zero Runtime.enable)
# ---------------------------------------------------------------------------


class _FakePipeCDP:
    def __init__(self) -> None:
        self.is_connected = True
        self.sent_methods_log: list[str] = []
        self.calls: list[tuple[str, dict[str, Any], str | None]] = []
        self.cookies: list[dict[str, Any]] = [
            {
                "name": "z_c0",
                "value": "zhihu-httponly-secret",
                "domain": ".zhihu.com",
                "path": "/",
                "httpOnly": True,
                "secure": True,
                "sameSite": "Lax",
                "expires": time.time() + 86400 * 7,
            },
            {
                "name": "other_site",
                "value": "unrelated-secret",
                "domain": ".google.com",
                "path": "/",
                "expires": time.time() + 86400,
            },
        ]
        self.pages: list[dict[str, Any]] = [
            {"targetId": "t-zhihu", "type": "page", "url": "https://www.zhihu.com/explore", "title": "Zhihu"},
            {"targetId": "t-other", "type": "page", "url": "https://other.example.org/", "title": "Other"},
        ]
        self.current_origin = "about:blank"
        self.applied_storage: dict[str, dict[str, str]] = {}
        self.fail_batch_once = False

    async def get_targets(self) -> list[dict[str, Any]]:
        return list(self.pages)

    async def attach_to_target(self, target_id: str) -> str:
        return f"sid-{target_id}"

    def on(self, event: str, cb: Any) -> None:
        return None

    async def enable_child_auto_attach(self, session_id: str) -> None:
        return None

    async def activate_target(self, target_id: str) -> None:
        return None

    async def create_target(self, url: str) -> str:
        self.pages.append({"targetId": "t-new", "type": "page", "url": url, "title": ""})
        return "t-new"

    async def navigate(self, url: str, session_id: str | None = None) -> None:
        self.calls.append(("Page.navigate", {"url": url}, session_id))
        if url.startswith("https://www.zhihu.com"):
            self.current_origin = "https://www.zhihu.com"
        elif url.startswith("http"):
            parts = url.split("/", 3)
            self.current_origin = "/".join(parts[:3])
        if self.pages:
            self.pages[0]["url"] = url

    async def get_frame_tree(self, session_id: str, timeout: float = 8.0) -> dict[str, Any]:
        self.sent_methods_log.append("Page.getFrameTree")
        return {"frameTree": {"frame": {"id": "frame-main"}}}

    async def create_isolated_world(
        self, session_id: str, frame_id: str, world_name: str, timeout: float = 8.0
    ) -> dict[str, Any]:
        self.sent_methods_log.append("Page.createIsolatedWorld")
        return {"executionContextId": 42}

    async def send(
        self, method: str, params: dict[str, Any] | None = None, session_id: str | None = None, timeout: float = 15.0
    ) -> dict[str, Any]:
        assert method != "Runtime.enable", "Runtime.enable is strictly forbidden!"
        self.sent_methods_log.append(method)
        p = params or {}
        self.calls.append((method, p, session_id))
        if method == "Storage.getCookies":
            return {"cookies": list(self.cookies)}
        if method == "Network.deleteCookies":
            self.cookies = [c for c in self.cookies if c.get("name") != p.get("name")]
            return {}
        if method == "Storage.setCookies":
            batch = p.get("cookies") or []
            if self.fail_batch_once and len(batch) > 1:
                self.fail_batch_once = False
                raise RuntimeError("Invalid cookie field in batch")
            for c in batch:
                if c.get("name") == "bad_cookie":
                    raise RuntimeError("bad cookie")
                self.cookies.append(c)
            return {}
        if method == "Runtime.evaluate":
            expr = str(p.get("expression") or "")
            if "dump(" in expr:
                return {
                    "result": {
                        "value": {
                            "origin": "https://www.zhihu.com",
                            "local_storage": {"zse_ck": "ls-token-123"},
                            "session_storage": {},
                        }
                    }
                }
            if expr == "window.location.origin":
                return {"result": {"value": self.current_origin}}
            if "localStorage.setItem" in expr:
                self.applied_storage[self.current_origin] = {"written": "1"}
                return {"result": {"value": self.current_origin}}
        return {}


class _FakeLauncher:
    def __init__(self, cdp: _FakePipeCDP) -> None:
        self.mode = "stealth_cdp"
        self.cdp = cdp
        self.pid = None

    @property
    def is_running(self) -> bool:
        return True

    async def launch(self, mode: str = "stealth_cdp", initial_url: str = "about:blank") -> _FakePipeCDP:
        self.mode = mode
        return self.cdp


@pytest.mark.asyncio
async def test_browser_auth_export_and_import_zero_runtime_enable() -> None:
    cdp = _FakePipeCDP()
    adapter = BrowserAdapter(launcher=_FakeLauncher(cdp))
    adapter.active_target_id = "t-zhihu"

    async def _fake_state() -> dict[str, Any]:
        return {"running": True, "mode": "stealth_cdp", "url": "https://www.zhihu.com/explore", "title": "Zhihu"}

    async def _fake_open_url(url: str, new_tab: bool = False, mode: str = "stealth_cdp", wait_until: str = "settled") -> dict[str, Any]:
        await cdp.navigate(url, session_id="sid-t-zhihu")
        return {"ok": True, "url": url, "title": "Zhihu Home", "running": True, "mode": mode}

    adapter.get_browser_state = _fake_state  # type: ignore[method-assign]
    adapter.open_url = _fake_open_url  # type: ignore[method-assign]

    exported = await adapter.export_auth_state()
    assert exported["ok"] is True
    assert exported["domains"] == ["zhihu.com"]
    assert exported["cookie_count"] == 1
    assert exported["payload"]["cookies"][0]["name"] == "z_c0"
    assert exported["payload"]["cookies"][0]["httpOnly"] is True
    assert exported["storage_origins"] == ["https://www.zhihu.com"]
    assert "Runtime.enable" not in cdp.sent_methods_log

    # Now import into a fresh browser state with batch fallback check + clear_existing
    cdp2 = _FakePipeCDP()
    cdp2.cookies = [{"name": "stale", "value": "x", "domain": ".zhihu.com", "path": "/"}]
    cdp2.pages = [{"targetId": "t-blank", "type": "page", "url": "about:blank", "title": ""}]
    cdp2.fail_batch_once = True
    adapter2 = BrowserAdapter(launcher=_FakeLauncher(cdp2))
    adapter2.get_browser_state = lambda: _fake_state()  # type: ignore[method-assign, assignment]
    adapter2.open_url = _fake_open_url  # type: ignore[method-assign]

    payload2 = {
        "cookies": [*exported["payload"]["cookies"], {"name": "bad_cookie", "value": "x", "domain": ".zhihu.com"}],
        "origins": exported["payload"]["origins"],
    }
    imported = await adapter2.import_auth_state(
        payload=payload2,
        site="https://www.zhihu.com",
        open_site=True,
        clear_existing=True,
    )
    assert imported["ok"] is True
    assert imported["cookies_applied"] == 1
    assert imported["cookies_failed"] == 1
    assert imported["storage_origins_applied"] == ["https://www.zhihu.com"]
    assert imported["opened_url"] == "https://www.zhihu.com"
    assert not any(c.get("name") == "stale" for c in cdp2.cookies)
    assert "Runtime.enable" not in cdp2.sent_methods_log

    # zero_cdp mode refuses gracefully
    adapter2.launcher.mode = "zero_cdp"
    zres = await adapter2.export_auth_state()
    assert zres["ok"] is False and zres["error_code"] == "zero_cdp_unsupported"


# ---------------------------------------------------------------------------
# 3. MCP Cross-Env Rescue -> Delete Env -> Reuse, WebUI API & CLI
# ---------------------------------------------------------------------------


def test_mcp_cross_env_credential_rescue_delete_and_reuse(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_cfg(tmp_path)
    cid, _ = oauth.create_client(cfg, label="agent", allowed_envs=["*"])
    bearer, _ = oauth.issue_token(cfg, {"client_id": cid, "env": "default"}, ttl=3600)

    # Verify schema placement: list/manage are lockless; save/apply require lock_token
    assert "credential_list" in ENV_MANAGEMENT_TOOLS
    assert "credential_manage" in ENV_MANAGEMENT_TOOLS
    assert "credential_save" not in ENV_MANAGEMENT_TOOLS
    assert "credential_apply" not in ENV_MANAGEMENT_TOOLS
    by_name = {t["name"]: t for t in TOOLS}
    assert "lock_token" not in (by_name["credential_list"]["inputSchema"].get("required") or [])
    assert "lock_token" in (by_name["credential_save"]["inputSchema"].get("required") or [])
    assert "lock_token" in (by_name["credential_apply"]["inputSchema"].get("required") or [])

    env_stores: dict[str, dict[str, Any]] = {
        "default": {
            "site": "https://app.example.com/dashboard",
            "active_title": "Example Dashboard",
            "domains": ["example.com"],
            "payload": {
                "version": 1,
                "cookies": [
                    {
                        "name": "session_id",
                        "value": "SECRET_SESSION_ABC_999",
                        "domain": ".example.com",
                        "path": "/",
                        "httpOnly": True,
                        "expires": time.time() + 36000,
                    }
                ],
                "origins": [
                    {
                        "origin": "https://app.example.com",
                        "local_storage": {"jwt": "SECRET_JWT_DEF_888"},
                        "session_storage": {},
                    }
                ],
            },
        },
        "worker2": {"payload": None, "opened_url": None},
    }

    async def _fake_daemon(
        env: SandboxEnvConfig,
        method: str,
        path: str,
        json_body: Any = None,
        timeout: float = 65.0,
        client: Any = None,
    ) -> dict[str, Any]:
        if path in ("/browser/auth/export", "/ui/auth/export"):
            st = env_stores[env.name]
            return {
                "ok": True,
                "site": st["site"],
                "active_title": st["active_title"],
                "domains": st["domains"],
                "cookie_count": len(st["payload"]["cookies"]),
                "storage_origins": ["https://app.example.com"],
                "warnings": [],
                "payload": st["payload"],
            }
        if path in ("/browser/auth/import", "/ui/auth/import"):
            env_stores[env.name]["payload"] = json_body["payload"]
            env_stores[env.name]["opened_url"] = json_body.get("url") or json_body.get("site")
            return {
                "ok": True,
                "cookies_applied": len(json_body["payload"]["cookies"]),
                "cookies_failed": 0,
                "storage_origins_applied": [o["origin"] for o in json_body["payload"]["origins"]],
                "opened_url": env_stores[env.name]["opened_url"],
                "browser_state": {"url": env_stores[env.name]["opened_url"], "title": "Example Dashboard", "running": True},
                "warnings": [],
            }
        return {"ok": True}

    monkeypatch.setattr(mcp_tools, "_daemon_request", _fake_daemon)
    monkeypatch.setattr(gw_mod, "_daemon_request", _fake_daemon)
    monkeypatch.setattr(
        container_mod,
        "_probe_daemon_health",
        lambda env, timeout=1.5: {"ok": True, "control_mode": "ai_auto", "screen_size": [1920, 1080]},
    )

    app = create_gateway_app(cfg)
    with TestClient(app) as client:
        # 1. credential_list works BEFORE locking any env
        res_empty, err = _rpc_call(client, bearer, "credential_list", {})
        assert err is False and res_empty["count"] == 0

        # 2. Lock default env and salvage login
        sel_a, _ = _rpc_call(
            client, bearer, "env_select", {"env": "default", "agent_name": "a1", "purpose": "login"}
        )
        tok_a = sel_a["lock_token"]
        saved, err_s = _rpc_call(
            client,
            bearer,
            "credential_save",
            {"lock_token": tok_a, "title": "Example Corp", "account": "alice@example.com", "tags": ["work"]},
        )
        assert err_s is False and saved["ok"] is True
        cred_id = saved["credential"]["id"]
        # Raw secrets NEVER appear in MCP output
        assert "SECRET_SESSION_ABC_999" not in json.dumps(saved)
        assert "SECRET_JWT_DEF_888" not in json.dumps(saved)

        # 3. Unlock default; another agent locks worker2 and applies the credential
        _rpc_call(client, bearer, "env_unlock", {"env": "default", "lock_token": tok_a})
        sel_b, _ = _rpc_call(
            client, bearer, "env_select", {"env": "worker2", "agent_name": "a2", "purpose": "reuse"}
        )
        tok_b = sel_b["lock_token"]

        listed, err_l = _rpc_call(client, bearer, "credential_list", {"query": "alice"})
        assert err_l is False and listed["count"] == 1
        assert "SECRET_SESSION_ABC_999" not in json.dumps(listed)

        applied, err_ap = _rpc_call(
            client, bearer, "credential_apply", {"lock_token": tok_b, "credential_id": cred_id}
        )
        assert err_ap is False and applied["ok"] is True
        assert applied["cookies_applied"] == 1
        assert applied["credential"]["use_count"] == 1
        assert "SECRET_SESSION_ABC_999" not in json.dumps(applied)
        # Worker2 daemon received the real secret payload internally
        assert env_stores["worker2"]["payload"]["cookies"][0]["value"] == "SECRET_SESSION_ABC_999"
        assert env_stores["worker2"]["opened_url"] == "https://app.example.com/dashboard"

        # 4. NetworkGuard allows loopback but blocks a private/metadata target on credential_apply
        loop_apply, err_loop = _rpc_call(
            client,
            bearer,
            "credential_apply",
            {
                "lock_token": tok_b,
                "credential_id": cred_id,
                "url": "http://127.0.0.1:18080/oauth/authorize",
            },
        )
        assert err_loop is False and loop_apply["ok"] is True
        bad_apply, err_bad = _rpc_call(
            client,
            bearer,
            "credential_apply",
            {
                "lock_token": tok_b,
                "credential_id": cred_id,
                "url": "http://169.254.169.254/latest/meta-data",
            },
        )
        assert err_bad is True and bad_apply["rule_id"] == "network_guard_ssrf"

        # 5. credential_manage works without lock_token (get/update/delete)
        got, err_g = _rpc_call(client, bearer, "credential_manage", {"action": "get", "credential_id": cred_id})
        assert err_g is False and got["credential"]["title"] == "Example Corp"
        upd, err_u = _rpc_call(
            client,
            bearer,
            "credential_manage",
            {"action": "update", "credential_id": cred_id, "title": "Example Corp Prod"},
        )
        assert err_u is False and upd["credential"]["title"] == "Example Corp Prod"

        # 6. WebUI /api/ui/credentials routes & static UI elements
        boot = oauth.create_ui_bootstrap_token(cfg, env_name="worker2")
        ui_resp = client.get(f"/ui?token={boot}")
        assert ui_resp.status_code == 200
        assert "btn-credentials" in ui_resp.text and "drawer-credentials" in ui_resp.text

        ui_list = client.get("/api/ui/credentials?env=worker2").json()
        assert ui_list["ok"] is True and len(ui_list["credentials"]) == 1
        assert "SECRET_SESSION_ABC_999" not in json.dumps(ui_list)

        ui_patch = client.patch(
            f"/api/ui/credentials/{cred_id}?env=worker2",
            json={"notes": "verified from webui"},
        ).json()
        assert ui_patch["ok"] is True and ui_patch["credential"]["notes"] == "verified from webui"

        ui_save = client.post(
            "/api/ui/credentials/save?env=default",
            json={"title": "WebUI Rescued", "account": "bob@example.com"},
        ).json()
        assert ui_save["ok"] is True and ui_save["credential"]["title"] == "WebUI Rescued"
        ui_cred_id = ui_save["credential"]["id"]
        assert "SECRET_SESSION_ABC_999" not in json.dumps(ui_save)

        ui_apply = client.post(
            f"/api/ui/credentials/{ui_cred_id}/apply?env=worker2",
            json={"open_site": True},
        ).json()
        assert ui_apply["ok"] is True and ui_apply["cookies_applied"] == 1
        assert "SECRET_SESSION_ABC_999" not in json.dumps(ui_apply)

        # 7. CLI `ghostdesk cred` commands (list, update, delete)
        cfg_file = cfg.state_dir / "config.toml"
        rc_list = cli_mod.main(["--config", str(cfg_file), "cred", "list"])
        assert rc_list == 0
        rc_upd = cli_mod.main(["--config", str(cfg_file), "cred", "update", cred_id, "--title", "CLI Updated"])
        assert rc_upd == 0
        assert creds_mod.get_credential(cfg, cred_id)["title"] == "CLI Updated"
        rc_del = cli_mod.main(["--config", str(cfg_file), "cred", "delete", cred_id])
        assert rc_del == 0
        assert creds_mod.get_credential(cfg, cred_id) is None
