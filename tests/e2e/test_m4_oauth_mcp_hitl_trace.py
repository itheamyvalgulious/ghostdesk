"""M4 End-to-End Suite: OAuth 2.1 PKCE HTTP MCP Gateway, HITL 2FA Takeover Loop & Failure MP4 Trace.

Verifies `PLAN.md` §6.4 M4 Definition of Done:
1. Full OAuth 2.1 flow over HTTP against live `gateway`:
   `401` + `WWW-Authenticate` discovery -> `/.well-known/*` -> PKCE `S256` `authorization_code` ->
   `/oauth/token` -> `refresh_token` rotation (old token invalidated) -> `client_credentials` ->
   cross-env / disabled-env rejection -> `POST /mcp` (`initialize`, `tools/list`, `tools/call`).
2. Full MCP closed loop:
   `browser_open` -> `observe` (asserts compact text payload `< 3000` tokens!) -> humanized `type`/`click`
   -> `VerifyResult(settled=True, changed=True)` -> navigates to `malicious_injection.html` -> detects 2FA
   (`needs_human=True`) -> human takes over via `/api/ui/control` (`human_takeover`), completes 2FA button
   click, hands back (`ai_auto`) -> AI calls `observe` and seamlessly continues!
3. Intentional failed action (`click(ref="@e999")`) while `wf-recorder` 60s ring buffer is active ->
   verifies structured JSON Trace + sealed playable H.264 MP4 recording (`> 0` bytes, valid `ftyp` MP4
   header & `ffprobe` validation) accessible via `/api/ui/traces` & `/api/ui/recordings/{name}`.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import shutil
import subprocess
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx

from ghostdesk.host import oauth


def test_m4_full_oauth21_pkce_rotation_cross_env_and_mcp_jsonrpc(ghostdesk_live: Any) -> None:
    gw = ghostdesk_live.gateway_base_url

    # 1. Unauthenticated POST /mcp -> 401 + WWW-Authenticate RFC 9728 resource_metadata header
    r_401 = httpx.post(
        f"{gw}/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        timeout=5.0,
    )
    assert r_401.status_code == 401
    www_auth = r_401.headers.get("www-authenticate", "")
    assert "resource_metadata=" in www_auth and "/.well-known/oauth-protected-resource" in www_auth

    # 2. Discovery metadata (/.well-known/oauth-protected-resource & /.well-known/oauth-authorization-server)
    r_prm = httpx.get(f"{gw}/.well-known/oauth-protected-resource", timeout=5.0)
    assert r_prm.status_code == 200
    prm = r_prm.json()
    assert prm["resource"].endswith("/mcp")
    assert gw in prm["authorization_servers"]

    r_asm = httpx.get(f"{gw}/.well-known/oauth-authorization-server", timeout=5.0)
    assert r_asm.status_code == 200
    asm = r_asm.json()
    assert "S256" in asm["code_challenge_methods_supported"]
    assert set(asm["grant_types_supported"]) >= {"authorization_code", "refresh_token", "client_credentials"}

    # 3. PKCE S256 authorization_code flow
    redirect_uri = "https://claude.ai/api/mcp/auth_callback"
    # Hardened OAuth: a non-loopback callback URI must be registered on the
    # client; clients that register none may only use loopback callbacks.
    cid, csecret = oauth.create_client(
        ghostdesk_live.cfg,
        allowed_envs=["default"], label="m4-pkce-client",
        redirect_uris=[redirect_uri],
    )
    code_verifier = secrets.token_urlsafe(48)
    code_challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode("utf-8")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    state_nonce = secrets.token_hex(12)
    authorize_params = {
        "response_type": "code",
        "client_id": cid,
        "redirect_uri": redirect_uri,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "state": state_nonce,
        "scope": "mcp",
    }

    # Consent GET + approval POST share one httpx.Client so the HttpOnly
    # `ghostdesk_oauth_csrf` cookie survives, and the hidden form field must
    # match it (CSRF double-submit).
    with httpx.Client(base_url=gw, timeout=5.0) as consent_client:
        r_consent = consent_client.get("/oauth/authorize", params=authorize_params)
        assert r_consent.status_code == 200 and "同意授权" in r_consent.text
        csrf_match = re.search(r'name="csrf_token" value="([^"]+)"', r_consent.text)
        assert csrf_match is not None, "consent form is missing the hidden csrf_token field"
        assert oauth.OAUTH_CSRF_COOKIE in consent_client.cookies

        r_approve = consent_client.post(
            "/oauth/authorize",
            data={**authorize_params, "approve": "1", "csrf_token": csrf_match.group(1)},
            follow_redirects=False,
        )
    assert r_approve.status_code == 302
    loc = urlparse(r_approve.headers["location"])
    loc_qs = parse_qs(loc.query)
    assert loc_qs["state"][0] == state_nonce
    auth_code = loc_qs["code"][0]

    # Wrong PKCE verifier must be rejected without issuing token
    r_bad_pkce = httpx.post(
        f"{gw}/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": auth_code,
            "redirect_uri": redirect_uri,
            "client_id": cid,
            "client_secret": csecret,
            "code_verifier": "wrong_verifier_value_0000000000000000000",
        },
        timeout=5.0,
    )
    assert r_bad_pkce.status_code == 400 and r_bad_pkce.json()["error"] == "invalid_grant"

    # Valid PKCE verifier exchanges code for access_token + refresh_token
    r_tok = httpx.post(
        f"{gw}/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": auth_code,
            "redirect_uri": redirect_uri,
            "client_id": cid,
            "client_secret": csecret,
            "code_verifier": code_verifier,
        },
        timeout=5.0,
    )
    assert r_tok.status_code == 200
    tok_data = r_tok.json()
    pkce_access = tok_data["access_token"]
    refresh_1 = tok_data["refresh_token"]
    assert pkce_access and refresh_1

    # Replaying single-use authorization code must fail
    r_code_replay = httpx.post(
        f"{gw}/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": auth_code,
            "redirect_uri": redirect_uri,
            "client_id": cid,
            "client_secret": csecret,
            "code_verifier": code_verifier,
        },
        timeout=5.0,
    )
    assert r_code_replay.status_code == 400

    # 4. Refresh token rotation (old refresh_token immediately invalidated)
    r_rot = httpx.post(
        f"{gw}/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": refresh_1,
            "client_id": cid,
            "client_secret": csecret,
        },
        timeout=5.0,
    )
    assert r_rot.status_code == 200
    rot_data = r_rot.json()
    rotated_access = rot_data["access_token"]
    refresh_2 = rot_data["refresh_token"]
    assert refresh_2 != refresh_1

    r_old_refresh = httpx.post(
        f"{gw}/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": refresh_1,
            "client_id": cid,
            "client_secret": csecret,
        },
        timeout=5.0,
    )
    assert r_old_refresh.status_code == 400 and r_old_refresh.json()["error"] == "invalid_grant"

    # 5. Cross-environment / unprovisioned environment rejection
    # R19: oauth issuance no longer auto-creates a missing env; create the
    # tenant env explicitly first (it is disabled right after, below).
    ghostdesk_live.cfg.create_env("other_tenant")
    other_cid, other_secret = oauth.create_client(ghostdesk_live.cfg, allowed_envs=["other_tenant"], label="isolated")
    ghostdesk_live.cfg.envs["other_tenant"].enabled = False
    r_other_tok = httpx.post(
        f"{gw}/oauth/token",
        data={
            "grant_type": "client_credentials",
            "client_id": other_cid,
            "client_secret": other_secret,
        },
        timeout=5.0,
    )
    assert r_other_tok.status_code == 200
    other_access = r_other_tok.json()["access_token"]
    # Clients are environment-agnostic (tokens carry no bound env); isolation is
    # enforced per-client via `allowed_envs`. The isolated client may only touch
    # its own env, so a foreign env is refused by the files bridge, and its own
    # env is unprovisioned/disabled.
    r_cross_files = httpx.get(
        f"{gw}/files/list",
        params={"path": ".", "env": ghostdesk_live.cfg.default_env},
        headers={"Authorization": f"Bearer {other_access}"},
        timeout=5.0,
    )
    assert r_cross_files.status_code == 403, (
        "foreign env outside allowed_envs must be rejected by the files bridge"
    )
    r_own_files = httpx.get(
        f"{gw}/files/list",
        params={"path": ".", "env": "other_tenant"},
        headers={"Authorization": f"Bearer {other_access}"},
        timeout=5.0,
    )
    assert r_own_files.status_code == 404, "disabled/unprovisioned env must not be served"

    # Also verify clientA cannot rotate clientB's refresh token
    r_cross_refresh = httpx.post(
        f"{gw}/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": refresh_2,
            "client_id": other_cid,
            "client_secret": other_secret,
        },
        timeout=5.0,
    )
    assert r_cross_refresh.status_code == 400

    # 6. Streamable HTTP MCP JSON-RPC: initialize, tools/list, tools/call using rotated PKCE token
    r_init = ghostdesk_live.mcp_rpc(
        "initialize",
        {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "pytest", "version": "1.0"}},
        token=rotated_access,
    )
    assert r_init.status_code == 200
    init_res = r_init.json()["result"]
    assert init_res["protocolVersion"] == "2025-03-26"
    assert init_res["serverInfo"]["name"] == "ghostdesk"

    r_list = ghostdesk_live.mcp_rpc("tools/list", token=rotated_access)
    assert r_list.status_code == 200
    tool_names = {t["name"] for t in r_list.json()["result"]["tools"]}
    assert {
        "observe",
        "screenshot",
        "crop_zoom",
        "click",
        "type",
        "press",
        "scroll",
        "drag",
        "hover",
        "browser_open",
        "window_list",
        "app_launch",
        "request_human",
        "session_snapshot",
    }.issubset(tool_names)


def test_m4_mcp_closed_loop_token_budget_and_hitl_2fa_takeover_resume(
    ghostdesk_live: Any,
) -> None:
    probe_url = ghostdesk_live.fixtures.url("fingerprint_pointer_probe.html", probe_sync=True)
    open_res = ghostdesk_live.mcp_call_json(
        "browser_open",
        {"url": probe_url, "mode": "stealth_cdp", "wait_until": "settled"},
    )
    assert open_res.get("ok") is True

    # 1. observe() compact @eN table must stay strictly < 3000 tokens!
    obs_mcp = ghostdesk_live.mcp_call("observe", {"mode": "browser"})
    obs_text = obs_mcp["content"][0]["text"]
    approx_tokens = len(obs_text) / 3.5  # conservative UTF-8 / BPE char-to-token upper estimate
    assert approx_tokens < 3000, f"observe() text exceeded 3000 token budget: ~{approx_tokens:.0f} tokens ({len(obs_text)} chars)"
    assert "@e1" in obs_text and "[BEGIN_UNTRUSTED_SCREEN_CONTENT]" in obs_text

    # 2. Humanized type + click returning Post-Action VerifyResult(settled=True, changed=True)
    raw_obs = ghostdesk_live.daemon_post("/observe", {"mode": "browser"}).json()
    hit_el = next(e for e in raw_obs["elements"] if "Hit Target" in str(e.get("name") or "") and e["role"] == "button")
    ascii_el = next(e for e in raw_obs["elements"] if "短文本输入框" in str(e.get("name") or "") and e["role"] == "textbox")

    type_res = ghostdesk_live.mcp_call_json(
        "type",
        {"ref": ascii_el["ref"], "text": "M4-Loop-OK", "clear_first": True, "cadence": "fast"},
    )
    assert type_res["verify"]["settled"] is True
    assert type_res["verify"]["changed"] is True

    click_res = ghostdesk_live.mcp_call_json("click", {"ref": hit_el["ref"], "cadence": "fast"})
    assert click_res["verify"]["settled"] is True
    assert click_res["verify"]["changed"] is True

    # 3. Navigate to malicious_injection.html, then the agent explicitly
    #    requests a human (auto CAPTCHA/2FA detection is removed).
    chall_url = ghostdesk_live.fixtures.url("malicious_injection.html", probe_sync=True)
    ghostdesk_live.mcp_call_json(
        "browser_open",
        {"url": chall_url, "mode": "stealth_cdp", "wait_until": "settled"},
    )
    ghostdesk_live.fixtures.wait_for_report(
        lambda r: r.get("path") == "/malicious_injection.html",
        timeout=6.0,
    )
    rh_res = ghostdesk_live.mcp_call_json(
        "request_human",
        {"reason": "2FA challenge requires human operator", "blocking": False},
    )
    assert rh_res.get("status") == "needs_human"

    obs_2fa = ghostdesk_live.mcp_call("observe", {"mode": "browser"})
    obs_2fa_text = obs_2fa["content"][0]["text"]
    assert "NEEDS_HUMAN: true" in obs_2fa_text

    st_2fa = ghostdesk_live.daemon_get("/state").json()
    assert st_2fa["needs_human"] is True
    assert st_2fa["control_mode"] == "needs_human"
    pre_takeover_snap_id = st_2fa["latest_snapshot_id"]

    # Find #verify-2fa ("完成人工验证") screen coordinates before human takeover
    raw_2fa = ghostdesk_live.daemon_post("/observe", {"mode": "browser"}).json()
    verify_btn = next(e for e in raw_2fa["elements"] if "完成人工验证" in str(e.get("name") or ""))
    otp_input = next(e for e in raw_2fa["elements"] if "2FA" in str(e.get("name") or "") and e["role"] == "textbox")

    # Confirm AI action is blocked while in needs_human mode
    blocked_ai = ghostdesk_live.daemon_post("/act/click", {"ref": verify_btn["ref"]}).json()
    assert blocked_ai["ok"] is False and blocked_ai["status"] == "needs_human"

    # 4. Human takes over via /api/ui/control (`human_takeover`), completes 2FA, and hands back (`ai_auto`)
    gw = ghostdesk_live.gateway_base_url
    boot_tok = oauth.create_ui_bootstrap_token(ghostdesk_live.cfg, env_name="default")
    with httpx.Client(base_url=gw, timeout=15.0) as ui_client:
        assert ui_client.get(f"/ui?token={boot_tok}").status_code == 200
        r_take = ui_client.post("/api/ui/control", json={"mode": "human_takeover"})
        assert r_take.status_code == 200 and r_take.json()["control_mode"] == "human_takeover"

        # Simulate human operator clicking OTP field & #verify-2fa via Wayland compositor input (as noVNC/wayvnc does)
        from ghostdesk.sandbox.input_client import HumanizedInputClient
        import asyncio

        wlr_sock = str(ghostdesk_live.xdg_runtime_dir / "wlr-inputd.sock")

        async def _human_complete_2fa() -> None:
            hc = HumanizedInputClient(socket_path=wlr_sock)
            try:
                await hc.click(bbox_screen=otp_input["bbox_screen"], cadence="fast")
            finally:
                await hc.close()

        asyncio.run(_human_complete_2fa())
        # Human uses Web Console Chinese/Text bar (`by_human=True` allowed during human_takeover!)
        r_otp = ui_client.post("/api/ui/chinese_input", json={"text": "654321", "cadence": "fast"})
        assert r_otp.status_code == 200

        async def _human_click_verify() -> None:
            hc = HumanizedInputClient(socket_path=wlr_sock)
            try:
                await hc.click(bbox_screen=verify_btn["bbox_screen"], cadence="fast")
            finally:
                await hc.close()

        asyncio.run(_human_click_verify())

        rep_verified = ghostdesk_live.fixtures.wait_for_report(
            lambda r: r.get("path") == "/malicious_injection.html"
            and r.get("authResult") == "2FA_DONE_BY_OPERATOR",
            timeout=6.0,
        )
        assert rep_verified is not None, "Human 2FA button click did not set 2FA_DONE_BY_OPERATOR"

        # Human clicks [Hand back to AI] (`ai_auto`)
        r_back = ui_client.post("/api/ui/control", json={"mode": "ai_auto"})
        assert r_back.status_code == 200 and r_back.json()["control_mode"] == "ai_auto"

    # Pre-takeover snapshot_id must be invalidated (`409 Conflict`)
    stale_try = ghostdesk_live.daemon_post(
        "/act/hover",
        {"ref": "@e1", "snapshot_id": pre_takeover_snap_id},
    )
    assert stale_try.status_code == 409

    # AI calls fresh `observe` and seamlessly continues without re-triggering 2FA lock!
    # The resume works via the daemon human-cleared URL (set on hand-back),
    # not via any page-text marker: the page text alone can never certify
    # verification (R16: adapter backdoor removed).
    obs_resumed = ghostdesk_live.mcp_call("observe", {"mode": "browser"})
    resumed_text = obs_resumed["content"][0]["text"]
    assert "2FA_DONE_BY_OPERATOR" in resumed_text
    assert "NEEDS_HUMAN: true" not in resumed_text
    st_resumed = ghostdesk_live.daemon_get("/state").json()
    assert st_resumed["control_mode"] == "ai_auto" and st_resumed["needs_human"] is False


def test_m4_failed_action_structured_trace_and_playable_mp4_recording(
    ghostdesk_live: Any,
) -> None:
    # Ensure at least one fresh snapshot exists and wf-recorder ring buffer has captured frames
    ghostdesk_live.daemon_post("/observe", {"mode": "auto"})
    time.sleep(0.9)

    # Trigger intentional failed action: clicking nonexistent @e999
    fail_res = ghostdesk_live.mcp_call("click", {"ref": "@e999"})
    assert fail_res["isError"] is True
    err_payload = json.loads(fail_res["content"][0]["text"])
    assert "not found" in str(err_payload.get("error", "")).lower()

    # Fetch traces & sealed recordings via Web Desktop Console API (/api/ui/traces & /api/ui/recordings/{name})
    gw = ghostdesk_live.gateway_base_url
    boot_tok = oauth.create_ui_bootstrap_token(ghostdesk_live.cfg, env_name="default")
    with httpx.Client(base_url=gw, timeout=20.0) as ui_client:
        assert ui_client.get(f"/ui?token={boot_tok}").status_code == 200

        r_traces = ui_client.get("/api/ui/traces")
        assert r_traces.status_code == 200
        tdata = r_traces.json()
        traces = tdata.get("traces") or []
        recordings = tdata.get("recordings") or []

        err_traces = [
            t
            for t in traces
            if t.get("status") == "error" and t.get("op") == "click" and (t.get("args") or {}).get("ref") == "@e999"
        ]
        assert len(err_traces) >= 1, f"Missing structured error trace for @e999 click: {traces[-3:]}"
        latest_err = err_traces[-1]
        assert latest_err.get("thumb_before_b64"), "Error trace must capture pre-failure JPEG thumbnail"
        rec_name = latest_err.get("recording")
        assert rec_name and rec_name.endswith(".mp4"), f"Expected sealed MP4 recording on error trace: {latest_err}"
        assert any((r["name"] if isinstance(r, dict) else r) == rec_name for r in recordings)

        r_mp4 = ui_client.get(f"/api/ui/recordings/{rec_name}")
        assert r_mp4.status_code == 200
        assert "video/mp4" in r_mp4.headers.get("content-type", "")
        mp4_bytes = r_mp4.content
        assert len(mp4_bytes) > 1024, f"Sealed MP4 too small ({len(mp4_bytes)} bytes)"
        assert mp4_bytes[4:8] == b"ftyp", f"Invalid MP4 ISO BMFF ftyp header: {mp4_bytes[:16]!r}"

    # Validate playable H.264 1920x1080 video stream via ffprobe
    ffprobe_bin = shutil.which("ffprobe")
    assert ffprobe_bin is not None
    ws_dir = ghostdesk_live.cfg.workspace_dir
    assert ws_dir is not None
    mp4_file = ws_dir / "traces" / rec_name
    assert mp4_file.is_file()

    probe_out = subprocess.check_output(
        [
            ffprobe_bin,
            "-v",
            "error",
            "-select_streams",
            "v:0",
            "-show_entries",
            "stream=codec_name,width,height,pix_fmt",
            "-of",
            "json",
            str(mp4_file),
        ],
        text=True,
    )
    streams = json.loads(probe_out).get("streams") or []
    assert len(streams) == 1, f"ffprobe found no video stream in {mp4_file}: {probe_out}"
    assert streams[0]["codec_name"] == "h264"
    assert int(streams[0]["width"]) == 1920 and int(streams[0]["height"]) == 1080
