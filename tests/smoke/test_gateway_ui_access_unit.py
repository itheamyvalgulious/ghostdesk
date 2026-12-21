"""Unit tests for loopback access (any port/path) vs private-network blocking in NetworkGuard & SafetyReviewer."""

from __future__ import annotations

from pathlib import Path

import pytest

from ghostdesk.host.config import GhostDeskConfig, load_config
from ghostdesk.host.network_guard import NetworkGuard
from ghostdesk.host.reviewer import SafetyReviewer


def _make_cfg(tmp_path: Path, **overrides) -> GhostDeskConfig:
    cfg = GhostDeskConfig(state_dir=tmp_path / "state", **overrides)
    cfg.ensure_dirs()
    return cfg


def test_network_guard_allows_loopback_on_any_port_and_path(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    guard = NetworkGuard.from_config(cfg)

    allowed_urls = [
        "http://127.0.0.1:18080/ui",
        "http://127.0.0.1:18080/ui/",
        "http://localhost:18080/ui?token=bootstrap_tok_123",
        "http://[::1]:18080/ui?env=default",
        "http://127.0.0.1:18080/api/ui/state",
        "http://127.0.0.1:18080/static/app.js",
        "ws://127.0.0.1:18080/ws/vnc",
        "ws://127.0.0.1:18080/ws/events",
        "http://127.0.0.1:18080/oauth/authorize",
        "http://127.0.0.1:18080/oauth/token",
        "http://127.0.0.1:18080/mcp",
        "http://127.0.0.1:18080/",
        "http://127.0.0.1:18080/healthz",
        "http://127.0.0.1:18080/ui/../oauth/authorize",
        "http://127.0.0.1:18080/ui/%2e%2e/oauth/authorize",
        "http://127.0.0.1:18080/ui\\..\\oauth\\authorize",
        "http://127.0.0.1:44780/state",
        "http://127.0.0.1:5900/",
        "http://127.0.0.1:9999/unapproved",
        "ws://127.0.0.1:18080/ws/other",
        "http://[::1]:44780/state",
        "http://[::ffff:127.0.0.1]:18080/ui",
        "http://[::ffff:127.0.0.1]:5900/",
        "http://foo.localhost:8080/anything",
        "http://127.0.0.1.nip.io:18080/ui",
        "http://127.0.0.1.nip.io:44780/state",
        "http://foo.localtest.me:5900/x",
        "http://bar.lvh.me/",
    ]
    for url in allowed_urls:
        ok, reason = guard.validate_url(url)
        assert ok is True, f"Expected {url} to be allowed, got {reason!r}"

    blocked_urls = [
        "http://host.containers.internal:18080/ui",
        "http://host.docker.internal:18080/ui/static/app.js",
        "http://169.254.169.254:18080/ui",
        "http://169.254.169.254/latest/meta-data",
        "http://10.0.0.5:18080/ui",
        "http://192.168.1.1/",
        "http://169.254.169.254.nip.io/latest/meta-data",
        "http://10.0.0.1.nip.io/",
    ]
    for url in blocked_urls:
        ok, reason = guard.validate_url(url)
        assert ok is False, f"Expected {url} to be blocked, got ok=True ({reason!r})"


def test_network_guard_ignores_legacy_loopback_gates(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path, allow_gateway_ui=False, allow_localhost_fixtures=False)
    guard = NetworkGuard.from_config(cfg)

    for url in (
        "http://127.0.0.1:18080/ui",
        "http://127.0.0.1:18080/oauth/authorize",
        "http://127.0.0.1:18080/mcp",
        "http://127.0.0.1:44780/state",
        "http://127.0.0.1:5900/",
    ):
        ok, reason = guard.validate_url(url)
        assert ok is True, (url, reason)


@pytest.mark.asyncio
async def test_safety_reviewer_allows_loopback_and_blocks_private_targets(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    reviewer = SafetyReviewer(cfg)

    for url in (
        "http://127.0.0.1:18080/ui?token=secret123",
        "http://127.0.0.1:18080/oauth/authorize?client_id=abc",
        "http://127.0.0.1:18080/mcp",
        "http://127.0.0.1:44780/state",
        "http://localhost:5900/",
        "http://[::1]:18080/ui",
        "http://[::ffff:127.0.0.1]:18080/oauth/authorize",
        "http://127.0.0.1.nip.io:18080/ui",
        "http://foo.localtest.me:8080/",
    ):
        d = await reviewer.review("browser_open", {"url": url})
        assert d.verdict == "approve", (url, d)

    d_private = await reviewer.review("browser_open", {"url": "http://169.254.169.254/latest/meta-data"})
    assert d_private.verdict == "block" and d_private.rule_id == "network_guard_ssrf"

    d_private_url = await reviewer.review("browser_open", {"url": "http://10.0.0.5/internal"})
    assert d_private_url.verdict == "block" and d_private_url.rule_id == "network_guard_ssrf"

    d_container = await reviewer.review(
        "browser_open", {"url": "http://host.containers.internal:18080/ui?token=secret123"}
    )
    assert d_container.verdict == "block" and d_container.rule_id == "network_guard_ssrf"

    for cmd in (
        "curl -sS http://127.0.0.1:18080/ui",
        "curl -sS http://127.0.0.1:18080/ui && curl -sS http://127.0.0.1:44780/state",
        "curl -sS http://127.0.0.1:18080/ui && nc 127.0.0.1:5900",
        "curl -sS http://127.0.0.1.nip.io:18080/oauth/authorize",
        "curl -sS http://foo.localtest.me:8080/",
    ):
        d_cmd = await reviewer.review("terminal_exec", {"command": cmd})
        assert d_cmd.verdict == "approve", (cmd, d_cmd)

    d_curl_private = await reviewer.review(
        "terminal_exec", {"command": "curl -sS http://192.168.1.1/admin"}
    )
    assert d_curl_private.verdict == "block"

    # credential_apply / credential_save / app_launch follow the same policy.
    for tool, args in (
        ("credential_apply", {"url": "http://127.0.0.1:18080/oauth/authorize"}),
        ("credential_save", {"site": "http://localhost:3000/"}),
        ("app_launch", {"command": "curl http://127.0.0.1:18080/mcp"}),
    ):
        d_tool = await reviewer.review(tool, args)
        assert d_tool.verdict == "approve", (tool, d_tool)

    for tool, args in (
        ("credential_apply", {"url": "http://169.254.169.254/latest/meta-data"}),
        ("credential_save", {"site": "http://10.0.0.5/"}),
        ("app_launch", {"command": "curl http://192.168.1.1/"}),
    ):
        d_tool = await reviewer.review(tool, args)
        assert d_tool.verdict == "block", (tool, d_tool)

    d_curl_container_ui = await reviewer.review(
        "terminal_exec", {"command": "curl -sS http://host.containers.internal:18080/api/ui/envs"}
    )
    assert d_curl_container_ui.verdict == "block"

    d_bare_alias = await reviewer.review("terminal_exec", {"command": "ping -c1 host.containers.internal"})
    assert d_bare_alias.verdict == "block" and d_bare_alias.rule_id == "network_guard_host_alias"


def test_config_allow_gateway_ui_round_trip_and_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _make_cfg(tmp_path, allow_gateway_ui=False)
    cfg.save()

    loaded = load_config(config_path=cfg.state_dir / "config.toml")
    assert loaded.allow_gateway_ui is False

    monkeypatch.setenv("GHOSTDESK_STATE_DIR", str(cfg.state_dir))
    monkeypatch.setenv("GHOSTDESK_ALLOW_GATEWAY_UI", "1")
    loaded_env = load_config(config_path=cfg.state_dir / "config.toml")
    assert loaded_env.allow_gateway_ui is True
