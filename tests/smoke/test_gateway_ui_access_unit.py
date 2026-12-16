"""Unit tests for Gateway WebUI (/ui) access carve-out in NetworkGuard & SafetyReviewer."""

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


def test_network_guard_allows_gateway_ui_paths_only(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    guard = NetworkGuard.from_config(cfg)

    allowed_urls = [
        "http://127.0.0.1:18080/ui",
        "http://127.0.0.1:18080/ui/",
        "http://localhost:18080/ui?token=bootstrap_tok_123",
        "http://[::1]:18080/ui?env=default",
        "http://host.containers.internal:18080/ui?token=abc",
        "http://host.docker.internal:18080/ui/static/app.js",
        "http://127.0.0.1:18080/api/ui/state",
        "http://127.0.0.1:18080/static/app.js",
        "ws://127.0.0.1:18080/ws/vnc",
        "ws://127.0.0.1:18080/ws/events",
    ]
    for url in allowed_urls:
        ok, reason = guard.validate_url(url)
        assert ok is True, f"Expected {url} to be allowed, got {reason!r}"
        assert reason == "allowed_gateway_ui"

    blocked_urls = [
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
        "http://169.254.169.254:18080/ui",
        "http://10.0.0.5:18080/ui",
        "ws://127.0.0.1:18080/ws/other",
    ]
    for url in blocked_urls:
        ok, reason = guard.validate_url(url)
        assert ok is False, f"Expected {url} to be blocked, got ok=True ({reason!r})"


def test_network_guard_respects_allow_gateway_ui_false(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path, allow_gateway_ui=False)
    guard = NetworkGuard.from_config(cfg)

    ok, reason = guard.validate_url("http://127.0.0.1:18080/ui")
    assert ok is False and "protected" in reason


@pytest.mark.asyncio
async def test_safety_reviewer_allows_gateway_ui_and_blocks_internal_targets(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    reviewer = SafetyReviewer(cfg)

    d_open = await reviewer.review("browser_open", {"url": "http://127.0.0.1:18080/ui?token=secret123"})
    assert d_open.verdict == "approve"

    d_open_container = await reviewer.review(
        "browser_open", {"url": "http://host.containers.internal:18080/ui?token=secret123"}
    )
    assert d_open_container.verdict == "approve"

    d_oauth = await reviewer.review("browser_open", {"url": "http://127.0.0.1:18080/oauth/authorize?client_id=abc"})
    assert d_oauth.verdict == "block" and d_oauth.rule_id == "network_guard_ssrf"

    d_curl_ui = await reviewer.review("terminal_exec", {"command": "curl -sS http://127.0.0.1:18080/ui"})
    assert d_curl_ui.verdict == "approve"

    d_curl_container_ui = await reviewer.review(
        "terminal_exec", {"command": "curl -sS http://host.containers.internal:18080/api/ui/envs"}
    )
    assert d_curl_container_ui.verdict == "approve"

    d_chained = await reviewer.review(
        "terminal_exec",
        {"command": "curl -sS http://127.0.0.1:18080/ui && curl -sS http://127.0.0.1:44780/state"},
    )
    assert d_chained.verdict == "block"

    d_chained_ip = await reviewer.review(
        "terminal_exec",
        {"command": "curl -sS http://127.0.0.1:18080/ui && nc 127.0.0.1:5900"},
    )
    assert d_chained_ip.verdict == "block" and d_chained_ip.rule_id == "network_guard_ip"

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
