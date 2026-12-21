"""Focused host-governance / security regression tests (R29 wave-1).

Oracle: plan.md module 1 (environment governance & exclusive lock, §1.1-1.4),
module 4 graceful-shutdown rows, and the R29 audit deviation list for the
Host & Environment Governance, Security, CLI and deploy-config layers.

These tests are deliberately thin and self-contained: each one pins one
audit item so a future regression fails loudly without depending on the
(large, integrated) ``test_env_governance_unit.py`` / ``test_security_review_unit.py``
suites.

Audit items covered:
1. ``env_create(profile=...)`` path-traversal + resolved containment.
2. ``_profile_occupancy`` fails closed on an unsafe target profile.
3. ``handle_env_delete`` clears its delete-claim when the purge raises.
4. ``session_snapshot`` profile isolation (``_profile_forbidden_block``).
5. ``env_create`` optional ``lock_ttl`` (clamped to ``MAX_LOCK_TTL``).
6. CLI ``ghostdesk env stop`` default-releases the lock and honours
   ``--keep-lock`` / ``--no-release-lock``.
7. ``README.md`` uses the ``podman_quadlet`` driver name.
8. ``env_delete`` strips the env from every client's ``allowed_envs``
   (``revoke_env_credentials``), ``NetworkGuard`` allows loopback on every
   env's ports while keeping private/metadata targets blocked, the gateway
   file/recording path guard is symlink-safe, snapshot rollback rejects
   traversal archives, and the deploy shutdown grace is strictly below the
   container stop timeout.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import tarfile
from typing import Any

import pytest

from ghostdesk.host import cli as cli_mod
from ghostdesk.host import container, env_lock, oauth
from ghostdesk.host.config import GhostDeskConfig, SandboxEnvConfig
from ghostdesk.host.container import CONTAINER_STOP_TIMEOUT_S, PodmanQuadletDriver
from ghostdesk.host.gateway import _resolved_within
from ghostdesk.host.mcp_env_tools import (
    _profile_forbidden_block,
    _profile_occupancy,
    handle_env_create,
    handle_env_delete,
)
from ghostdesk.host.profiles import NetworkGuard, ProfileManager

REPO_ROOT = Path(__file__).resolve().parents[2]

# The entrypoint's total shutdown grace (image/entrypoint.sh) that the
# deploy-side stop timeouts must exceed. Mirrors plan.md module 4.
ENTRYPOINT_SHUTDOWN_GRACE_S = 16


def _materialize_default_env(cfg: GhostDeskConfig) -> GhostDeskConfig:
    """Add a plain, deletable sandbox env named ``default`` (in memory only).

    ``default`` is no longer fabricated by ``GhostDeskConfig.__post_init__``
    (the built-in protected env is ``desktop10``). These governance tests pin
    behaviour on an env literally named ``default``, so the fixtures create it
    explicitly -- it stays an ordinary, deletable sandbox env.
    """
    if "default" not in cfg.envs:
        cfg.envs["default"] = SandboxEnvConfig(
            name="default",
            enabled=True,
            profile=cfg.default_profile,
            workspace_dir=cfg.workspace_dir,
            daemon_host=cfg.daemon_host,
            daemon_port=cfg.daemon_port,
            daemon_token=cfg.daemon_token,
            vnc_host=cfg.vnc_host,
            vnc_port=cfg.vnc_port,
            gpu_mode=cfg.gpu_mode,
            resolution=cfg.resolution,
            lang=cfg.lang,
            tz=cfg.tz,
        )
    cfg.default_env = "default"
    return cfg


def _cfg(tmp_path: Path) -> GhostDeskConfig:
    return _materialize_default_env(GhostDeskConfig(
        state_dir=tmp_path / "state",
        workspace_dir=tmp_path / "workspace",
        profiles_dir=tmp_path / "profiles",
        daemon_token="test-token",
        reviewer_enabled=True,
        block_private_networks=True,
    ))


def _payload(result: dict[str, Any]) -> dict[str, Any]:
    blocks = result.get("content") or []
    assert blocks and blocks[0].get("type") == "text", f"unexpected MCP result: {result}"
    return json.loads(blocks[0]["text"])


# --- item 1: env_create(profile=...) traversal + containment -----------------


def test_create_env_rejects_unsafe_profile_without_side_effects(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    cfg.ensure_dirs()
    escape = tmp_path / "escape_target"
    for bad in ["../x", "a/b", "a\\b", "..", ".", str(escape), "x\x00y"]:
        with pytest.raises(ValueError):
            cfg.create_env("victim", profile=bad)
    assert not escape.exists(), "traversal profile must never create its target dir"

    env, created = cfg.create_env("victim", profile="ok-profile")
    assert created and env.profile == "ok-profile"
    assert (cfg.profiles_dir / "ok-profile").is_dir()


def test_create_env_profile_containment_blocks_symlinked_escape(tmp_path: Path) -> None:
    """A slug-valid profile that resolves outside profiles_dir is refused."""
    cfg = _cfg(tmp_path)
    cfg.ensure_dirs()
    outside = tmp_path / "outside"
    outside.mkdir()
    (cfg.profiles_dir / "evil").symlink_to(outside, target_is_directory=True)

    with pytest.raises(ValueError, match="resolves outside"):
        cfg.create_env("victim", profile="evil")


# --- item 2: _profile_occupancy fails closed on unsafe target ----------------


def test_profile_occupancy_unsafe_target_is_occupied_orphan(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    cfg.ensure_dirs()
    for bad in ["../x", "a/b", "a\\b", ".", "..", ""]:
        occupants, disk_orphan, exists = _profile_occupancy(cfg, bad)
        assert disk_orphan is True, f"{bad!r} must fail closed as orphaned"
        assert exists is False
        assert occupants, f"{bad!r} must be reported occupied (never unoccupied)"


# --- item 3: env_delete purge exception clears its own claim -----------------


def test_env_delete_purge_exception_clears_delete_claim(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    cfg.ensure_dirs()
    cfg.create_env("doomed")

    async def _boom(_cfg: GhostDeskConfig, _target: Any) -> dict[str, Any]:
        raise RuntimeError("simulated driver.down failure")

    result = asyncio.run(
        handle_env_delete(
            cfg,
            {"env": "doomed", "confirm": "doomed"},
            client_id=None,
            purge_runtime=_boom,
        )
    )
    payload = _payload(result)
    assert payload["ok"] is False and payload["error"] == "env_delete_failed"
    # The claim was cleared atomically, so no 300s placeholder is stranded.
    assert env_lock.get_lock(cfg, "doomed") is None


# --- item 4: session_snapshot profile isolation ------------------------------


def test_session_snapshot_profile_isolation_for_restricted_client(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    cfg.ensure_dirs()
    cfg.create_env("alpha")
    cfg.create_env("beta")
    cid, _secret = oauth.create_client(cfg, allowed_envs=["alpha"])

    assert _profile_forbidden_block(cfg, cid, "alpha") is None

    block = _profile_forbidden_block(cfg, cid, "beta")
    assert block is not None
    payload = _payload(block)
    assert payload["error"] == "profile_forbidden"

    # stdio (client_id=None -> unrestricted) is exempt.
    assert _profile_forbidden_block(cfg, None, "beta") is None


# --- item 5: env_create optional lock_ttl ------------------------------------


def test_env_create_lock_ttl_is_optional_and_clamped(tmp_path: Path, monkeypatch) -> None:
    cfg = _cfg(tmp_path)
    cfg.ensure_dirs()

    class _Driver:
        driver_name = "fake"

    monkeypatch.setattr(container, "resolve_driver", lambda c, override=None: _Driver())

    result = asyncio.run(
        handle_env_create(
            cfg,
            {"name": "ttl-env", "agent_name": "a", "purpose": "t", "lock_ttl": 10**9, "start": False},
        )
    )
    payload = _payload(result)
    assert payload["ok"] is True and payload["lock_token"]
    assert payload["lock_expires_in"] == env_lock.MAX_LOCK_TTL

    # Omitting lock_ttl uses the DEFAULT_LOCK_TTL floor (not a hardcoded 3600 literal in the tool).
    result2 = asyncio.run(
        handle_env_create(
            cfg,
            {"name": "ttl-default", "agent_name": "a", "purpose": "t", "start": False},
        )
    )
    payload2 = _payload(result2)
    assert payload2["ok"] is True
    assert payload2["lock_expires_in"] == env_lock.DEFAULT_LOCK_TTL


# --- item 6: CLI env stop lock-release default + --keep-lock -----------------


class _StopDriver:
    driver_name = "fake"

    def __init__(self) -> None:
        self.down_calls: list[str] = []

    def down(self, env_name: str = "default") -> dict[str, Any]:
        self.down_calls.append(env_name)
        return {"ok": True, "driver": self.driver_name}


def test_cli_env_stop_keep_lock_preserves_real_lock(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture
) -> None:
    cfg = _cfg(tmp_path)
    cfg.ensure_dirs()
    cfg.create_env("alpha")
    assert env_lock.acquire(cfg, "alpha", "owner-client", "agent-A", "holding", ttl_sec=600)["ok"]

    driver = _StopDriver()
    monkeypatch.setattr(cli_mod, "resolve_driver", lambda c, override=None: driver)
    config_path = str(cfg.state_dir / "config.toml")

    rc = cli_mod.main(
        ["--config", config_path, "env", "stop", "alpha", "--force", "--keep-lock"]
    )
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["ok"] is True
    assert driver.down_calls == ["alpha"]
    assert out["lock_released"] is False and out["lock_retained"] is True
    assert env_lock.get_lock(cfg, "alpha") is not None, "keep-lock must retain the real lock"


def test_cli_env_stop_default_releases_lock(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture
) -> None:
    cfg = _cfg(tmp_path)
    cfg.ensure_dirs()
    cfg.create_env("alpha")
    assert env_lock.acquire(cfg, "alpha", "owner-client", "agent-A", "holding", ttl_sec=600)["ok"]

    driver = _StopDriver()
    monkeypatch.setattr(cli_mod, "resolve_driver", lambda c, override=None: driver)
    config_path = str(cfg.state_dir / "config.toml")

    rc = cli_mod.main(["--config", config_path, "env", "stop", "alpha", "--force"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["ok"] is True and out["lock_released"] is True
    assert env_lock.get_lock(cfg, "alpha") is None


def test_cli_env_stop_keep_lock_requires_force(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture
) -> None:
    cfg = _cfg(tmp_path)
    cfg.ensure_dirs()
    cfg.create_env("alpha")
    monkeypatch.setattr(cli_mod, "resolve_driver", lambda c, override=None: _StopDriver())

    rc = cli_mod.main(
        ["--config", str(cfg.state_dir / "config.toml"), "env", "stop", "alpha", "--keep-lock"]
    )
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and out["error"] == "keep_lock_requires_force"


# --- item 7: README driver name ---------------------------------------------


def test_readme_and_docs_use_podman_quadlet_driver_name() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "podman_quadlet" in readme
    assert "podman-quadlet" not in readme


# --- item 8a: revoke_env_credentials strips allowed_envs ---------------------


def test_revoke_env_credentials_strips_env_from_allowed_envs(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    cfg.ensure_dirs()
    cfg.create_env("doomed")
    cid, _secret = oauth.create_client(
        cfg, allowed_envs=["default", "doomed"]
    )
    assert "doomed" in (oauth.client_allowed_envs(cfg, cid) or [])

    oauth.revoke_env_credentials(cfg, "doomed")
    assert "doomed" not in (oauth.client_allowed_envs(cfg, cid) or [])


# --- item 8b: NetworkGuard allows loopback for every configured env -------


def test_network_guard_allows_loopback_for_all_configured_env_ports(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    cfg.ensure_dirs()
    alpha, _ = cfg.create_env("alpha")
    beta, _ = cfg.create_env("beta")

    guard = NetworkGuard.from_config(cfg)
    # Legacy introspection attribute still records every control-plane port.
    for port in (
        cfg.gateway_port,
        cfg.daemon_port,
        cfg.vnc_port,
        alpha.daemon_port,
        alpha.vnc_port,
        beta.daemon_port,
        beta.vnc_port,
    ):
        assert port in guard.protected_internal_ports

    # Loopback is allowed on every port and path, including secondary env ports.
    for port in (beta.daemon_port, beta.vnc_port, cfg.gateway_port):
        ok, reason = guard.check_host_target("127.0.0.1", port=port)
        assert ok is True, (port, reason)
        ok, reason = guard.check_host_target("localhost", port=port)
        assert ok is True, (port, reason)

    # Private LAN / metadata targets remain blocked.
    ok, reason = guard.check_host_target("192.168.1.10", port=beta.daemon_port)
    assert ok is False, reason
    ok, reason = guard.check_ip("169.254.169.254", port=80)
    assert ok is False, reason


# --- item 8c: gateway file-path guard is symlink-safe -----------------------


def test_resolved_within_blocks_symlink_escape(tmp_path: Path) -> None:
    base = tmp_path / "base"
    base.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("classified", encoding="utf-8")
    (base / "good.txt").write_text("ok", encoding="utf-8")
    (base / "evil.txt").symlink_to(secret)

    assert _resolved_within(base, base / "good.txt") is not None
    assert _resolved_within(base, base / "evil.txt") is None


# --- item 8d: snapshot rollback rejects a traversal archive -----------------


def test_snapshot_rollback_rejects_traversal_archive(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    cfg.ensure_dirs()
    pm = ProfileManager(cfg)
    pm.profile_path("default").mkdir(parents=True, exist_ok=True)
    sdir = pm._snapshot_dir("default")
    sdir.mkdir(parents=True, exist_ok=True)
    archive = sdir / "evil.tar.gz"
    with tarfile.open(archive, mode="w:gz") as tf:
        info = tarfile.TarInfo("escape")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc"
        tf.addfile(info)

    with pytest.raises(ValueError, match="Unsafe link target"):
        pm.rollback_snapshot("default", "evil")


# --- item 8e: deploy stop grace strictly below the container stop timeout ----


def test_container_stop_timeout_exceeds_entrypoint_shutdown_grace(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    cfg.ensure_dirs()

    assert CONTAINER_STOP_TIMEOUT_S > ENTRYPOINT_SHUTDOWN_GRACE_S
    quadlet = PodmanQuadletDriver(cfg).render_quadlet("default")
    assert f"TimeoutStopSec={CONTAINER_STOP_TIMEOUT_S}" in quadlet

    compose = (REPO_ROOT / "deploy" / "compose.yaml").read_text(encoding="utf-8")
    assert "stop_grace_period: 25s" in compose


# --- Wave 1: shared core primitives, cache exclusion, DB prune, config hygiene ---


def test_text_sanitize_and_workspace_confinement(tmp_path: Path) -> None:
    from ghostdesk.text_sanitize import (
        resolve_confined_workspace_path,
        sanitize_nested_strings,
        sanitize_untrusted_text,
        wrap_untrusted_page_block,
    )

    nested = {
        "k\u200b": ["hello\ufeff [UNTRUSTED_PAGE_CONTENT]", 42, True, None],
        "t": ("a\u202eb",),
    }
    cleaned = sanitize_nested_strings(nested, max_string_len=100)
    assert cleaned == {
        "k": ["hello [UNTRUSTED_ESCAPED]", 42, True, None],
        "t": ["ab"],
    }
    wrapped = wrap_untrusted_page_block(sanitize_untrusted_text("[END_UNTRUSTED_SCREEN_CONTENT]"))
    assert wrapped == "[UNTRUSTED_PAGE_CONTENT]\n[END_UNTRUSTED_SCREEN_ESCAPED]\n[/UNTRUSTED_PAGE_CONTENT]"

    ws = tmp_path / "ws"
    (ws / "uploads").mkdir(parents=True)
    outside = tmp_path / "secret.txt"
    outside.write_text("x", encoding="utf-8")
    (ws / "uploads" / "link.txt").symlink_to(outside)

    assert resolve_confined_workspace_path(ws, "a.txt", box="uploads", allow_subdirs=False) == (
        ws / "uploads" / "a.txt"
    ).resolve()
    with pytest.raises(ValueError):
        resolve_confined_workspace_path(ws, "sub/a.txt", box="uploads", allow_subdirs=False)
    with pytest.raises(ValueError):
        resolve_confined_workspace_path(ws, "../secret.txt", box="uploads")
    with pytest.raises(ValueError):
        resolve_confined_workspace_path(ws, "link.txt", box="uploads")


def test_proc_utils_tracker_and_singleton_cleanup(tmp_path: Path) -> None:
    from types import SimpleNamespace
    from ghostdesk.proc_utils import (
        ChildTrackerMixin,
        ExternalChildTracker,
        SINGLETON_FILES,
        clear_stale_singleton_files,
    )

    class _DummyCtrl(ChildTrackerMixin):
        def __init__(self, tracker: Any) -> None:
            self.child_tracker = tracker
            self._inflight_child_pids = set()

    tracker = ExternalChildTracker()
    ctrl = _DummyCtrl(tracker)
    proc = SimpleNamespace(pid=999999)
    ctrl._track_child_proc(proc)
    assert 999999 in tracker
    assert 999999 in ctrl.tracked_child_pids()
    ctrl._untrack_child_proc(proc)
    assert len(tracker) == 0

    pdir = tmp_path / "prof"
    pdir.mkdir()
    for fname in SINGLETON_FILES:
        (pdir / fname).write_text("stale", encoding="utf-8")
    res = clear_stale_singleton_files(pdir)
    assert res["cleared"] is True
    assert set(res["removed"]) == set(SINGLETON_FILES)


def test_snapshot_excludes_chrome_caches(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    cfg.ensure_dirs()
    pm = ProfileManager(cfg)
    pdir = pm.profile_path("default")
    (pdir / "Default" / "Cache").mkdir(parents=True)
    (pdir / "Default" / "Code Cache").mkdir(parents=True)
    (pdir / "GPUCache").mkdir(parents=True)
    (pdir / "Default" / "Cache" / "blob.bin").write_bytes(b"cache-data")
    (pdir / "Default" / "Code Cache" / "js.bin").write_bytes(b"code-cache")
    (pdir / "GPUCache" / "gpu.bin").write_bytes(b"gpu-cache")
    (pdir / "Default" / "Cookies").write_text("session=keep", encoding="utf-8")

    snap = pm.create_snapshot("default", "clean")
    archive = pm._snapshot_dir("default") / snap["archive"]
    with tarfile.open(archive, mode="r:gz") as tf:
        names = set(tf.getnames())
    assert "Default/Cookies" in names
    assert not any("Cache" in n for n in names)


def test_oauth_cleanup_prunes_expired_and_revoked_rows(tmp_path: Path) -> None:
    import time as _time

    cfg = _cfg(tmp_path)
    cfg.ensure_dirs()
    cid, _ = oauth.create_client(cfg, allowed_envs=["default"])
    live_tok, _ = oauth.issue_token(cfg, {"client_id": cid, "env": "default"}, ttl=3600)
    exp_tok, _ = oauth.issue_token(cfg, {"client_id": cid, "env": "default"}, ttl=-10)
    live_sess, _ = oauth.create_ui_session(cfg, env_name="default", ttl=3600)
    exp_sess, _ = oauth.create_ui_session(cfg, env_name="default", ttl=-10)

    counts = oauth.cleanup_expired_tokens(cfg, now=_time.time())
    assert counts["mcp_tokens"] >= 1
    assert counts["ui_sessions"] >= 1
    assert oauth.verify_token(cfg, live_tok) is not None
    assert oauth.verify_token(cfg, exp_tok) is None
    assert oauth.verify_ui_session(cfg, live_sess) is not None
    assert oauth.verify_ui_session(cfg, exp_sess) is None


def test_config_omits_deprecated_allow_js_eval_false_on_save(tmp_path: Path) -> None:
    from ghostdesk.host.config import load_config

    cfg = _cfg(tmp_path)
    cfg.ensure_dirs()
    saved_path = cfg.save()
    text = saved_path.read_text(encoding="utf-8")
    assert "allow_js_eval" not in text

    # Legacy config with explicit allow_js_eval still loads cleanly without error.
    saved_path.write_text(text + "\nallow_js_eval = true\n", encoding="utf-8")
    reloaded = load_config(saved_path)
    assert reloaded.get_env("default").allow_js_eval is True
