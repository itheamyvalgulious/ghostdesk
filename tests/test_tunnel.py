"""Unit tests for the Tailscale Funnel tunnel (host-side, fully mocked).

Nothing here touches apt, systemd, Tailscale or the network: `_run`,
`_systemctl`, the root check and the apt/drop-in paths are patched to
temporary locations, so the suite is safe to run unprivileged.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from ghostdesk.host import cli
from ghostdesk.host import tunnel
from ghostdesk.host import config as config_mod
from ghostdesk.host.config import GhostDeskConfig, VALID_TUNNEL_MODES, load_config

PROXY_ENV_KEYS = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy")


class Recorder:
    """Callable stand-in for `tunnel._run` that records argv + inherit flag."""

    def __init__(self, code: int = 0, out: str = "", err: str = ""):
        self.calls: list[tuple[list[str], bool]] = []
        self.code = code
        self.out = out
        self.err = err

    def __call__(self, *cmd, inherit=False, input=None):  # noqa: A002 - mirrors _run/_systemctl
        argv = list(cmd[0]) if len(cmd) == 1 and isinstance(cmd[0], (list, tuple)) else [str(c) for c in cmd]
        self.calls.append(([str(c) for c in argv], bool(inherit)))
        return tunnel.CommandResult(self.code, self.out, self.err)


@pytest.fixture()
def cfg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> GhostDeskConfig:
    for key in (
        "GHOSTDESK_CONFIG",
        "GHOSTDESK_STATE_DIR",
        "GHOSTDESK_TUNNEL_MODE",
        "GHOSTDESK_TUNNEL_HOSTNAME",
        "GHOSTDESK_TUNNEL_PROXY",
        "GHOSTDESK_TUNNEL_CF_NAME",
        "GHOSTDESK_TUNNEL_CF_ID",
        "GHOSTDESK_TUNNEL_CF_PROTOCOL",
        "SUDO_USER",
        *PROXY_ENV_KEYS,
    ):
        monkeypatch.delenv(key, raising=False)
    return GhostDeskConfig(state_dir=tmp_path / "state", project_root=tmp_path)


@pytest.fixture()
def as_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tunnel, "_is_root", lambda: True)


@pytest.fixture()
def apt_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    keyring = tmp_path / "keyrings" / "tailscale-archive-keyring.gpg"
    apt_list = tmp_path / "sources.list.d" / "tailscale.list"
    monkeypatch.setattr(tunnel, "TAILSCALE_KEYRING", keyring)
    monkeypatch.setattr(tunnel, "TAILSCALE_APT_LIST", apt_list)
    return keyring, apt_list


# ---------------------------------------------------------------------------
# config: tunnel fields, hybrid GPU mode, persistence
# ---------------------------------------------------------------------------


def test_valid_tunnel_modes_and_hybrid_gpu(cfg: GhostDeskConfig) -> None:
    assert VALID_TUNNEL_MODES == ("", "tailscale", "cloudflare", "cloudflare-quick")
    cfg2 = GhostDeskConfig(state_dir=cfg.state_dir, project_root=cfg.project_root, gpu_mode="hybrid")
    assert cfg2.gpu_mode == "hybrid"


def test_tunnel_mode_validation(cfg: GhostDeskConfig) -> None:
    ok = GhostDeskConfig(state_dir=cfg.state_dir, tunnel_mode="Tailscale")
    assert ok.tunnel_mode == "tailscale"
    assert GhostDeskConfig(state_dir=cfg.state_dir, tunnel_mode="cloudflare").tunnel_mode == "cloudflare"
    quick = GhostDeskConfig(state_dir=cfg.state_dir, tunnel_mode="cloudflare-quick")
    assert quick.tunnel_mode == "cloudflare-quick"
    with pytest.raises(ValueError):
        GhostDeskConfig(state_dir=cfg.state_dir, tunnel_mode="ngrok")
    trailing = GhostDeskConfig(state_dir=cfg.state_dir, tunnel_hostname="node.ts.net.")
    assert trailing.tunnel_hostname == "node.ts.net"


def test_cloudflare_tunnel_fields_defaults_and_normalization(cfg: GhostDeskConfig) -> None:
    assert (cfg.tunnel_cf_name, cfg.tunnel_cf_id, cfg.tunnel_cf_protocol) == ("ghostdesk", "", "")
    named = GhostDeskConfig(
        state_dir=cfg.state_dir,
        tunnel_cf_name="  desk  ",
        tunnel_cf_id=" abc-123 ",
        tunnel_cf_protocol=" HTTP2 ",
    )
    assert named.tunnel_cf_name == "desk"
    assert named.tunnel_cf_id == "abc-123"
    assert named.tunnel_cf_protocol == "http2"
    # A blank name always falls back to the default tunnel name.
    assert GhostDeskConfig(state_dir=cfg.state_dir, tunnel_cf_name="  ").tunnel_cf_name == "ghostdesk"
    assert GhostDeskConfig(state_dir=cfg.state_dir, tunnel_cf_protocol="auto").tunnel_cf_protocol == "auto"
    with pytest.raises(ValueError):
        GhostDeskConfig(state_dir=cfg.state_dir, tunnel_cf_protocol="tcp")


def test_cloudflare_tunnel_fields_persist_and_reload(cfg: GhostDeskConfig) -> None:
    cfg.tunnel_mode = "cloudflare"
    cfg.tunnel_hostname = "valgulious.dpdns.org"
    cfg.tunnel_cf_name = "ghostdesk"
    cfg.tunnel_cf_id = "11111111-2222-3333-4444-555555555555"
    cfg.tunnel_cf_protocol = "http2"
    path = cfg.save()
    text = path.read_text()
    assert 'tunnel_mode = "cloudflare"' in text
    assert 'tunnel_cf_name = "ghostdesk"' in text
    assert 'tunnel_cf_id = "11111111-2222-3333-4444-555555555555"' in text
    assert 'tunnel_cf_protocol = "http2"' in text
    reloaded = load_config(path)
    assert reloaded.tunnel_mode == "cloudflare"
    assert reloaded.tunnel_hostname == "valgulious.dpdns.org"
    assert reloaded.tunnel_cf_name == "ghostdesk"
    assert reloaded.tunnel_cf_id == "11111111-2222-3333-4444-555555555555"
    assert reloaded.tunnel_cf_protocol == "http2"


def test_cloudflare_tunnel_env_overrides(cfg: GhostDeskConfig, monkeypatch: pytest.MonkeyPatch) -> None:
    path = cfg.save()
    monkeypatch.setenv("GHOSTDESK_CONFIG", str(path))
    monkeypatch.setenv("GHOSTDESK_TUNNEL_MODE", "cloudflare")
    monkeypatch.setenv("GHOSTDESK_TUNNEL_HOSTNAME", "env.dpdns.org")
    monkeypatch.setenv("GHOSTDESK_TUNNEL_CF_NAME", "env-tunnel")
    monkeypatch.setenv("GHOSTDESK_TUNNEL_CF_ID", "env-id")
    monkeypatch.setenv("GHOSTDESK_TUNNEL_CF_PROTOCOL", "quic")
    loaded = load_config(path)
    assert (loaded.tunnel_mode, loaded.tunnel_hostname) == ("cloudflare", "env.dpdns.org")
    assert (loaded.tunnel_cf_name, loaded.tunnel_cf_id, loaded.tunnel_cf_protocol) == (
        "env-tunnel",
        "env-id",
        "quic",
    )


def test_tunnel_fields_persist_and_reload(cfg: GhostDeskConfig) -> None:
    cfg.tunnel_mode = "tailscale"
    cfg.tunnel_hostname = "ghostdesk.tail1234.ts.net"
    cfg.tunnel_proxy = "http://127.0.0.1:7891"
    path = cfg.save()
    text = path.read_text()
    assert 'tunnel_mode = "tailscale"' in text
    assert 'tunnel_hostname = "ghostdesk.tail1234.ts.net"' in text
    assert 'tunnel_proxy = "http://127.0.0.1:7891"' in text
    reloaded = load_config(path)
    assert reloaded.tunnel_mode == "tailscale"
    assert reloaded.tunnel_hostname == "ghostdesk.tail1234.ts.net"
    assert reloaded.tunnel_proxy == "http://127.0.0.1:7891"


def test_tunnel_env_overrides(cfg: GhostDeskConfig, monkeypatch: pytest.MonkeyPatch) -> None:
    path = cfg.save()
    monkeypatch.setenv("GHOSTDESK_CONFIG", str(path))
    monkeypatch.setenv("GHOSTDESK_TUNNEL_MODE", "tailscale")
    monkeypatch.setenv("GHOSTDESK_TUNNEL_HOSTNAME", "env-node.ts.net")
    monkeypatch.setenv("GHOSTDESK_TUNNEL_PROXY", "http://proxy:3128")
    loaded = load_config(path)
    assert (loaded.tunnel_mode, loaded.tunnel_hostname, loaded.tunnel_proxy) == (
        "tailscale",
        "env-node.ts.net",
        "http://proxy:3128",
    )


# ---------------------------------------------------------------------------
# proxy resolution / drop-in
# ---------------------------------------------------------------------------


def test_resolve_proxy_precedence(cfg: GhostDeskConfig, monkeypatch: pytest.MonkeyPatch) -> None:
    assert tunnel._resolve_proxy(cfg) == ""
    monkeypatch.setenv("HTTPS_PROXY", "http://env-proxy:8080")
    assert tunnel._resolve_proxy(cfg) == "http://env-proxy:8080"
    monkeypatch.setenv("https_proxy", "http://lower-proxy:8080")
    assert tunnel._resolve_proxy(cfg) == "http://env-proxy:8080"  # HTTPS_PROXY wins
    monkeypatch.delenv("HTTPS_PROXY")
    assert tunnel._resolve_proxy(cfg) == "http://lower-proxy:8080"

    cfg.tunnel_proxy = "http://cfg-proxy:9090"
    assert tunnel._resolve_proxy(cfg) == "http://cfg-proxy:9090"
    assert tunnel._resolve_proxy(cfg, "http://cli-proxy:1111") == "http://cli-proxy:1111"

    for key in PROXY_ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    cfg.tunnel_proxy = ""
    assert tunnel._resolve_proxy(cfg) == ""


def test_ensure_tailscale_proxy_idempotent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    conf = tmp_path / "tailscaled.service.d" / "proxy.conf"
    monkeypatch.setattr(tunnel, "TAILSCALE_PROXY_CONF", conf)
    systemctl = Recorder()
    monkeypatch.setattr(tunnel, "_systemctl", systemctl)

    assert tunnel._ensure_tailscale_proxy("") is False
    assert not conf.exists()

    assert tunnel._ensure_tailscale_proxy("http://127.0.0.1:7891") is True
    text = conf.read_text()
    assert "Environment=HTTPS_PROXY=http://127.0.0.1:7891" in text
    assert "Environment=HTTP_PROXY=http://127.0.0.1:7891" in text
    assert f"Environment=NO_PROXY={tunnel.NO_PROXY_VALUE}" in text
    assert "Environment=GODEBUG=tlsmlkem=0" in text
    assert systemctl.calls == [(["daemon-reload"], False), (["restart", "tailscaled"], False)]

    # Unchanged content -> no second restart.
    assert tunnel._ensure_tailscale_proxy("http://127.0.0.1:7891") is False
    assert len(systemctl.calls) == 2

    # Different proxy -> rewritten and restarted again.
    assert tunnel._ensure_tailscale_proxy("http://other:8080") is True
    assert "Environment=HTTPS_PROXY=http://other:8080" in conf.read_text()
    assert len(systemctl.calls) == 4


# ---------------------------------------------------------------------------
# status probes
# ---------------------------------------------------------------------------


def test_dns_name_from_status() -> None:
    assert tunnel.dns_name_from_status({"Self": {"DNSName": "node.tail.ts.net."}}) == "node.tail.ts.net"
    assert tunnel.dns_name_from_status({"Self": {}}) == ""
    assert tunnel.dns_name_from_status({}) == ""


def test_ts_status_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tunnel, "tailscale_bin", lambda: None)
    assert tunnel.ts_status() == {}

    monkeypatch.setattr(tunnel, "tailscale_bin", lambda: "/usr/bin/tailscale")
    monkeypatch.setattr(tunnel, "_run", Recorder(code=1))
    assert tunnel.ts_status() == {}

    monkeypatch.setattr(
        tunnel, "_run", Recorder(out=json.dumps({"BackendState": "Running", "Self": {"DNSName": "n.ts.net."}}))
    )
    data = tunnel.ts_status()
    assert data["BackendState"] == "Running"
    assert tunnel.ts_url() == "https://n.ts.net"

    monkeypatch.setattr(tunnel, "_run", Recorder(out="not json"))
    assert tunnel.ts_status() == {}
    assert tunnel.ts_url() is None


def test_funnel_active(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tunnel, "tailscale_bin", lambda: None)
    assert tunnel.funnel_active() is False

    monkeypatch.setattr(tunnel, "tailscale_bin", lambda: "/usr/bin/tailscale")
    monkeypatch.setattr(tunnel, "_run", Recorder(out=json.dumps({"Web": {"a": "b"}})))
    assert tunnel.funnel_active() is True

    monkeypatch.setattr(tunnel, "_run", Recorder(out=json.dumps({"TCP": {}})))
    assert tunnel.funnel_active() is False

    # `--json` unsupported: fall back to the plain-text form.
    calls: list[list[str]] = []

    def fake_run(cmd, *, inherit=False, input=None):
        calls.append(list(cmd))
        if "--json" in cmd:
            return tunnel.CommandResult(1, "", "unknown flag")
        return tunnel.CommandResult(0, "https://node.ts.net (Funnel on)", "")

    monkeypatch.setattr(tunnel, "_run", fake_run)
    assert tunnel.funnel_active() is True
    assert calls[-1] == ["/usr/bin/tailscale", "serve", "status"]


# ---------------------------------------------------------------------------
# ts-install
# ---------------------------------------------------------------------------


def test_ts_install_requires_root(monkeypatch: pytest.MonkeyPatch, cfg: GhostDeskConfig) -> None:
    monkeypatch.setattr(tunnel, "_is_root", lambda: False)
    with pytest.raises(SystemExit):
        tunnel.ts_install(cfg)


def test_ts_install_already_present(
    cfg: GhostDeskConfig, as_root, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tunnel, "tailscale_bin", lambda: "/usr/bin/tailscale")
    rec = Recorder()
    monkeypatch.setattr(tunnel, "_run", rec)
    monkeypatch.setattr(tunnel, "_fetch", lambda *a, **k: (True, ""))
    applied: list[str] = []
    monkeypatch.setattr(tunnel, "_ensure_tailscale_proxy", lambda p: (applied.append(p), False)[1])
    assert tunnel.ts_install(cfg) == 0
    assert rec.calls == []
    assert applied == []
    # An explicit --proxy still fixes the drop-in on an existing install.
    assert tunnel.ts_install(cfg, proxy="http://p:1") == 0
    assert applied == ["http://p:1"]
    assert rec.calls == []


def test_ts_install_full_flow(
    cfg: GhostDeskConfig,
    as_root,
    apt_paths,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    keyring, apt_list = apt_paths
    monkeypatch.setattr(tunnel, "tailscale_bin", lambda: None)
    rec = Recorder()
    monkeypatch.setattr(tunnel, "_run", rec)
    fetched: list[tuple[str, Path, str]] = []

    def fake_fetch(url, dest, proxy):
        fetched.append((url, Path(dest), proxy))
        Path(dest).parent.mkdir(parents=True, exist_ok=True)
        Path(dest).write_text("gpg")
        return True, ""

    monkeypatch.setattr(tunnel, "_fetch", fake_fetch)
    systemctl = Recorder()
    monkeypatch.setattr(tunnel, "_systemctl", systemctl)
    proxy_calls: list[str] = []
    monkeypatch.setattr(
        tunnel, "_ensure_tailscale_proxy", lambda p: (proxy_calls.append(p), True)[1]
    )

    assert tunnel.ts_install(cfg, proxy="http://127.0.0.1:7891") == 0

    assert fetched == [(tunnel.TAILSCALE_KEY_URL, keyring, "http://127.0.0.1:7891")]
    assert keyring.read_text() == "gpg"
    entry = apt_list.read_text()
    assert "pkgs.tailscale.com/stable/ubuntu noble main" in entry
    assert "signed-by=/usr/share/keyrings/tailscale-archive-keyring.gpg" in entry
    # apt called through the proxy, then the service is enabled.
    update_call, install_call = rec.calls[0][0], rec.calls[1][0]
    assert update_call[:3] == ["apt-get", "-o", "Acquire::http::Proxy=http://127.0.0.1:7891"]
    assert "Acquire::https::Proxy=http://127.0.0.1:7891" in update_call
    assert update_call[-1] == "update"
    assert install_call[:3] == ["apt-get", "-o", "Acquire::http::Proxy=http://127.0.0.1:7891"]
    assert install_call[-3:] == ["install", "-y", "tailscale"]
    assert systemctl.calls == [(["enable", "--now", "tailscaled"], False)]
    assert proxy_calls == ["http://127.0.0.1:7891"]
    # --proxy is persisted for later commands.
    assert cfg.tunnel_proxy == "http://127.0.0.1:7891"
    assert 'tunnel_proxy = "http://127.0.0.1:7891"' in (cfg.state_dir / "config.toml").read_text()
    assert "tailscale installed" in capsys.readouterr().out


def test_ts_install_key_download_failure(
    cfg: GhostDeskConfig, as_root, apt_paths, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(tunnel, "tailscale_bin", lambda: None)
    monkeypatch.setattr(tunnel, "_run", Recorder())
    monkeypatch.setattr(tunnel, "_fetch", lambda *a, **k: (False, "connection refused"))
    assert tunnel.ts_install(cfg) == 1
    assert "connection refused" in capsys.readouterr().err


def test_ts_install_apt_failure(
    cfg: GhostDeskConfig, as_root, apt_paths, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tunnel, "tailscale_bin", lambda: None)
    monkeypatch.setattr(tunnel, "_fetch", lambda *a, **k: (True, ""))
    monkeypatch.setattr(tunnel, "_run", Recorder(code=100, err="E: broken"))
    monkeypatch.setattr(tunnel, "_systemctl", Recorder())
    assert tunnel.ts_install(cfg) == 1


# ---------------------------------------------------------------------------
# ts-up / ts-serve / status / uninstall
# ---------------------------------------------------------------------------


def test_ts_up_inherits_tty(cfg: GhostDeskConfig, as_root, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tunnel, "tailscale_bin", lambda: "/usr/bin/tailscale")
    rec = Recorder()
    monkeypatch.setattr(tunnel, "_run", rec)
    monkeypatch.setattr(tunnel, "_ensure_tailscale_proxy", lambda p: False)
    monkeypatch.setattr(tunnel, "ts_url", lambda: "https://node.ts.net")

    assert tunnel.ts_up(cfg, hostname="ghostdesk", proxy="http://p:1") == 0
    assert rec.calls == [
        (
            ["/usr/bin/tailscale", "up", "--hostname=ghostdesk", "--accept-dns=false"],
            True,
        )
    ]
    assert cfg.tunnel_proxy == "http://p:1"


def test_ts_up_default_hostname_and_failure(
    cfg: GhostDeskConfig, as_root, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(tunnel, "tailscale_bin", lambda: "/usr/bin/tailscale")
    rec = Recorder(code=7)
    monkeypatch.setattr(tunnel, "_run", rec)
    monkeypatch.setattr(tunnel, "_ensure_tailscale_proxy", lambda p: False)

    assert tunnel.ts_up(cfg) == 7
    assert rec.calls[0][0][2] == f"--hostname={tunnel.DEFAULT_HOSTNAME}"
    assert "tailscale up failed" in capsys.readouterr().err


def test_ts_up_without_binary(cfg: GhostDeskConfig, as_root, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tunnel, "tailscale_bin", lambda: None)
    with pytest.raises(SystemExit):
        tunnel.ts_up(cfg)


def test_ts_serve_success_persists_config(
    cfg: GhostDeskConfig, as_root, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(tunnel, "tailscale_bin", lambda: "/usr/bin/tailscale")
    monkeypatch.setattr(
        tunnel,
        "ts_status",
        lambda: {"BackendState": "Running", "Self": {"DNSName": "ghostdesk.tail.ts.net."}},
    )
    monkeypatch.setattr(tunnel, "ts_url", lambda: "https://ghostdesk.tail.ts.net")
    rec = Recorder()
    monkeypatch.setattr(tunnel, "_run", rec)

    cfg.gateway_port = 18080
    assert tunnel.ts_serve(cfg) == 0

    assert rec.calls == [(["/usr/bin/tailscale", "funnel", "--bg", "18080"], True)]
    assert cfg.tunnel_mode == "tailscale"
    assert cfg.tunnel_hostname == "ghostdesk.tail.ts.net"
    saved = (cfg.state_dir / "config.toml").read_text()
    assert 'tunnel_mode = "tailscale"' in saved
    assert 'tunnel_hostname = "ghostdesk.tail.ts.net"' in saved

    out = capsys.readouterr().out
    assert "https://ghostdesk.tail.ts.net" in out
    assert "curl https://ghostdesk.tail.ts.net/healthz" in out


def test_ts_serve_explicit_port(cfg: GhostDeskConfig, as_root, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tunnel, "tailscale_bin", lambda: "/usr/bin/tailscale")
    monkeypatch.setattr(tunnel, "ts_status", lambda: {"BackendState": "Running", "Self": {"DNSName": "n.ts.net."}})
    monkeypatch.setattr(tunnel, "ts_url", lambda: "https://n.ts.net")
    rec = Recorder()
    monkeypatch.setattr(tunnel, "_run", rec)
    assert tunnel.ts_serve(cfg, port=8443) == 0
    assert rec.calls[0][0][-1] == "8443"


def test_ts_serve_refuses_when_not_logged_in(
    cfg: GhostDeskConfig, as_root, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(tunnel, "tailscale_bin", lambda: "/usr/bin/tailscale")
    monkeypatch.setattr(tunnel, "ts_status", lambda: {"BackendState": "Stopped"})
    rec = Recorder()
    monkeypatch.setattr(tunnel, "_run", rec)

    assert tunnel.ts_serve(cfg) == 1
    assert rec.calls == []
    assert "ts-up" in capsys.readouterr().err
    assert cfg.tunnel_mode == ""


def test_ts_serve_reports_funnel_admin_hint(
    cfg: GhostDeskConfig, as_root, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(tunnel, "tailscale_bin", lambda: "/usr/bin/tailscale")
    monkeypatch.setattr(tunnel, "ts_status", lambda: {"BackendState": "Running"})
    monkeypatch.setattr(tunnel, "_run", Recorder(code=1))
    assert tunnel.ts_serve(cfg) == 1
    err = capsys.readouterr().err
    assert "admin console" in err
    assert "HTTPS certificates" in err
    assert cfg.tunnel_mode == ""


def test_ts_serve_warns_when_gateway_not_on_loopback(
    cfg: GhostDeskConfig, as_root, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(tunnel, "tailscale_bin", lambda: "/usr/bin/tailscale")
    monkeypatch.setattr(tunnel, "ts_status", lambda: {"BackendState": "Running", "Self": {"DNSName": "n.ts.net."}})
    monkeypatch.setattr(tunnel, "ts_url", lambda: "https://n.ts.net")
    monkeypatch.setattr(tunnel, "_run", Recorder())
    cfg.gateway_host = "::"
    assert tunnel.ts_serve(cfg) == 0
    assert "--host 127.0.0.1" in capsys.readouterr().err


def test_tunnel_status_without_tailscale(
    cfg: GhostDeskConfig, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(tunnel, "tailscale_bin", lambda: None)
    cfg.tunnel_mode = "tailscale"
    cfg.tunnel_hostname = "n.ts.net"
    assert tunnel.tunnel_status(cfg) == 0
    out = capsys.readouterr().out
    assert "not installed" in out
    assert "mode=tailscale host=n.ts.net" in out


def test_tunnel_status_running(
    cfg: GhostDeskConfig, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(tunnel, "tailscale_bin", lambda: "/usr/bin/tailscale")
    monkeypatch.setattr(tunnel, "ts_status", lambda: {"BackendState": "Running", "Self": {"DNSName": "n.ts.net."}})
    monkeypatch.setattr(tunnel, "funnel_active", lambda: True)
    cfg.tunnel_proxy = "http://p:1"
    assert tunnel.tunnel_status(cfg) == 0
    out = capsys.readouterr().out
    assert "Running" in out
    assert "https://n.ts.net" in out
    assert "funnel=on" in out
    assert "proxy       : http://p:1" in out
    assert "curl https://n.ts.net/healthz" in out


def test_tunnel_uninstall_resets(
    cfg: GhostDeskConfig,
    as_root,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Keep the Cloudflare teardown fully inside `tmp_path`: never inspect or
    # delete the live /etc units/config on the test host.
    monkeypatch.setattr(tunnel, "CLOUDFLARED_UNIT", tmp_path / "ghostdesk-cloudflared.service")
    monkeypatch.setattr(tunnel, "CLOUDFLARED_QUICK_UNIT", tmp_path / "ghostdesk-cloudflared-quick.service")
    monkeypatch.setattr(tunnel, "CLOUDFLARED_CONFIG", tmp_path / "ghostdesk.yml")
    cfg.tunnel_mode = "tailscale"
    cfg.tunnel_hostname = "n.ts.net"
    cfg.save()
    monkeypatch.setattr(tunnel, "tailscale_bin", lambda: "/usr/bin/tailscale")
    rec = Recorder()
    monkeypatch.setattr(tunnel, "_run", rec)

    assert tunnel.tunnel_uninstall(cfg) == 0
    assert rec.calls == [
        (["/usr/bin/tailscale", "funnel", "off"], False),
        (["/usr/bin/tailscale", "serve", "reset"], False),
    ]
    assert cfg.tunnel_mode == ""
    assert cfg.tunnel_hostname == ""
    assert 'tunnel_mode = ""' in (cfg.state_dir / "config.toml").read_text()
    assert "Funnel disabled" in capsys.readouterr().out


def test_tunnel_uninstall_without_binary(
    cfg: GhostDeskConfig,
    as_root,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(tunnel, "CLOUDFLARED_UNIT", tmp_path / "ghostdesk-cloudflared.service")
    monkeypatch.setattr(tunnel, "CLOUDFLARED_QUICK_UNIT", tmp_path / "ghostdesk-cloudflared-quick.service")
    monkeypatch.setattr(tunnel, "CLOUDFLARED_CONFIG", tmp_path / "ghostdesk.yml")
    monkeypatch.setattr(tunnel, "tailscale_bin", lambda: None)
    rec = Recorder()
    monkeypatch.setattr(tunnel, "_run", rec)
    assert tunnel.tunnel_uninstall(cfg) == 0
    assert rec.calls == []


# ---------------------------------------------------------------------------
# CLI wiring
# ---------------------------------------------------------------------------


def test_cli_tunnel_subcommands_parse() -> None:
    parser = cli.build_parser()

    a = parser.parse_args(["tunnel", "ts-install"])
    assert a.tunnel_action == "ts-install" and a.proxy == ""

    a = parser.parse_args(["tunnel", "ts-install", "--proxy", "http://p:1"])
    assert a.proxy == "http://p:1"

    a = parser.parse_args(["tunnel", "ts-up"])
    assert a.hostname == tunnel.DEFAULT_HOSTNAME and a.proxy == ""

    a = parser.parse_args(["tunnel", "ts-up", "--hostname", "box", "--proxy", "http://p:2"])
    assert (a.hostname, a.proxy) == ("box", "http://p:2")

    a = parser.parse_args(["tunnel", "ts-serve", "--port", "8443"])
    assert a.port == 8443
    assert parser.parse_args(["tunnel", "ts-serve"]).port == 0

    assert parser.parse_args(["tunnel", "status"]).tunnel_action == "status"
    assert parser.parse_args(["tunnel", "uninstall"]).tunnel_action == "uninstall"


def test_cli_tunnel_dispatch(cfg: GhostDeskConfig, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple] = []
    monkeypatch.setattr(tunnel, "ts_install", lambda c, proxy="": calls.append(("install", proxy)) or 0)
    monkeypatch.setattr(tunnel, "ts_up", lambda c, hostname="", proxy="": calls.append(("up", hostname, proxy)) or 0)
    monkeypatch.setattr(tunnel, "ts_serve", lambda c, port=0: calls.append(("serve", port)) or 0)
    monkeypatch.setattr(tunnel, "tunnel_status", lambda c: calls.append(("status",)) or 0)
    monkeypatch.setattr(tunnel, "tunnel_uninstall", lambda c: calls.append(("uninstall",)) or 0)

    parser = cli.build_parser()
    cases = {
        ("tunnel", "ts-install", "--proxy", "http://p:1"): ("install", "http://p:1"),
        ("tunnel", "ts-up", "--hostname", "box"): ("up", "box", ""),
        ("tunnel", "ts-serve", "--port", "9000"): ("serve", 9000),
        ("tunnel", "status"): ("status",),
        ("tunnel", "uninstall"): ("uninstall",),
    }
    for argv, expected in cases.items():
        assert cli._handle_tunnel(cfg, parser.parse_args(list(argv))) == 0
        assert calls.pop() == expected


class FakeApp:
    pass


def test_gateway_trusts_loopback_proxy_headers(
    cfg: GhostDeskConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    kwargs: dict = {}
    monkeypatch.setattr(cli, "create_gateway_app", lambda c: FakeApp())
    monkeypatch.setattr(cli.uvicorn, "run", lambda app, **kw: kwargs.update(kw))

    args = cli.build_parser().parse_args(["gateway"])
    assert cli._handle_gateway(cfg, args) == 0
    assert kwargs["proxy_headers"] is True
    assert kwargs["forwarded_allow_ips"] == "127.0.0.1"
    assert "ssl_certfile" not in kwargs and "ssl_keyfile" not in kwargs
    assert kwargs["host"] == cfg.gateway_host and kwargs["port"] == cfg.gateway_port


def test_gateway_optional_direct_tls(cfg: GhostDeskConfig, monkeypatch: pytest.MonkeyPatch) -> None:
    kwargs: dict = {}
    monkeypatch.setattr(cli, "create_gateway_app", lambda c: FakeApp())
    monkeypatch.setattr(cli.uvicorn, "run", lambda app, **kw: kwargs.update(kw))

    args = cli.build_parser().parse_args(
        ["gateway", "--ssl-certfile", "/tmp/cert.pem", "--ssl-keyfile", "/tmp/key.pem"]
    )
    assert cli._handle_gateway(cfg, args) == 0
    assert kwargs["ssl_certfile"] == "/tmp/cert.pem"
    assert kwargs["ssl_keyfile"] == "/tmp/key.pem"
    assert kwargs["proxy_headers"] is True


def test_gateway_rejects_half_tls_config(cfg: GhostDeskConfig, monkeypatch: pytest.MonkeyPatch) -> None:
    called: list[str] = []
    monkeypatch.setattr(cli, "create_gateway_app", lambda c: FakeApp())
    monkeypatch.setattr(cli.uvicorn, "run", lambda app, **kw: called.append("run"))

    args = cli.build_parser().parse_args(["gateway", "--ssl-certfile", "/tmp/cert.pem"])
    assert cli._handle_gateway(cfg, args) == 1
    assert called == []


def test_mcp_client_redirect_uris_forwarded(
    cfg: GhostDeskConfig, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    seen: dict = {}

    def fake_create_client(cfg, *, label="", allowed_envs=None, redirect_uris=None):
        seen.update(label=label, allowed_envs=allowed_envs, redirect_uris=redirect_uris)
        return "cid", "secret"

    monkeypatch.setattr(cli.oauth, "create_client", fake_create_client)
    parser = cli.build_parser()
    args = parser.parse_args(
        [
            "mcp-client",
            "create",
            "--label",
            "gemini",
            "--redirect-uri",
            "https://a/cb",
            "--redirect-uri",
            "https://oauth-redirect.googleusercontent.com/r/*",
        ]
    )
    assert cli._handle_mcp_client(cfg, args, parser) == 0
    assert seen["label"] == "gemini"
    assert seen["allowed_envs"] is None
    assert seen["redirect_uris"] == [
        "https://a/cb",
        "https://oauth-redirect.googleusercontent.com/r/*",
    ]
    out = json.loads(capsys.readouterr().out)
    assert out["allowed_envs"] == ["*"]
    assert "env" not in out
    assert out["redirect_uris"] == seen["redirect_uris"]


def test_mcp_client_without_redirect_uri_passes_none(
    cfg: GhostDeskConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict = {}

    def fake_create_client(cfg, *, label="", allowed_envs=None, redirect_uris=None):
        seen.update(allowed_envs=allowed_envs, redirect_uris=redirect_uris)
        return "cid", "secret"

    monkeypatch.setattr(cli.oauth, "create_client", fake_create_client)
    parser = cli.build_parser()
    assert cli._handle_mcp_client(cfg, parser.parse_args(["mcp-client", "create"]), parser) == 0
    assert seen == {"allowed_envs": None, "redirect_uris": None}


def test_mcp_client_has_no_env_flag_and_parses_actions() -> None:
    parser = cli.build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["mcp-client", "create", "--env", "default"])
    for action in ("create", "list", "revoke", "delete", "prune"):
        assert parser.parse_args(["mcp-client", action]).action == action
    assert parser.parse_args(["mcp-client", "list", "--all"]).all is True


# ---------------------------------------------------------------------------
# Cloudflare Tunnel: fixtures + fakes
# ---------------------------------------------------------------------------


@pytest.fixture()
def cf_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    """Redirect every Cloudflare artefact to a temp tree (nothing hits /etc)."""
    paths = {
        "creds": tmp_path / "etc" / "ghostdesk" / "tunnel",
        "config": tmp_path / "etc" / "cloudflared" / "ghostdesk.yml",
        "unit": tmp_path / "etc" / "systemd" / "ghostdesk-cloudflared.service",
        "quick_unit": tmp_path / "etc" / "systemd" / "ghostdesk-cloudflared-quick.service",
    }
    monkeypatch.setattr(tunnel, "CLOUDFLARED_CREDS_DIR", paths["creds"])
    monkeypatch.setattr(tunnel, "CLOUDFLARED_CONFIG", paths["config"])
    monkeypatch.setattr(tunnel, "CLOUDFLARED_UNIT", paths["unit"])
    monkeypatch.setattr(tunnel, "CLOUDFLARED_QUICK_UNIT", paths["quick_unit"])
    return paths


@pytest.fixture()
def cf_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Fake `~/.cloudflared` of the sudo-invoking user."""
    home = tmp_path / "home" / "ithea" / ".cloudflared"
    home.mkdir(parents=True)
    monkeypatch.setattr(tunnel, "_invoking_user", lambda: ("ithea", str(home.parent)))
    return home


class FakeCloudflared:
    """Fake `tunnel._run` modelling the cloudflared subcommands GhostDesk calls."""

    def __init__(
        self,
        *,
        tunnels: list[dict[str, Any]] | None = None,
        list_flag: str = "-o",
        create_id: str = "created-tunnel-id",
        route_code: int = 0,
        route_err: str = "",
        overwrite_supported: bool = True,
        login_code: int = 0,
        dpkg_code: int = 0,
    ):
        self.tunnels = [dict(t) for t in (tunnels or [])]
        self.list_flag = list_flag  # "-o" or "--output"
        self.create_id = create_id
        self.route_code = route_code
        self.route_err = route_err
        self.overwrite_supported = overwrite_supported
        self.login_code = login_code
        self.dpkg_code = dpkg_code
        self.calls: list[tuple[list[str], bool]] = []

    def __call__(self, *cmd, inherit=False, input=None):  # noqa: A002 - mirrors _run
        argv = (
            list(cmd[0])
            if len(cmd) == 1 and isinstance(cmd[0], (list, tuple))
            else [str(c) for c in cmd]
        )
        argv = [str(c) for c in argv]
        self.calls.append((argv, bool(inherit)))
        if "list" in argv:
            used = "--output" if "--output" in argv else "-o"
            if used != self.list_flag:
                return tunnel.CommandResult(1, "", f"unknown flag: {used}")
            return tunnel.CommandResult(0, json.dumps(self.tunnels), "")
        if "create" in argv:
            name = argv[argv.index("create") + 1]
            self.tunnels.append({"name": name, "id": self.create_id})
            return tunnel.CommandResult(0, "", "")
        if "route" in argv:
            if "--overwrite-dns" in argv and not self.overwrite_supported:
                return tunnel.CommandResult(1, "", "unknown flag: --overwrite-dns")
            return tunnel.CommandResult(self.route_code, "", self.route_err)
        if "login" in argv:
            return tunnel.CommandResult(self.login_code, "", "")
        if argv and argv[0] == "dpkg":
            return tunnel.CommandResult(self.dpkg_code, "", "dpkg failure" if self.dpkg_code else "")
        return tunnel.CommandResult(0, "", "")

    def argvs(self) -> list[list[str]]:
        return [argv for argv, _ in self.calls]

    def find(self, *tokens: str) -> list[list[str]]:
        return [argv for argv in self.argvs() if all(tok in argv for tok in tokens)]


@pytest.fixture()
def cf_bin(monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setattr(tunnel, "cloudflared_bin", lambda: "/usr/bin/cloudflared")
    return "/usr/bin/cloudflared"


def _seed_creds(cf_home: Path, tunnel_id: str = "abc-123") -> Path:
    (cf_home / "cert.pem").write_text("-----BEGIN CERTIFICATE-----\n")
    creds = cf_home / f"{tunnel_id}.json"
    creds.write_text('{"AccountTag": "a", "TunnelSecret": "s"}')
    return creds


# ---------------------------------------------------------------------------
# Cloudflare Tunnel: `tunnel config`
# ---------------------------------------------------------------------------


def test_configure_tunnel_persists_without_root(
    cfg: GhostDeskConfig, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(tunnel, "_is_root", lambda: False)
    assert (
        tunnel.configure_tunnel(
            cfg,
            mode="cloudflare",
            hostname="https://valgulious.dpdns.org/",
            name="  ghostdesk  ",
            protocol="HTTP2",
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "tunnel config:" in out
    assert "mode     : cloudflare" in out
    assert "hostname : valgulious.dpdns.org" in out
    assert "protocol : http2" in out

    text = (cfg.state_dir / "config.toml").read_text()
    assert 'tunnel_mode = "cloudflare"' in text
    assert 'tunnel_hostname = "valgulious.dpdns.org"' in text
    assert 'tunnel_cf_name = "ghostdesk"' in text
    assert 'tunnel_cf_protocol = "http2"' in text
    reloaded = load_config(cfg.state_dir / "config.toml")
    assert reloaded.tunnel_mode == "cloudflare"
    assert reloaded.tunnel_cf_protocol == "http2"


def test_configure_tunnel_partial_update_keeps_siblings(cfg: GhostDeskConfig) -> None:
    cfg.tunnel_mode = "cloudflare"
    cfg.tunnel_hostname = "desk.example.com"
    cfg.tunnel_cf_name = "ghostdesk"
    cfg.tunnel_cf_protocol = "http2"
    cfg.save()

    assert tunnel.configure_tunnel(cfg, protocol="quic") == 0
    reloaded = load_config(cfg.state_dir / "config.toml")
    assert reloaded.tunnel_cf_protocol == "quic"
    assert reloaded.tunnel_mode == "cloudflare"
    assert reloaded.tunnel_hostname == "desk.example.com"
    assert reloaded.tunnel_cf_name == "ghostdesk"


def test_configure_tunnel_without_flags_changes_nothing(
    cfg: GhostDeskConfig, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg.save()
    before = (cfg.state_dir / "config.toml").read_text()
    assert tunnel.configure_tunnel(cfg) == 0
    assert (cfg.state_dir / "config.toml").read_text() == before
    assert "nothing changed" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("kwargs", "needle"),
    [
        ({"mode": "ngrok"}, "invalid tunnel mode"),
        ({"protocol": "tcp"}, "invalid cloudflared protocol"),
        ({"name": "  "}, "--name must not be empty"),
    ],
)
def test_configure_tunnel_rejects_invalid_values(
    cfg: GhostDeskConfig, kwargs: dict[str, str], needle: str
) -> None:
    with pytest.raises(SystemExit) as excinfo:
        tunnel.configure_tunnel(cfg, **kwargs)
    assert needle in str(excinfo.value)
    assert not (cfg.state_dir / "config.toml").is_file()


# ---------------------------------------------------------------------------
# Cloudflare Tunnel: cf-install
# ---------------------------------------------------------------------------


def test_cf_install_requires_root(cfg: GhostDeskConfig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tunnel, "_is_root", lambda: False)
    with pytest.raises(SystemExit):
        tunnel.cf_install(cfg)


def test_cf_install_already_installed(
    cfg: GhostDeskConfig, as_root, cf_bin: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    rec = Recorder()
    monkeypatch.setattr(tunnel, "_run", rec)
    fetched: list[Any] = []
    monkeypatch.setattr(tunnel, "_fetch", lambda *a, **k: fetched.append(a) or (True, ""))
    assert tunnel.cf_install(cfg) == 0
    assert rec.calls == [] and fetched == []


def test_cf_install_full_flow(
    cfg: GhostDeskConfig,
    as_root,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(tunnel, "cloudflared_bin", lambda: None)
    monkeypatch.setattr(tunnel.platform, "machine", lambda: "x86_64")
    fetched: list[tuple[str, Path, str]] = []

    def fake_fetch(url, dest, proxy):
        fetched.append((url, Path(dest), proxy))
        Path(dest).parent.mkdir(parents=True, exist_ok=True)
        Path(dest).write_text("deb")
        return True, ""

    monkeypatch.setattr(tunnel, "_fetch", fake_fetch)
    rec = Recorder()
    monkeypatch.setattr(tunnel, "_run", rec)

    assert tunnel.cf_install(cfg, proxy="http://127.0.0.1:7891") == 0

    assert len(fetched) == 1
    url, deb, proxy = fetched[0]
    assert url.endswith("cloudflared-linux-amd64.deb")
    assert deb.name == "cloudflared-linux-amd64.deb"
    assert proxy == "http://127.0.0.1:7891"
    # The --proxy is persisted for later commands and the temp .deb is gone.
    assert cfg.tunnel_proxy == "http://127.0.0.1:7891"
    assert 'tunnel_proxy = "http://127.0.0.1:7891"' in (cfg.state_dir / "config.toml").read_text()
    assert not deb.exists()
    assert rec.calls[0][0] == ["dpkg", "-i", str(deb)]
    assert "cloudflared installed" in capsys.readouterr().out


def test_cf_install_arm64_uses_arm64_deb(
    cfg: GhostDeskConfig, as_root, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tunnel, "cloudflared_bin", lambda: None)
    monkeypatch.setattr(tunnel.platform, "machine", lambda: "aarch64")
    fetched: list[Path] = []

    def fake_fetch(url, dest, proxy):
        fetched.append(Path(dest))
        Path(dest).parent.mkdir(parents=True, exist_ok=True)
        Path(dest).write_text("deb")
        return True, ""

    monkeypatch.setattr(tunnel, "_fetch", fake_fetch)
    monkeypatch.setattr(tunnel, "_run", Recorder())
    assert tunnel.cf_install(cfg) == 0
    assert fetched[0].name == "cloudflared-linux-arm64.deb"


def test_cf_install_unsupported_arch(
    cfg: GhostDeskConfig, as_root, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tunnel, "cloudflared_bin", lambda: None)
    monkeypatch.setattr(tunnel.platform, "machine", lambda: "riscv64")
    with pytest.raises(SystemExit):
        tunnel.cf_install(cfg)


def test_cf_install_download_and_dpkg_failures(
    cfg: GhostDeskConfig,
    as_root,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(tunnel, "cloudflared_bin", lambda: None)
    monkeypatch.setattr(tunnel.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(tunnel, "_fetch", lambda *a, **k: (False, "connection refused"))
    rec = Recorder()
    monkeypatch.setattr(tunnel, "_run", rec)
    assert tunnel.cf_install(cfg) == 1
    assert rec.calls == []
    assert "connection refused" in capsys.readouterr().err

    monkeypatch.setattr(tunnel, "_fetch", lambda *a, **k: (True, ""))
    monkeypatch.setattr(tunnel, "_run", Recorder(code=100, err="E: broken"))
    assert tunnel.cf_install(cfg) == 1
    assert "E: broken" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Cloudflare Tunnel: cf-login
# ---------------------------------------------------------------------------


def test_cf_login_requires_binary(cfg: GhostDeskConfig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tunnel, "cloudflared_bin", lambda: None)
    with pytest.raises(SystemExit):
        tunnel.cf_login(cfg)


def test_cf_login_skips_existing_cert_unless_forced(
    cfg: GhostDeskConfig,
    as_root,
    cf_bin: str,
    cf_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    (cf_home / "cert.pem").write_text("cert")
    rec = FakeCloudflared()
    monkeypatch.setattr(tunnel, "_run", rec)

    assert tunnel.cf_login(cfg) == 0
    assert rec.calls == []
    assert "already authorized" in capsys.readouterr().out

    assert tunnel.cf_login(cfg, force=True) == 0
    assert rec.calls == [
        (["sudo", "-u", "ithea", "/usr/bin/cloudflared", "tunnel", "login"], True)
    ]


def test_cf_login_non_root_runs_directly(
    cfg: GhostDeskConfig, cf_bin: str, cf_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tunnel, "_is_root", lambda: False)
    rec = FakeCloudflared()
    monkeypatch.setattr(tunnel, "_run", rec)
    assert tunnel.cf_login(cfg) == 0
    assert rec.calls == [(["/usr/bin/cloudflared", "tunnel", "login"], True)]


def test_cf_login_propagates_failure(
    cfg: GhostDeskConfig,
    as_root,
    cf_bin: str,
    cf_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(tunnel, "_run", FakeCloudflared(login_code=7))
    assert tunnel.cf_login(cfg) == 7
    assert "failed" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Cloudflare Tunnel: cf-setup
# ---------------------------------------------------------------------------


def test_cf_setup_requires_root(cfg: GhostDeskConfig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tunnel, "_is_root", lambda: False)
    with pytest.raises(SystemExit):
        tunnel.cf_setup(cfg, hostname="desk.example.com")


def test_cf_setup_requires_binary_and_cert(
    cfg: GhostDeskConfig,
    as_root,
    cf_paths,
    cf_home: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(tunnel, "cloudflared_bin", lambda: None)
    with pytest.raises(SystemExit) as excinfo:
        tunnel.cf_setup(cfg, hostname="desk.example.com")
    assert "cf-install" in str(excinfo.value)

    monkeypatch.setattr(tunnel, "cloudflared_bin", lambda: "/usr/bin/cloudflared")
    with pytest.raises(SystemExit) as excinfo:
        tunnel.cf_setup(cfg, hostname="desk.example.com")
    assert "cf-login" in str(excinfo.value)
    assert not cf_paths["config"].exists()


def test_cf_setup_requires_hostname(
    cfg: GhostDeskConfig, as_root, cf_paths, cf_home: Path, cf_bin: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_creds(cf_home)
    monkeypatch.setattr(tunnel, "_run", FakeCloudflared())
    with pytest.raises(SystemExit) as excinfo:
        tunnel.cf_setup(cfg)
    assert "--hostname" in str(excinfo.value)


def test_cf_setup_writes_config_unit_and_credentials(
    cfg: GhostDeskConfig,
    as_root,
    cf_paths,
    cf_home: Path,
    cf_bin: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _seed_creds(cf_home, "abc-123")
    cfg.tunnel_hostname = "desk.example.com"
    cfg.tunnel_cf_protocol = "http2"
    # This fake rejects `--output json` (older CLI) and answers `-o json`.
    rec = FakeCloudflared(tunnels=[{"name": "ghostdesk", "id": "abc-123"}], list_flag="-o")
    monkeypatch.setattr(tunnel, "_run", rec)
    systemctl = Recorder()
    monkeypatch.setattr(tunnel, "_systemctl", systemctl)

    assert tunnel.cf_setup(cfg) == 0

    # No --hostname/--name/--protocol: everything comes from the config.
    assert rec.find("create") == []
    assert rec.find("route", "dns") == [
        [
            "sudo",
            "-u",
            "ithea",
            "/usr/bin/cloudflared",
            "tunnel",
            "route",
            "dns",
            "--overwrite-dns",
            "ghostdesk",
            "desk.example.com",
        ]
    ]
    assert rec.argvs()[0] == [
        "sudo",
        "-u",
        "ithea",
        "/usr/bin/cloudflared",
        "tunnel",
        "list",
        "--output",
        "json",
    ]

    creds = cf_paths["creds"] / "abc-123.json"
    assert json.loads(creds.read_text())["TunnelSecret"] == "s"
    assert creds.stat().st_mode & 0o777 == 0o600
    assert cf_paths["creds"].stat().st_mode & 0o777 == 0o700

    config_text = cf_paths["config"].read_text()
    assert "tunnel: abc-123" in config_text
    assert f"credentials-file: {creds}" in config_text
    assert "protocol: http2" in config_text
    assert "  - hostname: desk.example.com" in config_text
    assert "    service: http://127.0.0.1:18080" in config_text
    assert "  - service: http_status:404" in config_text
    assert cf_paths["config"].stat().st_mode & 0o777 == 0o644

    unit_text = cf_paths["unit"].read_text()
    assert f"ExecStart={cf_bin} --no-autoupdate --config {cf_paths['config']} tunnel run" in unit_text
    assert "Restart=always" in unit_text
    assert "RestartSec=2" in unit_text
    assert "WantedBy=multi-user.target" in unit_text
    # No quick unit on disk -> the quick service is never touched.
    assert systemctl.calls == [
        (["daemon-reload"], False),
        (["enable", "--now", "ghostdesk-cloudflared.service"], False),
    ]

    assert (cfg.tunnel_mode, cfg.tunnel_hostname) == ("cloudflare", "desk.example.com")
    assert (cfg.tunnel_cf_id, cfg.tunnel_cf_name, cfg.tunnel_cf_protocol) == (
        "abc-123",
        "ghostdesk",
        "http2",
    )
    saved = (cfg.state_dir / "config.toml").read_text()
    assert 'tunnel_mode = "cloudflare"' in saved
    assert 'tunnel_cf_id = "abc-123"' in saved
    out = capsys.readouterr().out
    assert "curl https://desk.example.com/healthz" in out
    assert "cloudflare" in out


def test_cf_setup_creates_missing_tunnel(
    cfg: GhostDeskConfig, as_root, cf_paths, cf_home: Path, cf_bin: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_creds(cf_home, "created-tunnel-id")
    rec = FakeCloudflared(tunnels=[], create_id="created-tunnel-id")
    monkeypatch.setattr(tunnel, "_run", rec)
    monkeypatch.setattr(tunnel, "_systemctl", Recorder())

    assert tunnel.cf_setup(cfg, hostname="https://desk.example.com") == 0
    create_calls = rec.find("create")
    assert len(create_calls) == 1
    assert create_calls[0][-1] == "ghostdesk"
    assert "tunnel" in create_calls[0]
    assert "protocol" not in cf_paths["config"].read_text()
    assert (cf_paths["creds"] / "created-tunnel-id.json").is_file()
    assert cfg.tunnel_cf_id == "created-tunnel-id"


def test_cf_setup_skip_dns_and_custom_name_and_protocol(
    cfg: GhostDeskConfig, as_root, cf_paths, cf_home: Path, cf_bin: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_creds(cf_home, "tid-9")
    rec = FakeCloudflared(tunnels=[{"name": "other", "id": "tid-9"}])
    monkeypatch.setattr(tunnel, "_run", rec)
    monkeypatch.setattr(tunnel, "_systemctl", Recorder())

    assert (
        tunnel.cf_setup(cfg, hostname="desk.example.com", name="other", protocol="auto", skip_dns=True)
        == 0
    )
    assert rec.find("route", "dns") == []
    assert rec.find("create") == []
    assert "protocol:" not in cf_paths["config"].read_text()
    assert cfg.tunnel_cf_name == "other"
    assert cfg.tunnel_cf_protocol == "auto"


def test_cf_setup_route_dns_retries_without_overwrite_flag(
    cfg: GhostDeskConfig, as_root, cf_paths, cf_home: Path, cf_bin: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_creds(cf_home)
    rec = FakeCloudflared(
        tunnels=[{"name": "ghostdesk", "id": "abc-123"}],
        overwrite_supported=False,
    )
    monkeypatch.setattr(tunnel, "_run", rec)
    monkeypatch.setattr(tunnel, "_systemctl", Recorder())

    assert tunnel.cf_setup(cfg, hostname="desk.example.com") == 0
    route_calls = rec.find("route", "dns")
    assert len(route_calls) == 2
    assert "--overwrite-dns" in route_calls[0]
    assert "--overwrite-dns" not in route_calls[1]


def test_cf_setup_route_dns_failure_aborts(
    cfg: GhostDeskConfig,
    as_root,
    cf_paths,
    cf_home: Path,
    cf_bin: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _seed_creds(cf_home)
    rec = FakeCloudflared(
        tunnels=[{"name": "ghostdesk", "id": "abc-123"}],
        route_code=1,
        route_err="failed to add DNS record",
    )
    monkeypatch.setattr(tunnel, "_run", rec)
    systemctl = Recorder()
    monkeypatch.setattr(tunnel, "_systemctl", systemctl)

    assert tunnel.cf_setup(cfg, hostname="desk.example.com") == 1
    assert "failed to add DNS record" in capsys.readouterr().err
    assert systemctl.calls == []
    assert not cf_paths["unit"].exists()
    assert cfg.tunnel_mode == ""


def test_cf_setup_missing_credentials(
    cfg: GhostDeskConfig, as_root, cf_paths, cf_home: Path, cf_bin: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    (cf_home / "cert.pem").write_text("cert")  # cert present, <id>.json missing
    monkeypatch.setattr(
        tunnel, "_run", FakeCloudflared(tunnels=[{"name": "ghostdesk", "uuid": "abc-123"}])
    )
    with pytest.raises(SystemExit) as excinfo:
        tunnel.cf_setup(cfg, hostname="desk.example.com", skip_dns=True)
    assert "cf-login" in str(excinfo.value)


def test_cf_setup_stops_quick_service_when_present(
    cfg: GhostDeskConfig, as_root, cf_paths, cf_home: Path, cf_bin: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_creds(cf_home)
    cf_paths["quick_unit"].parent.mkdir(parents=True, exist_ok=True)
    cf_paths["quick_unit"].write_text("[Unit]\n")
    monkeypatch.setattr(
        tunnel, "_run", FakeCloudflared(tunnels=[{"name": "ghostdesk", "id": "abc-123"}])
    )
    systemctl = Recorder()
    monkeypatch.setattr(tunnel, "_systemctl", systemctl)

    assert tunnel.cf_setup(cfg, hostname="desk.example.com") == 0
    assert systemctl.calls == [
        (["disable", "--now", "ghostdesk-cloudflared-quick.service"], False),
        (["daemon-reload"], False),
        (["enable", "--now", "ghostdesk-cloudflared.service"], False),
    ]


def test_cf_setup_unit_write_is_idempotent(
    cfg: GhostDeskConfig,
    as_root,
    cf_paths,
    cf_home: Path,
    cf_bin: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _seed_creds(cf_home)
    monkeypatch.setattr(
        tunnel, "_run", FakeCloudflared(tunnels=[{"name": "ghostdesk", "id": "abc-123"}])
    )
    monkeypatch.setattr(tunnel, "_systemctl", Recorder())
    assert tunnel.cf_setup(cfg, hostname="desk.example.com") == 0
    first = cf_paths["unit"].read_text()
    capsys.readouterr()

    assert tunnel.cf_setup(cfg, hostname="desk.example.com") == 0
    assert cf_paths["unit"].read_text() == first
    assert "wrote" not in capsys.readouterr().out


def test_cf_setup_warns_when_gateway_not_on_loopback(
    cfg: GhostDeskConfig,
    as_root,
    cf_paths,
    cf_home: Path,
    cf_bin: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _seed_creds(cf_home)
    monkeypatch.setattr(
        tunnel, "_run", FakeCloudflared(tunnels=[{"name": "ghostdesk", "id": "abc-123"}])
    )
    monkeypatch.setattr(tunnel, "_systemctl", Recorder())
    cfg.gateway_host = "0.0.0.0"
    assert tunnel.cf_setup(cfg, hostname="desk.example.com") == 0
    assert "--host 127.0.0.1" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Cloudflare Tunnel: cf-quick
# ---------------------------------------------------------------------------


def test_cf_quick_requires_root_and_binary(
    cfg: GhostDeskConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tunnel, "_is_root", lambda: False)
    with pytest.raises(SystemExit):
        tunnel.cf_quick(cfg)

    monkeypatch.setattr(tunnel, "_is_root", lambda: True)
    monkeypatch.setattr(tunnel, "cloudflared_bin", lambda: None)
    with pytest.raises(SystemExit):
        tunnel.cf_quick(cfg)


def test_cf_quick_writes_unit_polls_and_persists(
    cfg: GhostDeskConfig,
    as_root,
    cf_paths,
    cf_bin: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg.gateway_port = 18081
    seen: list[str | None] = []

    def fake_once():
        seen.append("poll")
        return "brave-river-1234.trycloudflare.com" if len(seen) == 3 else None

    sleeps: list[float] = []
    monkeypatch.setattr(tunnel, "_quick_hostname_once", fake_once)
    monkeypatch.setattr(tunnel, "_sleep", lambda secs: sleeps.append(secs))
    systemctl = Recorder()
    monkeypatch.setattr(tunnel, "_systemctl", systemctl)

    assert tunnel.cf_quick(cfg, protocol="http2") == 0

    unit_text = cf_paths["quick_unit"].read_text()
    assert (
        f"ExecStart={cf_bin} --no-autoupdate --metrics {tunnel.CLOUDFLARED_QUICK_METRICS} "
        "--protocol http2 tunnel --url http://127.0.0.1:18081" in unit_text
    )
    assert tunnel.CLOUDFLARED_QUICK_METRICS == "127.0.0.1:20242"
    # No named unit on disk -> nothing to stop.
    assert systemctl.calls == [
        (["daemon-reload"], False),
        (["enable", "--now", "ghostdesk-cloudflared-quick.service"], False),
    ]
    assert len(seen) == 3 and sleeps == [1.0, 1.0]
    cache = cfg.state_dir / "tunnel" / "quick_url.txt"
    assert cache.read_text().strip() == "brave-river-1234.trycloudflare.com"
    assert cfg.tunnel_mode == "cloudflare-quick"
    assert cfg.tunnel_hostname == "brave-river-1234.trycloudflare.com"
    assert cfg.tunnel_cf_protocol == "http2"
    out = capsys.readouterr().out
    assert "https://brave-river-1234.trycloudflare.com" in out
    assert "smoke test" in out


def test_cf_quick_stops_named_service_when_present(
    cfg: GhostDeskConfig, as_root, cf_paths, cf_bin: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    cf_paths["unit"].parent.mkdir(parents=True, exist_ok=True)
    cf_paths["unit"].write_text("[Unit]\n")
    monkeypatch.setattr(tunnel, "_quick_hostname_once", lambda: "quick.trycloudflare.com")
    monkeypatch.setattr(tunnel, "_sleep", lambda secs: None)
    systemctl = Recorder()
    monkeypatch.setattr(tunnel, "_systemctl", systemctl)

    assert tunnel.cf_quick(cfg) == 0
    assert systemctl.calls == [
        (["disable", "--now", "ghostdesk-cloudflared.service"], False),
        (["daemon-reload"], False),
        (["enable", "--now", "ghostdesk-cloudflared-quick.service"], False),
    ]


def test_cf_quick_without_hostname_falls_back_to_cache(
    cfg: GhostDeskConfig,
    as_root,
    cf_paths,
    cf_bin: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cache = cfg.state_dir / "tunnel" / "quick_url.txt"
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text("cached-name.trycloudflare.com\n")
    monkeypatch.setattr(tunnel, "_quick_hostname_once", lambda: None)
    monkeypatch.setattr(tunnel, "_sleep", lambda secs: None)
    monkeypatch.setattr(tunnel, "_systemctl", Recorder())

    assert tunnel.cf_quick(cfg, protocol="auto") == 0
    assert cfg.tunnel_hostname == "cached-name.trycloudflare.com"
    # "auto" never reaches the cloudflared command line.
    assert "--protocol" not in cf_paths["quick_unit"].read_text()
    assert capsys.readouterr().err == ""


def test_cf_quick_reports_missing_url_after_timeout(
    cfg: GhostDeskConfig,
    as_root,
    cf_paths,
    cf_bin: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    polls: list[str] = []

    def fake_once():
        polls.append("poll")
        return None

    monkeypatch.setattr(tunnel, "_quick_hostname_once", fake_once)
    monkeypatch.setattr(tunnel, "_sleep", lambda secs: None)
    monkeypatch.setattr(tunnel, "_systemctl", Recorder())
    monkeypatch.setattr(tunnel, "QUICK_URL_ATTEMPTS", 3)

    assert tunnel.cf_quick(cfg) == 1
    err = capsys.readouterr().err
    assert "no quick-tunnel address yet" in err
    assert len(polls) == 3
    # The mode is still persisted so `status` can explain the situation.
    assert cfg.tunnel_mode == "cloudflare-quick"


# ---------------------------------------------------------------------------
# Cloudflare Tunnel: status / uninstall
# ---------------------------------------------------------------------------


def test_tunnel_status_reports_both_backends(
    cfg: GhostDeskConfig, cf_home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _seed_creds(cf_home)
    cfg.tunnel_mode = "cloudflare"
    cfg.tunnel_hostname = "desk.example.com"
    cfg.tunnel_cf_id = "abc-123"
    cfg.tunnel_cf_protocol = "http2"
    monkeypatch.setattr(tunnel, "tailscale_bin", lambda: None)
    monkeypatch.setattr(tunnel, "cloudflared_bin", lambda: "/usr/local/bin/cloudflared")
    monkeypatch.setattr(tunnel, "_systemctl", Recorder(out="active"))

    assert tunnel.tunnel_status(cfg) == 0
    out = capsys.readouterr().out
    assert "tailscale   : not installed" in out
    assert "cloudflared : /usr/local/bin/cloudflared  cert=present" in out
    assert "cf named    : active" in out
    assert "cf quick    : active" in out
    assert "mode=cloudflare host=desk.example.com" in out
    assert "cf_name=ghostdesk protocol=http2" in out
    assert "cf tunnel id: abc-123" in out
    assert "curl https://desk.example.com/healthz" in out


def test_tunnel_status_reports_missing_cert(
    cfg: GhostDeskConfig, cf_home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(tunnel, "tailscale_bin", lambda: None)
    monkeypatch.setattr(tunnel, "cloudflared_bin", lambda: "/usr/local/bin/cloudflared")
    monkeypatch.setattr(tunnel, "_systemctl", Recorder(out="inactive"))
    assert tunnel.tunnel_status(cfg) == 0
    out = capsys.readouterr().out
    assert "cert=missing" in out
    assert "cf-login" in out


def test_tunnel_status_quick_mode_uses_live_hostname(
    cfg: GhostDeskConfig, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg.tunnel_mode = "cloudflare-quick"
    cfg.tunnel_hostname = "stale.trycloudflare.com"
    monkeypatch.setattr(tunnel, "tailscale_bin", lambda: None)
    monkeypatch.setattr(tunnel, "cloudflared_bin", lambda: "/usr/local/bin/cloudflared")
    monkeypatch.setattr(tunnel, "_systemctl", Recorder(out="active"))
    monkeypatch.setattr(tunnel, "_quick_hostname_once", lambda: "live.trycloudflare.com")
    assert tunnel.tunnel_status(cfg) == 0
    out = capsys.readouterr().out
    assert "host=live.trycloudflare.com" in out
    assert "curl https://live.trycloudflare.com/healthz" in out


def test_tunnel_uninstall_cloudflare_only(
    cfg: GhostDeskConfig,
    as_root,
    cf_paths,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg.tunnel_mode = "cloudflare"
    cfg.tunnel_hostname = "desk.example.com"
    cfg.tunnel_cf_id = "abc-123"
    cfg.save()
    cf_paths["unit"].parent.mkdir(parents=True, exist_ok=True)
    cf_paths["unit"].write_text("[Unit]\n")
    cf_paths["quick_unit"].write_text("[Unit]\n")
    cf_paths["config"].parent.mkdir(parents=True, exist_ok=True)
    cf_paths["config"].write_text("tunnel: abc-123\n")
    cache = cfg.state_dir / "tunnel" / "quick_url.txt"
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text("x.trycloudflare.com\n")

    def forbidden(*a, **k):  # tailscale must not be touched
        raise AssertionError("tailscale must not be called for --target cloudflare")

    monkeypatch.setattr(tunnel, "tailscale_bin", forbidden)
    systemctl = Recorder()
    monkeypatch.setattr(tunnel, "_systemctl", systemctl)

    assert tunnel.tunnel_uninstall(cfg, target="cloudflare") == 0

    assert systemctl.calls == [
        (["disable", "--now", "ghostdesk-cloudflared.service"], False),
        (["disable", "--now", "ghostdesk-cloudflared-quick.service"], False),
        (["daemon-reload"], False),
    ]
    assert not cf_paths["unit"].exists()
    assert not cf_paths["quick_unit"].exists()
    assert not cf_paths["config"].exists()
    assert not cache.exists()
    assert (cfg.tunnel_mode, cfg.tunnel_hostname, cfg.tunnel_cf_id) == ("", "", "")
    out = capsys.readouterr().out
    assert "removed ghostdesk-cloudflared.service" in out


def test_tunnel_uninstall_all_keeps_foreign_units(
    cfg: GhostDeskConfig, as_root, cf_paths, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg.tunnel_mode = "cloudflare"
    cfg.tunnel_hostname = "desk.example.com"
    cfg.save()
    monkeypatch.setattr(tunnel, "tailscale_bin", lambda: None)
    systemctl = Recorder()
    monkeypatch.setattr(tunnel, "_systemctl", systemctl)

    assert tunnel.tunnel_uninstall(cfg) == 0
    # Nothing of GhostDesk's exists -> no systemctl traffic at all, and a
    # co-installed cloudflared.service / cloudflared-quick.service is absent
    # from every call.
    assert systemctl.calls == []
    assert cfg.tunnel_mode == ""
    assert cfg.tunnel_hostname == ""


def test_tunnel_uninstall_tailscale_only_keeps_cloudflare_config(
    cfg: GhostDeskConfig, as_root, cf_paths, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg.tunnel_mode = "tailscale"
    cfg.tunnel_hostname = "node.ts.net"
    cfg.tunnel_cf_name = "keep-me"
    cfg.tunnel_cf_protocol = "quic"
    cfg.save()
    monkeypatch.setattr(tunnel, "tailscale_bin", lambda: None)

    def forbidden(*a, **k):
        raise AssertionError("cloudflare teardown must not run for --target tailscale")

    monkeypatch.setattr(tunnel, "_cf_teardown", forbidden)
    assert tunnel.tunnel_uninstall(cfg, target="tailscale") == 0
    reloaded = load_config(cfg.state_dir / "config.toml")
    assert reloaded.tunnel_mode == ""
    assert reloaded.tunnel_cf_name == "keep-me"
    assert reloaded.tunnel_cf_protocol == "quic"


def test_tunnel_uninstall_rejects_unknown_target(
    cfg: GhostDeskConfig, as_root, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tunnel, "tailscale_bin", lambda: None)
    with pytest.raises(SystemExit):
        tunnel.tunnel_uninstall(cfg, target="ngrok")


# ---------------------------------------------------------------------------
# CLI wiring: Cloudflare subcommands
# ---------------------------------------------------------------------------


def test_cli_cloudflare_subcommands_parse() -> None:
    parser = cli.build_parser()

    a = parser.parse_args(["tunnel", "config"])
    assert (a.mode, a.hostname, a.name, a.protocol, a.proxy) == (None, None, None, None, None)

    a = parser.parse_args(
        [
            "tunnel",
            "config",
            "--mode",
            "cloudflare",
            "--hostname",
            "desk.example.com",
            "--name",
            "ghostdesk",
            "--protocol",
            "http2",
            "--proxy",
            "http://127.0.0.1:7891",
        ]
    )
    assert (a.mode, a.hostname, a.name, a.protocol, a.proxy) == (
        "cloudflare",
        "desk.example.com",
        "ghostdesk",
        "http2",
        "http://127.0.0.1:7891",
    )

    a = parser.parse_args(["tunnel", "cf-install"])
    assert a.proxy == ""
    assert parser.parse_args(["tunnel", "cf-install", "--proxy", "http://p:1"]).proxy == "http://p:1"

    assert parser.parse_args(["tunnel", "cf-login"]).force is False
    assert parser.parse_args(["tunnel", "cf-login", "--force"]).force is True

    a = parser.parse_args(["tunnel", "cf-setup"])
    assert (a.hostname, a.name, a.protocol, a.skip_dns) == (None, None, None, False)
    a = parser.parse_args(
        [
            "tunnel",
            "cf-setup",
            "--hostname",
            "desk.example.com",
            "--name",
            "other",
            "--protocol",
            "quic",
            "--skip-dns",
        ]
    )
    assert (a.hostname, a.name, a.protocol, a.skip_dns) == ("desk.example.com", "other", "quic", True)

    assert parser.parse_args(["tunnel", "cf-quick"]).protocol is None
    assert parser.parse_args(["tunnel", "cf-quick", "--protocol", "http2"]).protocol == "http2"

    assert parser.parse_args(["tunnel", "uninstall"]).target == "all"
    assert parser.parse_args(["tunnel", "uninstall", "--target", "cloudflare"]).target == "cloudflare"


def test_cli_cloudflare_dispatch(cfg: GhostDeskConfig, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple] = []
    monkeypatch.setattr(
        tunnel,
        "configure_tunnel",
        lambda c, **kw: calls.append(("config", kw)) or 0,
    )
    monkeypatch.setattr(tunnel, "cf_install", lambda c, proxy="": calls.append(("install", proxy)) or 0)
    monkeypatch.setattr(tunnel, "cf_login", lambda c, force=False: calls.append(("login", force)) or 0)
    monkeypatch.setattr(
        tunnel,
        "cf_setup",
        lambda c, **kw: calls.append(("setup", kw)) or 0,
    )
    monkeypatch.setattr(tunnel, "cf_quick", lambda c, protocol=None: calls.append(("quick", protocol)) or 0)
    monkeypatch.setattr(tunnel, "tunnel_uninstall", lambda c, target="all": calls.append(("uninstall", target)) or 0)

    parser = cli.build_parser()
    argv = ["tunnel", "config", "--mode", "cloudflare", "--protocol", "http2"]
    assert cli._handle_tunnel(cfg, parser.parse_args(argv)) == 0
    assert calls.pop() == (
        "config",
        {
            "mode": "cloudflare",
            "hostname": None,
            "name": None,
            "protocol": "http2",
            "proxy": None,
        },
    )

    assert cli._handle_tunnel(cfg, parser.parse_args(["tunnel", "cf-install"])) == 0
    assert calls.pop() == ("install", "")

    assert cli._handle_tunnel(cfg, parser.parse_args(["tunnel", "cf-login", "--force"])) == 0
    assert calls.pop() == ("login", True)

    argv = ["tunnel", "cf-setup", "--hostname", "desk.example.com", "--skip-dns"]
    assert cli._handle_tunnel(cfg, parser.parse_args(argv)) == 0
    assert calls.pop() == (
        "setup",
        {"hostname": "desk.example.com", "name": None, "protocol": None, "skip_dns": True},
    )

    assert cli._handle_tunnel(cfg, parser.parse_args(["tunnel", "cf-quick", "--protocol", "quic"])) == 0
    assert calls.pop() == ("quick", "quic")

    assert cli._handle_tunnel(cfg, parser.parse_args(["tunnel", "uninstall"])) == 0
    assert calls.pop() == ("uninstall", "all")

    argv = ["tunnel", "uninstall", "--target", "cloudflare"]
    assert cli._handle_tunnel(cfg, parser.parse_args(argv)) == 0
    assert calls.pop() == ("uninstall", "cloudflare")



# ---------------------------------------------------------------------------
# sudo ownership / state-dir resolution (config + quick-url cache)
# ---------------------------------------------------------------------------


class _FakePw:
    def __init__(self, uid: int, gid: int, home: Path) -> None:
        self.pw_uid = uid
        self.pw_gid = gid
        self.pw_dir = str(home)


@pytest.fixture()
def sudo_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Pretend we are root invoked by `ithea` (uid/gid 4242, own home)."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(config_mod, "_is_root", lambda: True)
    monkeypatch.setenv("SUDO_USER", "ithea")
    monkeypatch.setattr(
        config_mod.pwd, "getpwnam", lambda name: _FakePw(4242, 4343, home)
    )
    return home


def test_default_state_dir_uses_sudo_invoking_users_home(
    sudo_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GHOSTDESK_STATE_DIR", raising=False)
    # `sudo` resets HOME to /root: the default must ignore that.
    monkeypatch.setenv("HOME", "/root")
    assert config_mod._default_state_dir() == sudo_env / ".local/share/ghostdesk"


def test_default_state_dir_env_override_wins_under_sudo(
    sudo_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GHOSTDESK_STATE_DIR", str(sudo_env / "explicit"))
    assert config_mod._default_state_dir() == sudo_env / "explicit"


def test_default_state_dir_without_sudo_uses_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(config_mod, "_is_root", lambda: False)
    monkeypatch.delenv("GHOSTDESK_STATE_DIR", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    assert config_mod._default_state_dir() == tmp_path / ".local/share/ghostdesk"


def test_default_state_dir_falls_back_when_sudo_user_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(config_mod, "_is_root", lambda: True)
    monkeypatch.setenv("SUDO_USER", "ghost")

    def missing(name: str):
        raise KeyError(name)

    monkeypatch.setattr(config_mod.pwd, "getpwnam", missing)
    monkeypatch.delenv("GHOSTDESK_STATE_DIR", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    assert config_mod._default_state_dir() == tmp_path / ".local/share/ghostdesk"


def test_load_config_under_sudo_reads_invoking_users_config(
    sudo_env: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`sudo ghostdesk tunnel status` (no -E) must not look in /root."""
    state = sudo_env / ".local/share/ghostdesk"
    state.mkdir(parents=True)
    (state / "config.toml").write_text('tunnel_mode = "cloudflare"\n', encoding="utf-8")
    # Isolate the canonical `<project_root>/ghostdesk.toml` lookup from the
    # real repository/working tree so the legacy state fallback is exercised.
    project = tmp_path / "empty-project"
    project.mkdir()
    for key in (
        "GHOSTDESK_STATE_DIR",
        "GHOSTDESK_CONFIG",
        "GHOSTDESK_TUNNEL_MODE",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("GHOSTDESK_PROJECT_ROOT", str(project))
    monkeypatch.setenv("HOME", "/root")

    loaded = load_config()
    assert loaded.state_dir == state.resolve()
    assert loaded.tunnel_mode == "cloudflare"


def test_load_config_env_state_dir_beats_sudo_home(
    sudo_env: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sudo_state = sudo_env / ".local/share/ghostdesk"
    sudo_state.mkdir(parents=True)
    (sudo_state / "config.toml").write_text('tunnel_mode = "tailscale"\n', encoding="utf-8")
    other = tmp_path / "other-state"
    other.mkdir()
    (other / "config.toml").write_text('tunnel_mode = "cloudflare-quick"\n', encoding="utf-8")
    project = tmp_path / "empty-project"
    project.mkdir()
    monkeypatch.setenv("GHOSTDESK_PROJECT_ROOT", str(project))
    monkeypatch.setenv("GHOSTDESK_STATE_DIR", str(other))
    monkeypatch.delenv("GHOSTDESK_CONFIG", raising=False)
    monkeypatch.setenv("HOME", "/root")

    loaded = load_config()
    assert loaded.state_dir == other.resolve()
    assert loaded.tunnel_mode == "cloudflare-quick"


def test_save_chowns_new_config_to_sudo_user(
    sudo_env: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    chowns: list[tuple[str, int, int]] = []
    fchowns: list[tuple[int, int]] = []
    monkeypatch.setattr(
        config_mod.os, "chown", lambda p, uid, gid: chowns.append((str(p), uid, gid))
    )
    monkeypatch.setattr(
        config_mod.os, "fchown", lambda fd, uid, gid: fchowns.append((uid, gid))
    )
    state = sudo_env / ".local/share/ghostdesk"
    # No pre-existing config.toml -> fall back to the SUDO_USER account.
    cfg = GhostDeskConfig(state_dir=state, project_root=tmp_path)
    assert not (cfg.state_dir / "config.toml").exists()
    cfg.tunnel_mode = "cloudflare"
    cfg.save()

    assert (cfg.state_dir / "config.toml").is_file()
    assert chowns, "save() must chown the temp file before replacing it"
    path, uid, gid = chowns[-1]
    assert Path(path).name.startswith(".config.toml.")
    assert (uid, gid) == (4242, 4343)
    # Directories created as root inside the user's home are handed over too
    # (state_dir itself is created while resolving daemon.token).
    assert any(Path(p).name == "ghostdesk" for p, _u, _g in chowns)
    # The `<config>.lock` file `save()` creates as root is handed to the same
    # user through its open descriptor (never left root-owned 0600).
    assert (4242, 4343) in fchowns


def test_state_file_owner_leaves_system_paths_root_owned(
    sudo_env: Path, tmp_path: Path
) -> None:
    """Only the sudo user's home is handed over; /etc-style paths stay root's."""
    assert config_mod._state_file_owner(tmp_path / "etc/ghostdesk/config.toml") is None
    assert config_mod._state_file_owner(
        sudo_env / ".local/share/ghostdesk/config.toml"
    ) == (4242, 4343)


def test_save_preserves_existing_owner_over_sudo_user(
    cfg: GhostDeskConfig, sudo_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = cfg.state_dir / "config.toml"
    cfg.save()
    current = target.stat()  # owned by this test's uid (non-root, != SUDO_USER)
    chowns: list[tuple[str, int, int]] = []
    monkeypatch.setattr(
        config_mod.os, "chown", lambda p, uid, gid: chowns.append((str(p), uid, gid))
    )
    cfg.tunnel_mode = "cloudflare"
    cfg.save()

    assert chowns
    _path, uid, gid = chowns[-1]
    assert (uid, gid) == (current.st_uid, current.st_gid)
    assert (uid, gid) != (4242, 4343)


def test_save_does_not_chown_when_not_root(
    cfg: GhostDeskConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    chowns: list[tuple[str, int, int]] = []
    monkeypatch.setattr(
        config_mod.os, "chown", lambda p, uid, gid: chowns.append((str(p), uid, gid))
    )
    cfg.save()
    assert chowns == []


def test_write_quick_url_chowns_cache_to_sudo_user(
    sudo_env: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = sudo_env / ".local/share/ghostdesk"
    cfg = GhostDeskConfig(state_dir=state, project_root=tmp_path)
    chowns: list[tuple[str, int, int]] = []
    monkeypatch.setattr(
        config_mod.os, "chown", lambda p, uid, gid: chowns.append((str(p), uid, gid))
    )
    path = tunnel._write_quick_url(cfg, "brave-river-1234.trycloudflare.com")

    assert path.read_text().strip() == "brave-river-1234.trycloudflare.com"
    assert chowns, "quick_url.txt must be handed to the sudo-invoking user"
    assert (chowns[-1][1], chowns[-1][2]) == (4242, 4343)
    # The `tunnel/` cache directory created as root is handed over too.
    assert any(Path(p).name == "tunnel" for p, _u, _g in chowns)
