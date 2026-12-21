"""Pytest live integration harness for GhostDesk M0-M5 + Wine QA suites.

Boots a real, unmocked GhostDesk runtime stack in an isolated temporary state directory:
- Headless Sway (`1920x1080`, `gpu_mode="cpu"`, `WLR_RENDERER=pixman`) + XWayland
- Isolated `dbus-daemon` + `at-spi-bus-launcher`
- Native C humanized virtual pointer/keyboard daemon `wlr-inputd`
- Container Sandbox Daemon (`ghostdesk.sandbox.daemon`) on an ephemeral localhost port
- Unified FastAPI Gateway (`ghostdesk.host.gateway`) via `uvicorn.Server` on an ephemeral localhost port
- Multi-threaded local HTTP fixture server serving `tests/fixtures/` + zero-CDP probe telemetry endpoints
  with `GhostDeskConfig(block_private_networks=True, allow_localhost_fixtures=True, allowed_localhost_ports=[port])`.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
import os
from pathlib import Path
import socket
import sys
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
import uvicorn

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
for _p in (str(REPO_ROOT), str(SRC_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ghostdesk.host import oauth  # noqa: E402
from ghostdesk.host.config import GhostDeskConfig  # noqa: E402
from ghostdesk.host.container import LocalProcessDriver  # noqa: E402
from ghostdesk.host.gateway import create_gateway_app  # noqa: E402
from ghostdesk.host.mcp_schemas import ENV_MANAGEMENT_TOOLS  # noqa: E402


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


PROBE_SYNC_SNIPPET = r"""
<script>
(function() {
  if (window !== window.top || window.__gdProbeSyncInstalled) return;
  window.__gdProbeSyncInstalled = true;

  function rectObj(el) {
    if (!el) return null;
    const r = el.getBoundingClientRect();
    return { left: r.left, top: r.top, width: r.width, height: r.height, right: r.right, bottom: r.bottom };
  }

  function collectState(trigger) {
    const shadowHost = document.getElementById('shadow-host');
    const shadowBtn = shadowHost && shadowHost.shadowRoot ? shadowHost.shadowRoot.getElementById('shadow-btn') : null;
    let iframeBtnText = null;
    try {
      const ifr = document.getElementById('child-frame');
      if (ifr && ifr.contentDocument) {
        const ib = ifr.contentDocument.getElementById('iframe-btn');
        if (ib) iframeBtnText = ib.textContent;
      }
    } catch (e) {}

    return {
      trigger: trigger || 'manual',
      path: location.pathname,
      href: location.href,
      ts: Date.now(),
      outerWidth: window.outerWidth,
      outerHeight: window.outerHeight,
      innerWidth: window.innerWidth,
      innerHeight: window.innerHeight,
      dpr: window.devicePixelRatio,
      probe: window.__probe || null,
      coalescedMoves: coalescedSamples,
      canvasState: window.__canvasState || null,
      coordHits: window.__coordHits || null,
      hitRect: rectObj(document.getElementById('hit-target')),
      dragSrcRect: rectObj(document.getElementById('drag-src')),
      dragDstRect: rectObj(document.getElementById('drag-dst')),
      canvasRect: rectObj(document.getElementById('game-canvas')),
      scrollBoxRect: rectObj(document.getElementById('scroll-box')),
      asciiValue: (document.getElementById('ascii-input') || {}).value ?? null,
      longValue: (document.getElementById('long-input') || {}).value ?? null,
      uploadedName: (document.getElementById('uploaded-name') || {}).textContent ?? null,
      clickStats: (document.getElementById('click-stats') || {}).textContent ?? null,
      dragStatus: (document.getElementById('drag-status') || {}).textContent ?? null,
      shadowBtnText: shadowBtn ? shadowBtn.textContent : null,
      iframeBtnText: iframeBtnText,
      scrollBoxTop: (document.getElementById('scroll-box') || {}).scrollTop ?? null,
      authResult: (document.getElementById('auth-result') || {}).textContent ?? null,
      wireBtnText: (document.getElementById('wire-transfer-btn') || {}).textContent ?? null
    };
  }

  function postReport(trigger) {
    try {
      const payload = JSON.stringify(collectState(trigger));
      fetch('/__test/report', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: payload
      }).catch(function() {});
    } catch (e) {}
  }

  window.__gdPostReport = postReport;

  let moveTimer = null;
  let wheelTimer = null;
  let keyTimer = null;

  var coalescedSamples = [];
  document.addEventListener('pointermove', function(e) {
    var list = (typeof e.getCoalescedEvents === 'function') ? e.getCoalescedEvents() : [e];
    if (!list || !list.length) list = [e];
    for (var i = 0; i < list.length; i++) {
      var ce = list[i];
      coalescedSamples.push({ t: ce.timeStamp || performance.now(), x: ce.clientX, y: ce.clientY, trusted: e.isTrusted });
      if (coalescedSamples.length > 400) coalescedSamples.shift();
    }
  }, { passive: true, capture: true });

  function bindChildFrame() {
    try {
      var ifr = document.getElementById('child-frame');
      if (ifr && ifr.contentDocument && !ifr.contentDocument.__gdBound) {
        ifr.contentDocument.__gdBound = true;
        ifr.contentDocument.addEventListener('click', function() {
          setTimeout(function() { postReport('iframe_click'); }, 15);
        }, true);
      }
    } catch (e) {}
  }

  window.addEventListener('load', function() {
    bindChildFrame();
    var ifr = document.getElementById('child-frame');
    if (ifr) ifr.addEventListener('load', bindChildFrame);
    setTimeout(function() { bindChildFrame(); postReport('load'); }, 35);
  });
  document.addEventListener('click', function() { setTimeout(function() { postReport('click'); }, 15); }, true);
  document.addEventListener('pointerup', function() { setTimeout(function() { postReport('pointerup'); }, 20); }, true);
  document.addEventListener('change', function() { setTimeout(function() { postReport('change'); }, 20); }, true);
  document.addEventListener('input', function() {
    clearTimeout(keyTimer);
    keyTimer = setTimeout(function() { postReport('input'); }, 60);
  }, true);
  document.addEventListener('keyup', function() {
    clearTimeout(keyTimer);
    keyTimer = setTimeout(function() { postReport('keyup'); }, 60);
  }, true);
  document.addEventListener('wheel', function() {
    clearTimeout(wheelTimer);
    wheelTimer = setTimeout(function() { postReport('wheel'); }, 90);
  }, { passive: true });
  document.addEventListener('pointermove', function() {
    clearTimeout(moveTimer);
    moveTimer = setTimeout(function() { postReport('pointermove'); }, 110);
  }, { passive: true });
})();
</script>
"""

COORD_GRID_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>GhostDesk Coordinate Accuracy Grid</title>
  <style>
    body { margin: 0; background: #0f172a; color: #f8fafc; font-family: sans-serif; height: 100vh; position: relative; overflow: hidden; }
    .target-btn {
      position: absolute;
      background: #2563eb;
      color: #ffffff;
      border: none;
      border-radius: 6px;
      font-size: 14px;
      font-weight: 600;
      cursor: pointer;
      padding: 0;
    }
  </style>
</head>
<body>
  <button id="coord-t1" class="target-btn" style="left: 90px; top: 70px; width: 140px; height: 48px;">Target Alpha</button>
  <button id="coord-t2" class="target-btn" style="left: 820px; top: 84px; width: 164px; height: 52px;">Target Beta</button>
  <button id="coord-t3" class="target-btn" style="left: 1520px; top: 96px; width: 150px; height: 50px;">Target Gamma</button>
  <button id="coord-t4" class="target-btn" style="left: 240px; top: 430px; width: 180px; height: 60px;">Target Delta</button>
  <button id="coord-t5" class="target-btn" style="left: 960px; top: 460px; width: 156px; height: 56px;">Target Epsilon</button>
  <button id="coord-t6" class="target-btn" style="left: 1440px; top: 720px; width: 172px; height: 54px;">Target Zeta</button>
  <div id="coord-readout" style="position:absolute;left:24px;bottom:18px;font-family:monospace;">hits=0</div>
  <script>
    window.__coordHits = [];
    document.querySelectorAll('.target-btn').forEach((btn) => {
      btn.addEventListener('click', (e) => {
        const r = btn.getBoundingClientRect();
        const cx = r.left + r.width / 2.0;
        const cy = r.top + r.height / 2.0;
        const dx = e.clientX - cx;
        const dy = e.clientY - cy;
        const dist = Math.hypot(dx, dy);
        window.__coordHits.push({
          id: btn.id,
          label: btn.textContent.trim(),
          clientX: e.clientX,
          clientY: e.clientY,
          rectCenter: [cx, cy],
          dx: dx,
          dy: dy,
          errorPx: dist,
          trusted: e.isTrusted
        });
        document.getElementById('coord-readout').textContent =
          `hits=${window.__coordHits.length} last=${btn.id} err=${dist.toFixed(3)}px`;
      });
    });
  </script>
</body>
</html>
"""


class FixtureServer:
    """Multi-threaded local HTTP server serving `tests/fixtures/` + zero-CDP probe telemetry."""

    def __init__(self, fixtures_dir: Path) -> None:
        self.fixtures_dir = fixtures_dir.resolve()
        self.cond = threading.Condition()
        self.reports: list[dict[str, Any]] = []
        self.latest_by_path: dict[str, dict[str, Any]] = {}
        self.persist_reports: list[dict[str, Any]] = []

        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _send_bytes(
                self,
                data: bytes,
                content_type: str = "text/html; charset=utf-8",
                status: int = 200,
                extra_headers: dict[str, str] | None = None,
            ) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                if extra_headers:
                    for hk, hv in extra_headers.items():
                        self.send_header(hk, hv)
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length) if length > 0 else b"{}"
                if parsed.path == "/__test/report":
                    try:
                        obj = json.loads(raw.decode("utf-8", errors="replace"))
                    except Exception:
                        obj = {}
                    with outer.cond:
                        if isinstance(obj, dict):
                            outer.reports.append(obj)
                            p = str(obj.get("path") or "")
                            if p:
                                outer.latest_by_path[p] = obj
                            if obj.get("kind") == "persist":
                                outer.persist_reports.append(obj)
                        outer.cond.notify_all()
                    self._send_bytes(b'{"ok":true}', "application/json; charset=utf-8")
                    return

                if parsed.path == "/__test/reset":
                    with outer.cond:
                        outer.reports.clear()
                        outer.latest_by_path.clear()
                        outer.persist_reports.clear()
                        outer.cond.notify_all()
                    self._send_bytes(b'{"ok":true}', "application/json; charset=utf-8")
                    return

                self._send_bytes(b'{"error":"not_found"}', "application/json", status=404)

            def do_GET(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                qs = parse_qs(parsed.query)

                if parsed.path == "/__test/persist":
                    set_val = (qs.get("set") or [""])[0]
                    headers: dict[str, str] = {}
                    if set_val:
                        headers["Set-Cookie"] = (
                            f"gd_persist_cookie={set_val}; Max-Age=86400; Path=/; SameSite=Lax"
                        )
                    page = f"""<!doctype html>
<html><head><meta charset="utf-8"><title>GhostDesk Persistence Probe</title></head>
<body style="background:#0f172a;color:#f8fafc;font-family:monospace;padding:24px;">
  <h1 id="persist-heading">Profile Persistence Check</h1>
  <div id="persist-status" role="status">initializing</div>
  <script>
    const toSet = {json.dumps(set_val)};
    if (toSet) {{
      localStorage.setItem('gd_persist_ls', toSet);
    }}
    const cookieStr = document.cookie || '';
    const lsVal = localStorage.getItem('gd_persist_ls') || '';
    const summary = `COOKIE=${{cookieStr}} | LS=${{lsVal}}`;
    document.getElementById('persist-status').textContent = summary;
    document.title = 'Persist ' + summary;
    fetch('/__test/report', {{
      method: 'POST',
      headers: {{'Content-Type': 'application/json'}},
      body: JSON.stringify({{kind: 'persist', path: '/__test/persist', cookie: cookieStr, ls: lsVal, set: toSet}})
    }}).catch(() => {{}});
  </script>
</body></html>"""
                    self._send_bytes(page.encode("utf-8"), extra_headers=headers)
                    return

                if parsed.path == "/__test/tab2":
                    page = """<!doctype html>
<html><head><meta charset="utf-8"><title>GhostDesk Secondary Tab</title></head>
<body style="background:#1e293b;color:#f8fafc;font-family:sans-serif;padding:24px;">
  <h1>Secondary Multi-Tab Target</h1>
  <button id="tab2-btn" onclick="this.textContent='TAB2_CLICKED'">Second Tab Action</button>
</body></html>"""
                    self._send_bytes(page.encode("utf-8"))
                    return

                if parsed.path == "/__test/coord_grid":
                    html_doc = COORD_GRID_HTML.replace("</body>", f"{PROBE_SYNC_SNIPPET}\n</body>")
                    self._send_bytes(html_doc.encode("utf-8"))
                    return

                rel = parsed.path.lstrip("/")
                target = (outer.fixtures_dir / rel).resolve()
                if not str(target).startswith(str(outer.fixtures_dir) + os.sep) or not target.is_file():
                    self._send_bytes(b"Not Found", "text/plain; charset=utf-8", status=404)
                    return

                data = target.read_bytes()
                ctype = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
                if target.suffix.lower() == ".html":
                    ctype = "text/html; charset=utf-8"
                    if (qs.get("probe_sync") or ["0"])[0] == "1":
                        txt = data.decode("utf-8")
                        ridx = txt.rfind("</body>")
                        if ridx != -1:
                            txt = txt[:ridx] + f"{PROBE_SYNC_SNIPPET}\n" + txt[ridx:]
                        else:
                            txt = txt + PROBE_SYNC_SNIPPET
                        data = txt.encode("utf-8")
                self._send_bytes(data, ctype)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, name="gd-fixture-http", daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def url(self, path: str, probe_sync: bool = True) -> str:
        clean = path.lstrip("/")
        sep = "&" if "?" in clean else "?"
        if probe_sync and (clean.endswith(".html") or ".html?" in clean):
            return f"{self.base_url}/{clean}{sep}probe_sync=1"
        return f"{self.base_url}/{clean}"

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=3.0)

    def reset(self) -> None:
        with self.cond:
            self.reports.clear()
            self.latest_by_path.clear()
            self.persist_reports.clear()

    def wait_for_report(
        self,
        predicate: Callable[[dict[str, Any]], bool],
        timeout: float = 8.0,
    ) -> dict[str, Any] | None:
        deadline = time.monotonic() + timeout
        with self.cond:
            while True:
                for rep in reversed(self.reports):
                    if predicate(rep):
                        return rep
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return None
                self.cond.wait(timeout=min(0.25, rem))


@dataclass
class GhostDeskLiveHarness:
    """Live session handle bundling `GhostDeskConfig`, `LocalProcessDriver`, Gateway URL, and OAuth MCP helpers."""

    cfg: GhostDeskConfig
    driver: LocalProcessDriver
    fixtures: FixtureServer
    gateway_base_url: str
    daemon_base_url: str
    daemon_token: str
    client_id: str
    client_secret: str
    access_token: str
    xdg_runtime_dir: Path
    lock_token: str = ""
    repo_root: Path = REPO_ROOT

    @property
    def daemon_headers(self) -> dict[str, str]:
        return {"X-GhostDesk-Token": self.daemon_token}

    def mcp_headers(self, token: str | None = None) -> dict[str, str]:
        return {"Authorization": f"Bearer {token or self.access_token}"}

    def daemon_get(self, path: str, timeout: float = 15.0) -> httpx.Response:
        return httpx.get(
            f"{self.daemon_base_url}/{path.lstrip('/')}",
            headers=self.daemon_headers,
            timeout=timeout,
        )

    def daemon_post(
        self,
        path: str,
        payload: dict[str, Any] | None = None,
        timeout: float = 35.0,
    ) -> httpx.Response:
        return httpx.post(
            f"{self.daemon_base_url}/{path.lstrip('/')}",
            headers=self.daemon_headers,
            json=payload or {},
            timeout=timeout,
        )

    def mcp_rpc(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        req_id: int | str = 1,
        token: str | None = None,
        timeout: float = 45.0,
    ) -> httpx.Response:
        body: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            body["params"] = params
        return httpx.post(
            f"{self.gateway_base_url}/mcp",
            headers=self.mcp_headers(token),
            json=body,
            timeout=timeout,
        )

    def mcp_call(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        token: str | None = None,
        timeout: float = 45.0,
    ) -> dict[str, Any]:
        call_args = dict(arguments or {})
        if (
            tool_name not in ENV_MANAGEMENT_TOOLS
            and self.lock_token
            and "lock_token" not in call_args
        ):
            call_args["lock_token"] = self.lock_token
        resp = self.mcp_rpc(
            "tools/call",
            {"name": tool_name, "arguments": call_args},
            token=token,
            timeout=timeout,
        )
        assert resp.status_code == 200, f"MCP HTTP {resp.status_code}: {resp.text}"
        rpc_body = resp.json()
        assert "result" in rpc_body, f"Unexpected JSON-RPC error: {rpc_body}"
        return rpc_body["result"]

    def mcp_call_json(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        token: str | None = None,
        timeout: float = 45.0,
    ) -> dict[str, Any]:
        res = self.mcp_call(tool_name, arguments=arguments, token=token, timeout=timeout)
        text_blocks = [b["text"] for b in res.get("content", []) if b.get("type") == "text"]
        assert text_blocks, f"No text block in MCP result: {res}"
        return json.loads(text_blocks[0])

    def ensure_ai_control(self) -> None:
        self.daemon_post("/control", {"mode": "ai_auto", "reason": "pytest_reset"})
        boot = oauth.create_ui_bootstrap_token(self.cfg, env_name="default")
        with httpx.Client(base_url=self.gateway_base_url, timeout=10.0) as client:
            r_ui = client.get(f"/ui?token={boot}")
            if r_ui.status_code == 200:
                client.post("/api/ui/control", json={"mode": "ai_auto"})


@pytest.fixture(scope="session")
def fixture_server() -> FixtureServer:
    srv = FixtureServer(REPO_ROOT / "tests" / "fixtures")
    srv.start()
    try:
        yield srv
    finally:
        srv.stop()


@pytest.fixture(scope="session")
def ghostdesk_live(
    tmp_path_factory: pytest.TempPathFactory,
    fixture_server: FixtureServer,
) -> GhostDeskLiveHarness:
    state_dir = tmp_path_factory.mktemp("ghostdesk_state")
    daemon_port = pick_free_port()
    vnc_port = pick_free_port()
    gateway_port = pick_free_port()

    cfg = GhostDeskConfig(
        state_dir=state_dir,
        project_root=REPO_ROOT,
        gpu_mode="cpu",
        runtime_driver="local",
        resolution="1920x1080",
        daemon_host="127.0.0.1",
        daemon_port=daemon_port,
        vnc_host="127.0.0.1",
        vnc_port=vnc_port,
        gateway_host="127.0.0.1",
        gateway_port=gateway_port,
        reviewer_enabled=True,
        block_private_networks=True,
        allow_localhost_fixtures=True,
        allowed_localhost_ports=[fixture_server.port],
    )
    cfg.ensure_dirs()

    driver = LocalProcessDriver(cfg)

    prev_idle = os.environ.get("GHOSTDESK_WAYVNC_IDLE_SEC")
    os.environ["GHOSTDESK_WAYVNC_IDLE_SEC"] = "2"
    try:
        up_info = driver.up("default")
    finally:
        if prev_idle is None:
            os.environ.pop("GHOSTDESK_WAYVNC_IDLE_SEC", None)
        else:
            os.environ["GHOSTDESK_WAYVNC_IDLE_SEC"] = prev_idle

    assert up_info.get("ok") is True, f"LocalProcessDriver.up failed: {up_info}"
    assert up_info.get("daemon_health") is not None, f"Sandbox daemon failed health check: {up_info}"

    gateway_app = create_gateway_app(cfg)
    uv_config = uvicorn.Config(
        gateway_app,
        host="127.0.0.1",
        port=gateway_port,
        log_level="warning",
        access_log=False,
    )
    uv_server = uvicorn.Server(uv_config)
    gw_thread = threading.Thread(target=uv_server.run, name="gd-gateway-uvicorn", daemon=True)
    gw_thread.start()

    gateway_base = f"http://127.0.0.1:{gateway_port}"
    deadline = time.monotonic() + 8.0
    gw_ready = False
    while time.monotonic() < deadline:
        try:
            r = httpx.get(f"{gateway_base}/healthz", timeout=1.0)
            if r.status_code == 200 and r.json().get("ok"):
                gw_ready = True
                break
        except Exception:
            pass
        time.sleep(0.1)
    assert gw_ready, "FastAPI Unified Gateway failed to start on ephemeral port"

    client_id, client_secret = oauth.create_client(cfg, allowed_envs=["default"], label="pytest-live")
    tok_resp = httpx.post(
        f"{gateway_base}/oauth/token",
        data={
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
        },
        timeout=5.0,
    )
    assert tok_resp.status_code == 200, f"OAuth token issue failed: {tok_resp.text}"
    access_token = tok_resp.json()["access_token"]

    env_cfg = cfg.ensure_env("default")
    harness = GhostDeskLiveHarness(
        cfg=cfg,
        driver=driver,
        fixtures=fixture_server,
        gateway_base_url=gateway_base,
        daemon_base_url=env_cfg.daemon_base_url,
        daemon_token=env_cfg.daemon_token,
        client_id=client_id,
        client_secret=client_secret,
        access_token=access_token,
        xdg_runtime_dir=Path(up_info["xdg_runtime_dir"]),
    )

    try:
        # Phase-1 contract: every non-env-management MCP tool requires the exclusive
        # env lock. Lock once for the whole suite and release it on teardown.
        selected = harness.mcp_call_json(
            "env_select",
            {
                "env": "default",
                "agent_name": "pytest-live",
                "purpose": "smoke/e2e suite",
                "lock_ttl": 86400,
                "start_if_down": True,
            },
        )
        assert selected.get("lock_token"), f"env_select failed to lock default env: {selected}"
        harness.lock_token = str(selected["lock_token"])

        yield harness
    finally:
        if harness.lock_token:
            try:
                harness.mcp_call(
                    "env_unlock",
                    {"env": "default", "lock_token": harness.lock_token},
                )
            except Exception:
                pass
        uv_server.should_exit = True
        gw_thread.join(timeout=5.0)
        driver.down("default")
        __import__("shutil").rmtree(state_dir, ignore_errors=True)


@pytest.fixture(autouse=True)
def _reset_between_tests(ghostdesk_live: GhostDeskLiveHarness) -> None:
    ghostdesk_live.fixtures.reset()
    ghostdesk_live.ensure_ai_control()
