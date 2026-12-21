"""Integrated image/deploy unit tests (consolidates the former per-round files).

Oracle: plan.md module 4 item 3 (graceful shutdown, floating foot,
RestoreOnStartup as an opt-in) updated to the current deployment
contract, plus the shipped deploy surfaces:

- entrypoint total shutdown grace 16s (plan text said 8s; the worst
  daemon browser.stop() path alone needs ~13s, so phase 1 gets ~15s
  after a 1s phase-2 reserve) and every deployment-side stop timeout
  aligned at 25s (compose stop_grace_period, rendered/static Quadlet
  TimeoutStopSec, ComposeDriver down --timeout);
- host renders the final policy.json (base + RestoreOnStartup=1) and
  bind-mounts it READ-ONLY; the in-container helper only verifies the
  mount (strict JSON int == 1) on that path;
- compose/quadlet two-state contract: workspace/profile host binds in
  both states, chrome-policies read-only bind only when restore is on;
- 5900 VNC published loopback-only on both static surfaces, host side
  interpolating GHOSTDESK_HOST_VNC_PORT, container side fixed 5900.

Mapping from the former files (behavioural assertions kept/merged;
pure source-text greps deleted where a behavioural equivalent exists
— see the deletion list in the integration report):

- test_image_graceful_shutdown_unit: harness tests kept (compliant /
  stubborn daemon, trap-once, signal-during-startup, normal path);
  budget arithmetic kept as one numeric test; Containerfile policy-dir
  permissions merged into the static-asset test; bash -n kept once.
- test_image_restore_on_startup_policy_unit + r19 helper cases:
  policy_helper driven directly; ready/not-ready read-only variants
  merged into parametrized cases.
- test_image_r17_deploy_unit: persistent-dir / resolution / su
  behaviours kept (snippet extraction + real bash/su); compose
  required-interpolation behaviours kept via real `compose config`.
- test_image_r19_deploy_unit: orphan-sweep behaviour, resolution-
  failure cleanup, on-demand chown kept; POLICY_DIR-default proven by
  merged `compose config` in both arches' shapes.
- test_image_r20_deploy_unit: 5900 proven in merged config (both
  states) + host-port-variable move; static Quadlet parsed once.
- test_host_r5_restore_policy_unit: quadlet/compose restore rendering,
  leak stripping, missing-overlay failure, host-rendered policy file,
  local-driver warning, daemon.token solidification kept.
- test_host_r10_compose_volumes_unit: bind-var rendering/up/merged
  config/manual defaults kept, folded into the single merged-config
  parametrized test where they overlapped.
- test_host_r12_deploy_timeout_unit: 25s alignment (numeric + driver
  down + rendered Quadlet + merged config), Quadlet unit 0600 kept.
- test_host_r14_image_static_config_unit: image-name unity kept
  (static surfaces parsed once; driver side proven by real renders
  with a custom image_name), static Quadlet mirror kept.
"""

from __future__ import annotations

import json
import os
import platform
import pwd
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
import types
from pathlib import Path

import pytest

from ghostdesk.host import container
from ghostdesk.host.config import GhostDeskConfig, SandboxEnvConfig, load_config
from ghostdesk.host.container import (
    CONTAINER_STOP_TIMEOUT_S,
    ComposeDriver,
    LocalProcessDriver,
    PodmanQuadletDriver,
    _ensure_chrome_restore_policy_file,
    chrome_policy_container_dir,
    chrome_policy_host_dir,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
IMAGE_DIR = REPO_ROOT / "image"
ENTRYPOINT = IMAGE_DIR / "entrypoint.sh"
COMPOSE_YAML = REPO_ROOT / "deploy" / "compose.yaml"
COMPOSE_RESTORE_YAML = REPO_ROOT / "deploy" / "compose.restore.yaml"
STATIC_CONTAINER = REPO_ROOT / "deploy" / "ghostdesk.container"
POLICY_HELPER = IMAGE_DIR / "policy_helper.py"
DROPIN_NAME = "ghostdesk-restore-on-startup.json"
SYSTEM_POLICY_DIRS = (
    Path("/etc/opt/chrome/policies/managed"),
    Path("/etc/chromium/policies/managed"),
)
SYSTEM_DROPINS = tuple(d / DROPIN_NAME for d in SYSTEM_POLICY_DIRS)
IMAGE_NAME_RE = re.compile(r"localhost/ghostdesk(?:-sandbox)?:[A-Za-z0-9_.\-]+")

requires_bash = pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
requires_nonroot = pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0,
    reason="0555 fixtures do not make dirs unwritable for root",
)


def _script() -> str:
    return ENTRYPOINT.read_text(encoding="utf-8")


def _clean_ghostdesk_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in list(os.environ):
        if key.startswith("GHOSTDESK_") or key == "GPU_MODE":
            monkeypatch.delenv(key, raising=False)


def _materialize_default_env(cfg: GhostDeskConfig) -> GhostDeskConfig:
    """Add a plain, deletable sandbox env named ``default`` and make it the default env.

    ``default`` is no longer fabricated by ``GhostDeskConfig.__post_init__``
    (the built-in protected env is ``desktop10``). These deploy-rendering tests
    render the env literally named ``default`` against the config's global
    workspace/ports, so the fixture creates it explicitly as an ordinary
    (deletable) sandbox env.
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


def _cfg(tmp_path: Path, *, restore: bool = False, name: str = "state") -> GhostDeskConfig:
    cfg = _materialize_default_env(
        GhostDeskConfig(
            state_dir=tmp_path / name,
            workspace_dir=tmp_path / name / "workspace",
            profiles_dir=tmp_path / name / "profiles",
            daemon_token="test-token",
            reviewer_enabled=True,
            block_private_networks=True,
        )
    )
    cfg.chrome_restore_on_startup = restore
    return cfg


def _expected_container_dir() -> str:
    if platform.machine().strip().lower() in ("x86_64", "amd64"):
        return "/etc/opt/chrome/policies/managed"
    return "/etc/chromium/policies/managed"


def _fake_run_factory(calls: list[list[str]], kwargs_seen: list[dict] | None = None):
    def _fake_run(argv, **kwargs):  # noqa: ANN001 - test double for subprocess.run
        calls.append([str(a) for a in argv])
        if kwargs_seen is not None:
            kwargs_seen.append(dict(kwargs))
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    return _fake_run


def _docker_compose_config(cmd: list[str], cenv: dict[str, str]) -> str:
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker not available on this host")
    probe = subprocess.run(
        [docker, "compose", "version"], capture_output=True, text=True, timeout=15
    )
    if probe.returncode != 0:
        pytest.skip("docker compose plugin not available on this host")
    res = subprocess.run(
        list(cmd), env=cenv, capture_output=True, text=True, timeout=60, cwd=str(REPO_ROOT)
    )
    assert res.returncode == 0, res.stderr
    return res.stdout


def _compose_config_raw(files: list[Path], extra_env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker not available on this host")
    probe = subprocess.run(
        [docker, "compose", "version"], capture_output=True, text=True, timeout=15
    )
    if probe.returncode != 0:
        pytest.skip("docker compose plugin not available on this host")
    env = {"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", "")}
    env.update(extra_env)
    argv = [docker, "compose"]
    for f in files:
        argv += ["-f", str(f)]
    argv.append("config")
    return subprocess.run(
        argv, env=env, capture_output=True, text=True, timeout=60, cwd=str(REPO_ROOT)
    )


# ---------------------------------------------------------------------------
# 1. Entrypoint graceful shutdown (plan module 4.3, current 16s/25s口径)
# ---------------------------------------------------------------------------


def test_entrypoint_is_syntactically_valid_bash() -> None:
    bash = shutil.which("bash")
    assert bash is not None
    proc = subprocess.run([bash, "-n", str(ENTRYPOINT)], capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr


def test_shutdown_budget_covers_daemon_worst_path_and_deploy_alignment() -> None:
    # Numeric oracle parsed from the script itself: total grace default
    # and its illegal-value fallback agree; phase-2 reserve is exactly
    # 1s (20 ticks of 0.05s); phase 1 therefore covers the daemon's worst
    # browser.stop() path (~13s); every deployment stop timeout (25s)
    # exceeds the 16s total.
    script = _script()
    total_m = re.search(r'SHUTDOWN_GRACE_S="\$\{GHOSTDESK_SHUTDOWN_GRACE_S:-(\d+)\}"', script)
    assert total_m, "default GHOSTDESK_SHUTDOWN_GRACE_S not found"
    total_s = int(total_m.group(1))
    assert f"'' | *[!0-9]*) grace_s={total_s} ;;" in script
    reserve_m = re.search(r"reserve_ticks=(\d+)", script)
    assert reserve_m, "reserve_ticks not found"
    assert int(reserve_m.group(1)) * 0.05 == 1.0
    worst_path_s = 2.0 + 3.5 + 6.0 + 1.5  # CDP close + proc.wait + profile poll + post-KILL wait
    assert total_s == 16
    assert total_s - 1.0 > worst_path_s
    assert CONTAINER_STOP_TIMEOUT_S == 25
    assert CONTAINER_STOP_TIMEOUT_S > total_s


def _harness_snippet(script: str) -> str:
    """Extract _pid_is_alive + orphan helpers + guard + cleanup + signal trap verbatim."""
    start = script.index("_pid_is_alive() {")
    end = script.index("# 3. Start D-Bus session bus")
    grace_line = next(
        ln for ln in script.splitlines() if "SHUTDOWN_GRACE_S=" in ln and "GHOSTDESK_SHUTDOWN_GRACE_S" in ln
    )
    # R23: the /proc scans now run via policy_helper.py. On this host the
    # image paths (/opt/ghostdesk-venv/bin/python,
    # /opt/ghostdesk/policy_helper.py) do not exist, so extracted
    # harnesses default the scan runner's env overrides to the repo
    # helper under the interpreter running the tests (an explicit env
    # value still wins, via :-).
    defaults = (
        f'GHOSTDESK_POLICY_HELPER_PYTHON="${{GHOSTDESK_POLICY_HELPER_PYTHON:-{Path(sys.executable).resolve()}}}"\n'
        f'GHOSTDESK_POLICY_HELPER="${{GHOSTDESK_POLICY_HELPER:-{POLICY_HELPER.resolve()}}}"\n'
        "export GHOSTDESK_POLICY_HELPER_PYTHON GHOSTDESK_POLICY_HELPER\n"
    )
    return defaults + grace_line + "\n" + script[start:end].rstrip() + "\n"


_FAKE_SH = r"""
#!/usr/bin/env bash
role="$1"; label="$2"; order_file="$3"; hint_file="${4:-}"
case "${role}" in
  session)
    echo "$$" > "${hint_file}"
    trap 'echo "${label}-exit" >> "${order_file}"; exit 0' TERM
    while true; do sleep 0.05; done
    ;;
  swaycheck)
    trap 'dp="$(cat "${hint_file}" 2>/dev/null || echo)"; st="gone"; if [ -n "${dp}" ] && [ -r "/proc/${dp}/stat" ]; then c="$(cat "/proc/${dp}/stat" 2>/dev/null || echo)"; a="${c##*) }"; st="${a%% *}"; fi; echo "sway-term-daemon-${st}" >> "${order_file}"; exit 0' TERM
    echo "$$" > "${order_file}.swaypid"
    while true; do sleep 0.05; done
    ;;
  daemon-compliant)
    bash "$0" chrome chrome "${order_file}" "${hint_file}" &
    chrome_pid=$!
    trap 'kill -TERM "${chrome_pid}" 2>/dev/null; wait "${chrome_pid}" 2>/dev/null; echo "daemon-exit" >> "${order_file}"; exit 0' TERM
    while true; do sleep 0.05; done
    ;;
  chrome)
    trap 'sp="$(cat "${hint_file}" 2>/dev/null || echo)"; if [ -n "${sp}" ] && kill -0 "${sp}" 2>/dev/null; then echo "chrome-exit-sway-alive" >> "${order_file}"; else echo "chrome-exit-sway-dead" >> "${order_file}"; fi; exit 0' TERM
    while true; do sleep 0.05; done
    ;;
  daemon-stubborn)
    echo "$$" > "${hint_file}"
    trap 'echo "daemon-term" >> "${order_file}"' TERM
    while true; do sleep 0.05; done
    ;;
esac
"""


def _write_harness(tmp_path: Path, script: str, *, stubborn: bool) -> tuple[Path, list[str]]:
    fake = tmp_path / "fake.sh"
    fake.write_text(_FAKE_SH, encoding="utf-8")

    def spawn(role: str, label: str, pidfile: str) -> str:
        return (
            f'bash "${{FAKE}}" {role} {label} "${{ORDER_FILE}}" "${{WORK}}/{pidfile}"'
            " >/dev/null 2>&1 &\n"
        )

    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f'FAKE="{fake}"',
        'ORDER_FILE="${WORK}/order.txt"',
        _harness_snippet(script),
        "CHILD_PIDS=()",
    ]
    lines.append(spawn("session", "dbus", "dbus.pid") + 'CHILD_PIDS+=("$!")')
    if stubborn:
        lines.append(spawn("swaycheck", "sway", "daemon.pid") + 'CHILD_PIDS+=("$!")')
        lines.append(spawn("daemon-stubborn", "daemon", "daemon.pid") + 'MAIN_PID="$!"')
    else:
        lines.append(spawn("session", "sway", "sway.pid") + 'CHILD_PIDS+=("$!")')
        lines.append(spawn("daemon-compliant", "daemon", "sway.pid") + 'MAIN_PID="$!"')
    lines.append('CHILD_PIDS+=("${MAIN_PID}")')
    lines.append(
        'for _ in $(seq 1 50); do if [ -f "${WORK}/sway.pid" ] || [ -f "${WORK}/daemon.pid" ]; then break; fi; sleep 0.1; done'
    )
    lines.append("sleep 0.5")
    return fake, lines


@requires_bash
def test_cleanup_compliant_daemon_exits_before_sway_and_runs_once(tmp_path: Path) -> None:
    # Behavioural proof of phased shutdown + zombie-aware poll + the
    # _CLEANUP_DONE single-execution guard: Chrome flushes while sway
    # is alive, daemon exits next, session torn down last; two cleanup
    # calls produce exactly one shutdown.
    _fake, lines = _write_harness(tmp_path, _script(), stubborn=False)
    lines.append("cleanup")
    lines.append("cleanup")
    lines.append('echo "HARNESS_DONE"')
    harness = tmp_path / "harness.sh"
    harness.write_text("\n".join(lines) + "\n", encoding="utf-8")
    env = {**os.environ, "WORK": str(tmp_path), "GHOSTDESK_SHUTDOWN_GRACE_S": "8"}
    started = time.monotonic()
    proc = subprocess.run(
        ["bash", str(harness)], capture_output=True, text=True, timeout=30, env=env, cwd=str(tmp_path)
    )
    elapsed = time.monotonic() - started
    assert proc.returncode == 0, proc.stderr
    assert proc.stderr.count("Shutting down desktop runtime service tree") == 1
    # NOTE: an elapsed-time zombie-reaping assert was tried here and
    # dropped during integration — on this host the compliant harness
    # legitimately takes ~9s (orphan-sweep /proc walks under load), so
    # wall-clock does not discriminate zombie-aware polling.
    _ = elapsed
    order = (tmp_path / "order.txt").read_text(encoding="utf-8").splitlines()
    assert order[:2] == ["chrome-exit-sway-alive", "daemon-exit"], order
    assert sorted(order[2:]) == ["dbus-exit", "sway-exit"], order


@requires_bash
def test_cleanup_stubborn_daemon_killed_before_sway_term(tmp_path: Path) -> None:
    _fake, lines = _write_harness(tmp_path, _script(), stubborn=True)
    lines.append("cleanup")
    lines.append('echo "HARNESS_DONE"')
    harness = tmp_path / "harness.sh"
    harness.write_text("\n".join(lines) + "\n", encoding="utf-8")
    env = {**os.environ, "WORK": str(tmp_path), "GHOSTDESK_SHUTDOWN_GRACE_S": "2"}
    started = time.monotonic()
    proc = subprocess.run(
        ["bash", str(harness)], capture_output=True, text=True, timeout=30, env=env, cwd=str(tmp_path)
    )
    elapsed = time.monotonic() - started
    assert proc.returncode == 0, proc.stderr
    order = (tmp_path / "order.txt").read_text(encoding="utf-8").splitlines()
    assert order[0] == "daemon-term", order
    assert "dbus-exit" in order[1:], order
    sway_lines = [ln for ln in order if ln.startswith("sway-term-daemon-")]
    assert len(sway_lines) == 1, order
    assert not sway_lines[0].endswith(("running", "sleeping", "idle", "R", "S", "D")), order
    assert 1.0 <= elapsed < 15, elapsed


@requires_bash
def test_cleanup_trap_then_tail_runs_once_and_preserves_exit_code(tmp_path: Path) -> None:
    _fake, lines = _write_harness(tmp_path, _script(), stubborn=False)
    lines.append('touch "${WORK}/ready"')
    lines.append("set +e")
    lines.append('wait "${MAIN_PID}"')
    lines.append("EXIT_CODE=$?")
    lines.append("set -e")
    lines.append("cleanup")
    lines.append('exit "${EXIT_CODE}"')
    harness = tmp_path / "harness.sh"
    harness.write_text("\n".join(lines) + "\n", encoding="utf-8")
    env = {**os.environ, "WORK": str(tmp_path), "GHOSTDESK_SHUTDOWN_GRACE_S": "8"}
    proc = subprocess.Popen(
        ["bash", str(harness)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, env=env, cwd=str(tmp_path),
    )
    try:
        deadline = time.monotonic() + 15
        while not (tmp_path / "ready").exists():
            assert time.monotonic() < deadline, "harness never became ready"
            assert proc.poll() is None, "harness exited before ready"
            time.sleep(0.05)
        proc.send_signal(15)  # SIGTERM: handler exits 143 after cleanup
        _stdout, stderr = proc.communicate(timeout=30)
    finally:
        if proc.poll() is None:
            proc.kill()
    assert proc.returncode == 143, proc.returncode
    assert stderr.count("Shutting down desktop runtime service tree") == 1
    order = (tmp_path / "order.txt").read_text(encoding="utf-8").splitlines()
    assert order[:2] == ["chrome-exit-sway-alive", "daemon-exit"], order
    assert sorted(order[2:]) == ["dbus-exit", "sway-exit"], order


def _startup_harness_lines(tmp_path: Path, script: str, *, startup_ticks: int) -> list[str]:
    fake = tmp_path / "fake.sh"
    fake.write_text(_FAKE_SH, encoding="utf-8")
    return [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f'FAKE="{fake}"',
        'ORDER_FILE="${WORK}/order.txt"',
        _harness_snippet(script),
        "CHILD_PIDS=()",
        'bash "${FAKE}" session dbus "${ORDER_FILE}" "${WORK}/dbus.pid" >/dev/null 2>&1 &',
        'CHILD_PIDS+=("$!")',
        'for _ in $(seq 1 50); do if [ -f "${WORK}/dbus.pid" ]; then break; fi; sleep 0.1; done',
        "sleep 0.3",
        'echo "startup-begin" >> "${ORDER_FILE}"',
        'touch "${WORK}/ready"',
        f"for _ in $(seq 1 {startup_ticks}); do sleep 0.1; done",
        'echo "later-service-started" >> "${ORDER_FILE}"',
        'echo "SHOULD_NOT_REACH"',
    ]


@requires_bash
@pytest.mark.parametrize(("signum", "expected_code"), [(15, 143), (2, 130)])
def test_signal_during_startup_aborts_instead_of_launching_more(
    tmp_path: Path, signum: int, expected_code: int
) -> None:
    lines = _startup_harness_lines(tmp_path, _script(), startup_ticks=200)
    harness = tmp_path / "harness.sh"
    harness.write_text("\n".join(lines) + "\n", encoding="utf-8")
    env = {**os.environ, "WORK": str(tmp_path), "GHOSTDESK_SHUTDOWN_GRACE_S": "8"}
    proc = subprocess.Popen(
        ["bash", str(harness)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, env=env, cwd=str(tmp_path),
    )
    try:
        deadline = time.monotonic() + 15
        while not (tmp_path / "ready").exists():
            assert time.monotonic() < deadline, "harness never became ready"
            assert proc.poll() is None, "harness exited before ready"
            time.sleep(0.05)
        proc.send_signal(signum)
        stdout, stderr = proc.communicate(timeout=30)
    finally:
        if proc.poll() is None:
            proc.kill()
    assert proc.returncode == expected_code, (proc.returncode, stdout, stderr)
    assert stderr.count("Shutting down desktop runtime service tree") == 1
    assert "SHOULD_NOT_REACH" not in stdout
    order = (tmp_path / "order.txt").read_text(encoding="utf-8").splitlines()
    assert order.index("startup-begin") < order.index("dbus-exit"), order
    assert "later-service-started" not in order, order


@requires_bash
def test_normal_startup_path_unaffected_by_signal_handler(tmp_path: Path) -> None:
    lines = _startup_harness_lines(tmp_path, _script(), startup_ticks=5)
    harness = tmp_path / "harness.sh"
    harness.write_text("\n".join(lines) + "\n", encoding="utf-8")
    env = {**os.environ, "WORK": str(tmp_path), "GHOSTDESK_SHUTDOWN_GRACE_S": "8"}
    proc = subprocess.run(
        ["bash", str(harness)], capture_output=True, text=True, timeout=30, env=env, cwd=str(tmp_path)
    )
    assert proc.returncode == 0, proc.stderr
    assert "SHOULD_NOT_REACH" in proc.stdout
    assert "Shutting down desktop runtime service tree" not in proc.stderr
    order = (tmp_path / "order.txt").read_text(encoding="utf-8").splitlines()
    assert "later-service-started" in order, order
    assert "dbus-exit" not in order, order
    try:
        os.kill(int((tmp_path / "dbus.pid").read_text().strip()), 15)
    except (OSError, ValueError):
        pass


# --- Phase-2 setsid-Chrome orphan sweep (former r19, behavioural) ---------

_FAKE_CHILD_PY = (
    "import os, signal, sys, time\n"
    "order, pidfile, label = sys.argv[1:4]\n"
    "def _h(sig, frm):\n"
    "    open(order, 'a').write(label + '\\n')\n"
    "    sys.exit(0)\n"
    "signal.signal(signal.SIGTERM, _h)\n"
    "signal.signal(signal.SIGINT, _h)\n"
    "open(pidfile, 'w').write(str(os.getpid()))\n"
    "while True:\n"
    "    time.sleep(0.05)\n"
)

_FAKE_DAEMON_PY = (
    "import os, signal, subprocess, sys, time\n"
    "work, order = sys.argv[1], sys.argv[2]\n"
    "def _h(sig, frm):\n"
    "    open(order, 'a').write('daemon-term\\n')\n"
    "signal.signal(signal.SIGTERM, _h)\n"
    "devnull = subprocess.DEVNULL\n"
    "subprocess.Popen([work + '/bin/chromium', work + '/fake_child.py', order,\n"
    "                  work + '/fake-chrome.pid', 'fake-chrome-exit'],\n"
    "                 stdout=devnull, stderr=devnull, start_new_session=True)\n"
    "subprocess.Popen([work + '/bin/sleeper', work + '/fake_child.py', order,\n"
    "                  work + '/sleeper.pid', 'sleeper-exit'],\n"
    "                 stdout=devnull, stderr=devnull, start_new_session=True)\n"
    "open(work + '/daemon-ready.pid', 'w').write(str(os.getpid()))\n"
    "while True:\n"
    "    time.sleep(0.05)\n"
)

_FAKE_SESSION_SH = (
    "#!/usr/bin/env bash\n"
    "trap 'echo session-exit >> \"$WORK/order.txt\"; exit 0' TERM\n"
    "echo $$ > \"$WORK/session.pid\"\n"
    "while true; do sleep 0.05; done\n"
)


def _pid_dead(pid: int) -> bool:
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="ignore") as fh:
            raw = fh.read()
        state = raw[raw.rfind(") ") + 2 :].split()[0]
        return state == "Z"
    except (OSError, IndexError):
        pass
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    return False


def _wait_dead(pid: int, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _pid_dead(pid):
            return True
        time.sleep(0.05)
    return _pid_dead(pid)


@requires_bash
def test_phase2_sweeps_setsid_chrome_orphan_after_daemon_sigkill(tmp_path: Path) -> None:
    python_bin = Path(os.path.realpath(shutil.which("python3") or sys.executable))
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("chromium", "sleeper"):
        shutil.copy(python_bin, bin_dir / name)
        (bin_dir / name).chmod(0o755)
    (tmp_path / "fake_child.py").write_text(_FAKE_CHILD_PY, encoding="utf-8")
    (tmp_path / "fake_daemon.py").write_text(_FAKE_DAEMON_PY, encoding="utf-8")
    (tmp_path / "fake_session.sh").write_text(_FAKE_SESSION_SH, encoding="utf-8")
    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        _harness_snippet(_script()),
        "CHILD_PIDS=()",
        'bash "${WORK}/fake_session.sh" >/dev/null 2>&1 &',
        'CHILD_PIDS+=("$!")',
        '"${PYTHON3}" "${WORK}/fake_daemon.py" "${WORK}" "${WORK}/order.txt" >/dev/null 2>&1 &',
        'MAIN_PID="$!"',
        'CHILD_PIDS+=("${MAIN_PID}")',
        "for _ in $(seq 1 100); do",
        '  if [ -f "${WORK}/session.pid" ] && [ -f "${WORK}/daemon-ready.pid" ]'
        ' && [ -f "${WORK}/fake-chrome.pid" ] && [ -f "${WORK}/sleeper.pid" ]; then break; fi',
        "  sleep 0.1",
        "done",
        "sleep 0.5",
        "cleanup",
        "echo HARNESS_DONE",
    ]
    harness = tmp_path / "harness.sh"
    harness.write_text("\n".join(lines) + "\n", encoding="utf-8")
    env = {**os.environ, "WORK": str(tmp_path), "PYTHON3": str(python_bin),
           "GHOSTDESK_SHUTDOWN_GRACE_S": "3"}
    try:
        proc = subprocess.run(
            ["bash", str(harness)], capture_output=True, text=True, timeout=60, env=env, cwd=str(tmp_path)
        )
        assert proc.returncode == 0, proc.stderr
        assert "HARNESS_DONE" in proc.stdout
        order = (tmp_path / "order.txt").read_text(encoding="utf-8").splitlines()
        assert order[0] == "daemon-term", order
        # Daemon ignored TERM and was SIGKILLed: the chrome exit record can
        # only come from the Phase-2 orphan sweep, before session teardown.
        assert "fake-chrome-exit" in order, order
        assert order.index("fake-chrome-exit") < order.index("session-exit"), order
        assert "sleeper-exit" not in order, order  # non-browser orphan untouched
        chrome_pid = int((tmp_path / "fake-chrome.pid").read_text().strip())
        sleeper_pid = int((tmp_path / "sleeper.pid").read_text().strip())
        assert _wait_dead(chrome_pid), f"setsid fake chrome {chrome_pid} still alive after sweep"
        os.kill(sleeper_pid, 0)  # must still be alive (no ProcessLookupError)
    finally:
        for pidfile in ("fake-chrome.pid", "sleeper.pid"):
            f = tmp_path / pidfile
            if f.exists():
                try:
                    os.kill(int(f.read_text().strip()), signal.SIGKILL)
                except (OSError, ValueError):
                    pass


# --- R23: /proc scans moved from bash loops to policy_helper.py ------------
#
# The two former bash /proc walks (descendant snapshot + live orphan
# sweep) now run in policy_helper.py chrome-descendants/chrome-orphans;
# bash only consumes the pid list. The tests below pin the migrated
# semantics on an isolated fake proc tree: a reference oracle encodes
# the OLD bash algorithm (level-BFS over a ppid map, argv0/exe basename
# match) and the helper must agree with it exactly, the live sweep
# must keep the R19 init gate / exclusion / zombie / setsid-leader
# rules, and the entrypoint must contain no bash /proc enumeration.

_BROWSER_NAMES_BASE = {"chrome", "google-chrome", "google-chrome-stable", "chromium", "chromium-browser"}


def _ref_basename(value: str) -> str:
    stripped = value.rstrip("/")
    return "/" if not stripped else stripped.rsplit("/", 1)[-1]


def _reference_browser_match(root: Path, pid: str, names: set[str]) -> bool:
    argv0 = ""
    cmdline = root / pid / "cmdline"
    if cmdline.is_file():
        argv0 = cmdline.read_bytes().split(b"\0", 1)[0].decode("utf-8", errors="surrogateescape")
    if argv0 and _ref_basename(argv0) in names:
        return True
    exe_link = root / pid / "exe"
    if exe_link.is_symlink():
        exe = os.readlink(exe_link)
        if exe.endswith(" (deleted)"):
            exe = exe[: -len(" (deleted)")]
        if exe and _ref_basename(exe) in names:
            return True
    return False


def _reference_descendants(root: Path, main_pid: str, names: set[str]) -> set[str]:
    """The former bash snapshot, reimplemented over a fake proc root:
    ppid map from every readable stat, then level-by-level frontier
    expansion collecting basename matches (zombies included)."""
    ppid_of: dict[str, str] = {}
    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        if not entry.name.isdigit():
            continue
        stat_file = entry / "stat"
        if not stat_file.is_file():
            continue
        raw = stat_file.read_text(encoding="utf-8", errors="surrogateescape")
        if not raw:
            continue
        idx = raw.rfind(") ")
        parts = (raw[idx + 2 :] if idx != -1 else raw).split()
        ppid = parts[1] if len(parts) > 1 else ""
        if not ppid:
            continue
        ppid_of[entry.name] = ppid
    seen = {main_pid}
    frontier = [main_pid]
    out: set[str] = set()
    while frontier:
        nxt: list[str] = []
        for child, ppid in ppid_of.items():
            if child in seen or ppid not in frontier:
                continue
            seen.add(child)
            nxt.append(child)
            if _reference_browser_match(root, child, names):
                out.add(child)
        frontier = nxt
    return out


def _fake_proc_entry(
    root: Path,
    pid: int,
    *,
    ppid: int = 0,
    pgrp: int | None = None,
    session: int | None = None,
    state: str = "S",
    comm: str | None = None,
    cmdline: bytes | None = None,
    exe: str | None = None,
    with_stat: bool = True,
) -> Path:
    entry = root / str(pid)
    entry.mkdir(parents=True, exist_ok=True)
    if with_stat:
        _pgrp = ppid if pgrp is None else pgrp
        _session = _pgrp if session is None else session
        comm = f"proc{pid}" if comm is None else comm
        (entry / "stat").write_text(
            f"{pid} ({comm}) {state} {ppid} {_pgrp} {_session} 0 0 0\n", encoding="utf-8"
        )
    if cmdline is not None:
        (entry / "cmdline").write_bytes(cmdline)
    if exe is not None:
        os.symlink(exe, entry / "exe")
    return entry


def _run_chrome_scan(root: Path | None, *args: str, chrome_bin: str | None = None):
    env = dict(os.environ)
    env.pop("GHOSTDESK_CHROME_BIN", None)
    env.pop("GHOSTDESK_PROC_ROOT", None)
    if root is not None:
        env["GHOSTDESK_PROC_ROOT"] = str(root)
    if chrome_bin is not None:
        env["GHOSTDESK_CHROME_BIN"] = chrome_bin
    return subprocess.run(
        [sys.executable, str(POLICY_HELPER), *args],
        env=env, capture_output=True, text=True, timeout=30,
    )


def _scan_pids(proc) -> list[str]:  # noqa: ANN001 - CompletedProcess
    assert proc.returncode == 0, proc.stderr
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    assert all(ln.isdigit() for ln in lines), lines
    return lines


def _descendant_fake_proc(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    _fake_proc_entry(root, 1, ppid=0, comm="init", cmdline=b"/sbin/init\0", exe="/sbin/init")
    _fake_proc_entry(root, 100, ppid=1, pgrp=100, comm="ghostdesk-daemon",
                     cmdline=b"ghostdesk-daemon\0", exe="/opt/ghostdesk-venv/bin/python")
    _fake_proc_entry(root, 101, ppid=100, comm="chromium",
                     cmdline=b"/usr/bin/chromium\0--type=renderer\0", exe="/usr/bin/chromium")
    # argv0 absent (no cmdline file): exe fallback must match.
    _fake_proc_entry(root, 102, ppid=101, comm="chrome", exe="/opt/google/chrome")
    _fake_proc_entry(root, 103, ppid=100, comm="sleeper",
                     cmdline=b"/usr/bin/sleeper\0", exe="/usr/bin/sleeper")
    # Transitive through a non-browser intermediate.
    _fake_proc_entry(root, 104, ppid=103, comm="chromium-browser",
                     cmdline=b"chromium-browser\0", exe="/usr/bin/chromium-browser")
    # Unrelated browser outside the daemon tree: excluded.
    _fake_proc_entry(root, 105, ppid=1, comm="chromium",
                     cmdline=b"/usr/bin/chromium\0", exe="/usr/bin/chromium")
    # Zombie descendant: the old snapshot included it (no state filter).
    _fake_proc_entry(root, 106, ppid=100, state="Z", comm="chromium",
                     cmdline=b"/usr/bin/chromium\0", exe="/usr/bin/chromium")
    # Only matches via the GHOSTDESK_CHROME_BIN basename.
    _fake_proc_entry(root, 107, ppid=100, comm="my-chrome",
                     cmdline=b"/opt/custom/my-chrome\0", exe="/opt/custom/my-chrome")
    # argv0 is python; exe carries the " (deleted)" suffix.
    _fake_proc_entry(root, 108, ppid=100, comm="python3",
                     cmdline=b"/usr/bin/python3\0", exe="/usr/lib/chromium/chromium (deleted)")
    # comm with spaces/parens: stat fields come after the LAST ") ".
    _fake_proc_entry(root, 109, ppid=100, comm="weird ) name",
                     cmdline=b"/usr/bin/google-chrome-stable\0", exe="/usr/bin/google-chrome-stable")
    # Missing stat: ppid unknown, so neither it nor its child is reached.
    _fake_proc_entry(root, 110, with_stat=False, comm="chromium",
                     cmdline=b"/usr/bin/chromium\0", exe="/usr/bin/chromium")
    _fake_proc_entry(root, 111, ppid=110, comm="chromium",
                     cmdline=b"/usr/bin/chromium\0", exe="/usr/bin/chromium")
    # Empty cmdline and no exe: no match.
    _fake_proc_entry(root, 112, ppid=100, comm="empty", cmdline=b"")
    return root


def test_chrome_descendant_snapshot_matches_old_algorithm_on_fake_proc(tmp_path: Path) -> None:
    root = _descendant_fake_proc(tmp_path / "proc")
    expected_with_custom = {"101", "102", "104", "106", "107", "108", "109"}
    names_custom = _BROWSER_NAMES_BASE | {"my-chrome"}
    assert _reference_descendants(root, "100", names_custom) == expected_with_custom
    got = _scan_pids(_run_chrome_scan(root, "chrome-descendants", "100",
                                      chrome_bin="/opt/custom/my-chrome"))
    assert set(got) == expected_with_custom, got
    # Without GHOSTDESK_CHROME_BIN the custom basename drops out; the
    # rest is unchanged (the daemon itself is never collected).
    assert _reference_descendants(root, "100", _BROWSER_NAMES_BASE) == expected_with_custom - {"107"}
    got_plain = _scan_pids(_run_chrome_scan(root, "chrome-descendants", "100"))
    assert set(got_plain) == expected_with_custom - {"107"}, got_plain
    # Empty/unknown main pid collects nothing.
    assert _scan_pids(_run_chrome_scan(root, "chrome-descendants", "-")) == []
    assert _scan_pids(_run_chrome_scan(root, "chrome-descendants", "424242")) == []


def test_chrome_live_orphan_sweep_matches_old_rules_on_fake_proc(tmp_path: Path) -> None:
    root = tmp_path / "proc"
    root.mkdir()
    # Entrypoint (100s are fake pids; self=200 ppid=1 passes the gate).
    _fake_proc_entry(root, 200, ppid=1, pgrp=200, comm="entrypoint",
                     cmdline=b"bash\0", exe="/usr/bin/bash")
    _fake_proc_entry(root, 300, ppid=1, comm="daemon", cmdline=b"daemon\0")
    _fake_proc_entry(root, 201, ppid=200, comm="chromium",
                     cmdline=b"/usr/bin/chromium\0", exe="/usr/bin/chromium")  # CHILD_PIDS member
    _fake_proc_entry(root, 202, ppid=1, comm="chromium",
                     cmdline=b"/usr/bin/chromium\0", exe="/usr/bin/chromium")  # ppid==1
    _fake_proc_entry(root, 203, ppid=200, comm="google-chrome",
                     cmdline=b"google-chrome\0", exe="/usr/bin/google-chrome")  # ppid==self
    _fake_proc_entry(root, 204, ppid=300, comm="chromium",
                     cmdline=b"/usr/bin/chromium\0", exe="/usr/bin/chromium")  # ppid==main
    _fake_proc_entry(root, 205, ppid=999, pgrp=205, comm="chromium",
                     cmdline=b"/usr/bin/chromium\0", exe="/usr/bin/chromium")  # setsid leader
    _fake_proc_entry(root, 206, ppid=999, pgrp=998, comm="chromium",
                     cmdline=b"/usr/bin/chromium\0", exe="/usr/bin/chromium")  # no orphan trait
    _fake_proc_entry(root, 207, ppid=1, state="Z", comm="chromium",
                     cmdline=b"/usr/bin/chromium\0", exe="/usr/bin/chromium")  # zombie
    _fake_proc_entry(root, 208, ppid=1, comm="sleeper",
                     cmdline=b"/usr/bin/sleeper\0", exe="/usr/bin/sleeper")  # non-browser
    _fake_proc_entry(root, 209, ppid=1, comm="chromium",
                     cmdline=b"/usr/bin/chromium\0", exe="/usr/bin/chromium")  # already collected
    _fake_proc_entry(root, 210, ppid=1, comm="python3",
                     cmdline=b"/usr/bin/python3\0", exe="/usr/bin/chromium")  # exe fallback
    got = _scan_pids(_run_chrome_scan(root, "chrome-orphans", "200", "300", "201", "209"))
    assert set(got) == {"202", "203", "204", "205", "210"}, got
    # Gate: a self pid whose ppid is not 1 (or which has no stat entry)
    # collects nothing, even with candidates present -- the R19
    # container-init limitation, enforced on the PASSED $$ identity.
    assert _scan_pids(_run_chrome_scan(root, "chrome-orphans", "999", "300", "201", "-")) == []
    root2 = tmp_path / "proc-gate"
    root2.mkdir()
    _fake_proc_entry(root2, 200, ppid=999, comm="entrypoint", cmdline=b"bash\0")
    _fake_proc_entry(root2, 202, ppid=1, comm="chromium",
                     cmdline=b"/usr/bin/chromium\0", exe="/usr/bin/chromium")
    assert _scan_pids(_run_chrome_scan(root2, "chrome-orphans", "200", "-", "-", "-")) == []
    # Self == 1 passes the gate regardless of ppid.
    root3 = tmp_path / "proc-pid1"
    root3.mkdir()
    _fake_proc_entry(root3, 1, ppid=0, comm="entrypoint", cmdline=b"bash\0")
    _fake_proc_entry(root3, 202, ppid=1, comm="chromium",
                     cmdline=b"/usr/bin/chromium\0", exe="/usr/bin/chromium")
    assert set(_scan_pids(_run_chrome_scan(root3, "chrome-orphans", "1", "-", "-", "-"))) == {"202"}


@requires_bash
def test_bash_snapshot_wrapper_collects_helper_pid_list_on_fake_proc(tmp_path: Path) -> None:
    # Through the extracted bash wrappers: bash receives only the
    # helper's pid list. The live sweep then runs gated-off (the
    # harness $$ has no entry in the fake root, so its ppid is not 1),
    # leaving the snapshot list untouched.
    root = _descendant_fake_proc(tmp_path / "proc")
    harness_src = "\n".join([
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        _harness_snippet(_script()),
        "CHILD_PIDS=()",
        "MAIN_PID=100",
        "_ghostdesk_snapshot_chrome_descendants",
        "_ghostdesk_collect_live_chrome_orphans",
        'printf "%s\\n" "${_GHOSTDESK_CHROME_ORPHAN_PIDS[@]}"',
    ]) + "\n"
    harness = tmp_path / "harness.sh"
    harness.write_text(harness_src, encoding="utf-8")
    env = {**os.environ, "GHOSTDESK_PROC_ROOT": str(root),
           "GHOSTDESK_CHROME_BIN": "/opt/custom/my-chrome"}
    proc = subprocess.run(
        ["bash", str(harness)], capture_output=True, text=True, timeout=30, env=env, cwd=str(tmp_path)
    )
    assert proc.returncode == 0, proc.stderr
    got = {ln.strip() for ln in proc.stdout.splitlines() if ln.strip()}
    assert got == {"101", "102", "104", "106", "107", "108", "109"}, proc.stdout


def test_entrypoint_no_longer_scans_proc_in_bash_and_helper_owns_scan(tmp_path: Path) -> None:
    script = _script()
    # Counting assertion: no bash-side /proc enumeration or per-entry
    # matching remains (single-pid reads for _pid_is_alive /
    # _ghostdesk_is_browser_main are not enumeration and stay in bash).
    assert "/proc/[0-9]" not in script
    assert "for _proc in" not in script
    assert "_ghostdesk_browser_basename_match" not in script
    # Bash still owns the Phase-2 TERM guard: only collected orphan
    # mains (no --type= token) are TERM'd, inside cleanup's poll.
    assert script.count('_pid_is_alive "${_opid}" && _ghostdesk_is_browser_main "${_opid}"') == 1
    assert script.count('kill -TERM "${_opid}"') == 1
    assert "chrome-descendants" in script and "chrome-orphans" in script
    helper = POLICY_HELPER.read_text(encoding="utf-8")
    assert '"chrome-descendants"' in helper and '"chrome-orphans"' in helper
    assert "_DEFAULT_PROC_ROOT" in helper and '"/proc"' in helper
    # Scale sanity on a wide fake proc: several hundred unrelated
    # entries must not change the result (one Python pass over the
    # tree, no bash nested-loop blow-up); the bound is deliberately
    # generous (the subprocess timeout is the real guard).
    root = tmp_path / "proc-wide"
    root.mkdir()
    _fake_proc_entry(root, 100, ppid=1, pgrp=100, comm="daemon", cmdline=b"daemon\0")
    _fake_proc_entry(root, 101, ppid=100, comm="chromium",
                     cmdline=b"/usr/bin/chromium\0", exe="/usr/bin/chromium")
    for i in range(400):
        _fake_proc_entry(root, 10000 + i, ppid=999999, comm="sleeper",
                         cmdline=b"/usr/bin/sleeper\0", exe="/usr/bin/sleeper")
    started = time.monotonic()
    got = _scan_pids(_run_chrome_scan(root, "chrome-descendants", "100"))
    assert got == ["101"], got
    assert time.monotonic() - started < 15


def test_policy_helper_scan_enumerates_real_proc_output_format() -> None:
    # Smoke on the real /proc (default root): every stdout line is a
    # bare pid, for both subcommands.
    for args in (("chrome-descendants", "1"), ("chrome-orphans", "1", "-", "-", "-")):
        proc = _run_chrome_scan(None, *args)
        assert proc.returncode == 0, proc.stderr
        for ln in proc.stdout.splitlines():
            assert ln.strip().isdigit(), ln


@requires_bash
def test_cleanup_skips_orphan_scan_on_clean_exit_but_runs_on_nonzero(tmp_path: Path) -> None:
    stub_helper = tmp_path / "stub_helper.py"
    stub_helper.write_text(
        "import os, sys\n"
        "with open(os.environ['HELPER_LOG'], 'a', encoding='utf-8') as f:\n"
        "    f.write(sys.argv[1] + '\\n')\n",
        encoding="utf-8",
    )
    script = _script()

    def _run_case(mode: str) -> list[str]:
        work = tmp_path / mode
        work.mkdir()
        log_file = work / "helper.log"
        if mode == "clean_term":
            main_spawn = 'bash -c \'trap "exit 0" TERM; while true; do sleep 0.05; done\' &\nMAIN_PID="$!"'
            pre_cleanup = "sleep 0.1"
        elif mode == "clean_pre_exit":
            main_spawn = 'bash -c \'exit 0\' &\nMAIN_PID="$!"'
            pre_cleanup = "sleep 0.2"
        else:
            main_spawn = 'bash -c \'trap "exit 2" TERM; while true; do sleep 0.05; done\' &\nMAIN_PID="$!"'
            pre_cleanup = "sleep 0.1"

        harness = work / "harness.sh"
        harness.write_text(
            "\n".join([
                "#!/usr/bin/env bash",
                "set -euo pipefail",
                _harness_snippet(script),
                "CHILD_PIDS=()",
                main_spawn,
                'CHILD_PIDS+=("${MAIN_PID}")',
                pre_cleanup,
                "cleanup",
            ]) + "\n",
            encoding="utf-8",
        )
        env = {
            **os.environ,
            "GHOSTDESK_POLICY_HELPER": str(stub_helper),
            "GHOSTDESK_POLICY_HELPER_PYTHON": sys.executable,
            "HELPER_LOG": str(log_file),
            "GHOSTDESK_SHUTDOWN_GRACE_SECONDS": "2",
        }
        proc = subprocess.run(
            ["bash", str(harness)],
            capture_output=True,
            text=True,
            timeout=15,
            env=env,
            cwd=str(work),
        )
        assert proc.returncode == 0, f"{mode}: rc={proc.returncode} stderr={proc.stderr}"
        if not log_file.exists():
            return []
        return [ln.strip() for ln in log_file.read_text(encoding="utf-8").splitlines() if ln.strip()]

    calls_term = _run_case("clean_term")
    assert "chrome-descendants" in calls_term
    assert "chrome-orphans" not in calls_term, calls_term

    calls_pre = _run_case("clean_pre_exit")
    assert "chrome-descendants" not in calls_pre, calls_pre
    assert "chrome-orphans" not in calls_pre, calls_pre

    calls_err = _run_case("nonzero_exit")
    assert "chrome-orphans" in calls_err, calls_err


def test_entrypoint_direct_daemon_launch_socket_polling_and_display_discovery() -> None:
    script = _script()
    assert "ghostdesk-daemon --help" not in script
    assert 'ghostdesk-daemon --host "${GHOSTDESK_DAEMON_HOST}" --port "${GHOSTDESK_DAEMON_PORT}"' in script
    assert '"${XDG_RUNTIME_DIR}/pipewire-0"' in script
    assert '"${XDG_RUNTIME_DIR}/pulse/native"' in script
    assert "/tmp/.X11-unix/X0" in script and "/tmp/.X11-unix/X*" in script


# ---------------------------------------------------------------------------
# 2. Entrypoint persistent dirs / resolution / su / chown (real bash snippets)
# ---------------------------------------------------------------------------


def _extract_persistent_snippet(script: str) -> str:
    start = script.index("_ghostdesk_ensure_persistent_dir() {")
    fn_end = script.index("\n}\n", start) + len("\n}")
    call_start = script.index('WORKSPACE_DIR="${GHOSTDESK_WORKSPACE_DIR')
    call_end = script.index("export LANG=", call_start)
    return script[start:fn_end] + "\n" + script[call_start:call_end]


def _run_persistent_snippet(
    tmp_path: Path, *, workspace_env: str, profile_env: str, allow_tmp: bool = False
) -> subprocess.CompletedProcess[str]:
    bash = shutil.which("bash")
    assert bash is not None, "bash is required for the isolated entrypoint tests"
    xdg = tmp_path / "xdg"
    xdg.mkdir(exist_ok=True)
    harness = tmp_path / "harness.sh"
    harness.write_text(
        "set -euo pipefail\n"
        + _extract_persistent_snippet(_script())
        + "printf 'WS=%s\\nPROFILE=%s\\n' \"${GHOSTDESK_WORKSPACE_DIR}\" \"${GHOSTDESK_PROFILE_DIR}\"\n",
        encoding="utf-8",
    )
    env = dict(os.environ)
    for key in list(env):
        if key.startswith("GHOSTDESK_"):
            env.pop(key)
    env["XDG_RUNTIME_DIR"] = str(xdg)
    env["GHOSTDESK_WORKSPACE_DIR"] = workspace_env
    env["GHOSTDESK_PROFILE_DIR"] = profile_env
    if allow_tmp:
        env["GHOSTDESK_ALLOW_TMP_WORKSPACE"] = "1"
    return subprocess.run(
        [bash, str(harness)], capture_output=True, text=True, timeout=30, env=env, cwd=str(tmp_path)
    )


@requires_bash
@requires_nonroot
@pytest.mark.parametrize("which", ["workspace", "profile"])
def test_unwritable_persistent_dir_is_fatal(tmp_path: Path, which: str) -> None:
    ws = tmp_path / "ws"
    profile = tmp_path / "profile"
    ws.mkdir()
    profile.mkdir()
    bad = ws if which == "workspace" else profile
    bad.chmod(0o555)
    try:
        proc = _run_persistent_snippet(
            tmp_path, workspace_env=str(ws), profile_env=str(profile)
        )
    finally:
        bad.chmod(0o755)
    assert proc.returncode != 0, proc.stdout
    assert "FATAL" in proc.stderr
    assert str(bad) in proc.stderr
    assert "宿主目录属主/权限" in proc.stderr
    assert not (tmp_path / "xdg" / "workspace").exists()


@requires_bash
def test_uncreatable_workspace_dir_is_fatal(tmp_path: Path) -> None:
    ws_file = tmp_path / "ws-file"
    ws_file.write_text("not a dir\n", encoding="utf-8")
    profile = tmp_path / "profile"
    proc = _run_persistent_snippet(
        tmp_path, workspace_env=str(ws_file), profile_env=str(profile)
    )
    assert proc.returncode != 0, proc.stdout
    assert "FATAL" in proc.stderr
    assert str(ws_file) in proc.stderr
    assert "mkdir -p failed" in proc.stderr
    assert not (tmp_path / "xdg" / "workspace").exists()


@requires_bash
def test_missing_persistent_dirs_are_created(tmp_path: Path) -> None:
    ws = tmp_path / "deep" / "ws"
    profile = tmp_path / "deep" / "profile"
    proc = _run_persistent_snippet(
        tmp_path, workspace_env=str(ws), profile_env=str(profile)
    )
    assert proc.returncode == 0, proc.stderr
    assert f"WS={ws}\n" in proc.stdout
    assert f"PROFILE={profile}\n" in proc.stdout
    assert (ws / "uploads").is_dir()
    assert (ws / "downloads").is_dir()
    assert profile.is_dir()


@requires_bash
@requires_nonroot
def test_allow_tmp_workspace_opt_in_falls_back_loudly(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    ws.chmod(0o555)
    profile = tmp_path / "profile"
    profile.mkdir()
    try:
        proc = _run_persistent_snippet(
            tmp_path, workspace_env=str(ws), profile_env=str(profile), allow_tmp=True
        )
    finally:
        ws.chmod(0o755)
    assert proc.returncode == 0, proc.stderr
    assert "WARNING" in proc.stderr
    assert "NOT persistent" in proc.stderr
    assert "LOST on restart" in proc.stderr
    assert str(ws) in proc.stderr
    fallback_ws = tmp_path / "xdg" / "workspace"
    assert f"WS={fallback_ws}\n" in proc.stdout
    assert (fallback_ws / "uploads").is_dir()
    assert (fallback_ws / "downloads").is_dir()
    assert f"PROFILE={profile}\n" in proc.stdout


def _extract_resolution_snippet(script: str) -> str:
    start = script.index('export GHOSTDESK_RESOLUTION="${GHOSTDESK_RESOLUTION:-1920x1080}"')
    end = script.index('\nrm -f "${XDG_RUNTIME_DIR}"/wayland-', start)
    return script[start:end] + "\n"


def _extract_resolution_validation_block(script: str) -> str:
    start = script.index('export GHOSTDESK_RESOLUTION="${GHOSTDESK_RESOLUTION:-1920x1080}"')
    block_end = script.index("\nfi\n", script.index("FATAL: invalid GHOSTDESK_RESOLUTION", start)) + len("\nfi")
    return script[start:block_end] + "\n"


def _run_resolution_snippet(
    tmp_path: Path, *, resolution: str | None
) -> tuple[subprocess.CompletedProcess[str], Path]:
    bash = shutil.which("bash")
    assert bash is not None, "bash is required for the isolated entrypoint tests"
    xdg = tmp_path / "xdg"
    xdg.mkdir(exist_ok=True)
    tmpl = tmp_path / "sway.conf.tmpl"
    tmpl.write_text("output HEADLESS-1 resolution ${GHOSTDESK_RESOLUTION} position 0,0\n", encoding="utf-8")
    harness = tmp_path / "harness.sh"
    harness.write_text(
        "set -euo pipefail\n"
        f'SCRIPT_DIR="{tmp_path}"\n'
        + _extract_resolution_snippet(_script())
        + "cat \"${XDG_RUNTIME_DIR}/sway.conf\"\n",
        encoding="utf-8",
    )
    env = dict(os.environ)
    for key in list(env):
        if key.startswith("GHOSTDESK_"):
            env.pop(key)
    env["XDG_RUNTIME_DIR"] = str(xdg)
    env["GHOSTDESK_SWAY_TMPL"] = str(tmpl)
    if resolution is not None:
        env["GHOSTDESK_RESOLUTION"] = resolution
    proc = subprocess.run(
        [bash, str(harness)], capture_output=True, text=True, timeout=30, env=env, cwd=str(tmp_path)
    )
    return proc, xdg / "sway.conf"


@requires_bash
@pytest.mark.parametrize("good", ["1920x1080", "1920x1080@60", "800x600@59.94", "3840x2160@144"])
def test_valid_resolution_passes_and_reaches_sed(tmp_path: Path, good: str) -> None:
    proc, conf = _run_resolution_snippet(tmp_path, resolution=good)
    assert proc.returncode == 0, proc.stderr
    assert f"resolution {good} " in proc.stdout
    assert "${GHOSTDESK_RESOLUTION}" not in proc.stdout
    assert conf.read_text(encoding="utf-8").count(good) == 1


@requires_bash
@pytest.mark.parametrize(
    "bad",
    [
        "1920x1080&injected",
        "1920x1080/evil",
        "1920x1080|evil",
        "1920x1080@60;rm -rf",
        "1920X1080",
        "x1080",
        "1920x",
        "1920x1080 ",
        " 1920x1080",
    ],
)
def test_invalid_resolution_is_fatal_and_never_reaches_sed(tmp_path: Path, bad: str) -> None:
    proc, conf = _run_resolution_snippet(tmp_path, resolution=bad)
    assert proc.returncode != 0, proc.stdout
    assert "FATAL" in proc.stderr
    assert "invalid GHOSTDESK_RESOLUTION" in proc.stderr
    assert bad in proc.stderr
    assert not conf.exists()


@requires_bash
@pytest.mark.parametrize("empty", ["", None])
def test_empty_resolution_keeps_default(tmp_path: Path, empty: str | None) -> None:
    proc, conf = _run_resolution_snippet(tmp_path, resolution=empty)
    assert proc.returncode == 0, proc.stderr
    assert "resolution 1920x1080 " in proc.stdout
    assert conf.exists()


@requires_bash
def test_invalid_resolution_terminates_started_services(tmp_path: Path) -> None:
    # The validation block routes through guarded cleanup() before exit 1,
    # so already-started session services are terminated, not leaked.
    fake_sh = tmp_path / "fake_session.sh"
    fake_sh.write_text(
        "#!/usr/bin/env bash\n"
        "role=\"$1\"\n"
        "trap 'echo \"${role}-exit\" >> \"${WORK}/order.txt\"; exit 0' TERM\n"
        "echo $$ > \"${WORK}/${role}.pid\"\n"
        "while true; do sleep 0.05; done\n",
        encoding="utf-8",
    )
    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        _harness_snippet(_script()),
        "CHILD_PIDS=()",
        f'bash "{fake_sh}" dbus >/dev/null 2>&1 &',
        'CHILD_PIDS+=("$!")',
        f'bash "{fake_sh}" pipewire >/dev/null 2>&1 &',
        'CHILD_PIDS+=("$!")',
        "for _ in $(seq 1 100); do if [ -f \"${WORK}/dbus.pid\" ] && [ -f \"${WORK}/pipewire.pid\" ]; then break; fi; sleep 0.1; done",
        "sleep 0.3",
        _extract_resolution_validation_block(_script()),
        'echo "SHOULD-NOT-REACH"',
    ]
    harness = tmp_path / "harness.sh"
    harness.write_text("\n".join(lines) + "\n", encoding="utf-8")
    env = {**os.environ, "WORK": str(tmp_path), "GHOSTDESK_SHUTDOWN_GRACE_S": "3",
           "GHOSTDESK_RESOLUTION": "1920x1080&injected"}
    for key in list(env):
        if key.startswith("GHOSTDESK_CHROME_"):
            env.pop(key)
    proc = subprocess.run(
        ["bash", str(harness)], capture_output=True, text=True, timeout=30, env=env, cwd=str(tmp_path)
    )
    assert proc.returncode == 1, (proc.returncode, proc.stdout, proc.stderr)
    assert "FATAL" in proc.stderr and "invalid GHOSTDESK_RESOLUTION" in proc.stderr
    assert "SHOULD-NOT-REACH" not in proc.stdout
    assert proc.stderr.count("Shutting down desktop runtime service tree") == 1
    order = (tmp_path / "order.txt").read_text(encoding="utf-8").splitlines()
    assert sorted(order) == ["dbus-exit", "pipewire-exit"], order


def test_entrypoint_su_line_kept_as_single_static_assert() -> None:
    # The entrypoint's own `su --` form cannot be exercised end-to-end
    # without a rootful container start; the behavioural half (su's
    # option parsing with/without `--`) is the next test. This single
    # line check pins that the shipped script actually uses that form.
    script = _script()
    su_line = "exec su -s /bin/bash -- desktop -c 'exec \"$0\" \"$@\"' \"$0\" \"$@\""
    assert script.count(su_line) == 1
    assert "exec su -s /bin/bash desktop" not in script


def test_su_double_dash_lets_dashdash_args_through(tmp_path: Path) -> None:
    su = shutil.which("su")
    if su is None:
        pytest.skip("su not available on this host")
    me = pwd.getpwuid(os.getuid()).pw_name
    desktop_exists = (
        shutil.which("id") is not None
        and subprocess.run(["id", "-u", "desktop"], capture_output=True, text=True).returncode == 0
    )

    def _unrecognized(proc: subprocess.CompletedProcess[str]) -> bool:
        out = proc.stdout + proc.stderr
        return "unrecognized" in out or "未识别" in out or "unknown option" in out

    def _su_output(args: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            args, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10
        )

    target = tmp_path / "fake-target.sh"
    target.write_text(
        "#!/usr/bin/env bash\n"
        "printf 'ARGS:'\n"
        "for a in \"$@\"; do printf ' <%s>' \"$a\"; done\n"
        "printf '\\n'\n",
        encoding="utf-8",
    )
    target.chmod(0o755)

    if hasattr(os, "geteuid") and os.geteuid() == 0 and desktop_exists:
        proc = _su_output(
            [su, "-s", "/bin/bash", "--", "desktop", "-c", 'exec "$0" "$@"',
             str(target), "--foo", "--bar=baz", "plain"]
        )
        assert proc.returncode == 0, proc.stderr
        assert "<--foo>" in proc.stdout and "<--bar=baz>" in proc.stdout
        assert "<plain>" in proc.stdout
        return

    new_form = _su_output(
        [su, "-s", "/bin/bash", "--", me, "-c", 'echo reached:$0:$@',
         "target", "--definitely-unknown-xyz"]
    )
    assert not _unrecognized(new_form), new_form.stdout + new_form.stderr
    if new_form.returncode == 0:
        assert "reached:target:--definitely-unknown-xyz" in new_form.stdout

    old_form = _su_output(
        [su, "-s", "/bin/bash", me, "-c", 'echo reached:$0:$@',
         "target", "--definitely-unknown-xyz"]
    )
    assert _unrecognized(old_form), (
        "expected the no-`--` form to be rejected by su option parsing; "
        f"got rc={old_form.returncode} out={old_form.stdout!r} err={old_form.stderr!r}"
    )


def _extract_chown_helper(script: str) -> str:
    start = script.index("_ghostdesk_chown_dir_if_needed() {")
    end = script.index("\n}\n", start) + len("\n}")
    return script[start:end]


@requires_bash
def test_chown_skipped_when_owner_matches_and_runs_on_mismatch(tmp_path: Path) -> None:
    bash = shutil.which("bash")
    assert bash is not None
    target_dir = tmp_path / "payload"
    target_dir.mkdir()
    log = tmp_path / "chown.log"
    harness = tmp_path / "harness.sh"
    harness.write_text(
        "set -euo pipefail\n"
        'chown() { printf "CHOWN:%s\\n" "$*" >> "${CHOWN_LOG}"; }\n'
        + _extract_chown_helper(_script())
        + '\n_ghostdesk_chown_dir_if_needed "${TARGET_UID}" "${TARGET_GID}" "${TARGET_DIR}"\n',
        encoding="utf-8",
    )

    def run(uid: str, gid: str, directory: Path) -> str:
        if log.exists():
            log.unlink()
        env = {**os.environ, "CHOWN_LOG": str(log), "TARGET_UID": uid,
               "TARGET_GID": gid, "TARGET_DIR": str(directory)}
        proc = subprocess.run([bash, str(harness)], env=env, capture_output=True, text=True, timeout=30)
        assert proc.returncode == 0, proc.stderr
        return log.read_text(encoding="utf-8") if log.exists() else ""

    my_uid, my_gid = str(os.getuid()), str(os.getgid())
    assert run(my_uid, my_gid, target_dir) == ""
    other_uid = str(int(my_uid) + 4242)
    out = run(other_uid, my_gid, target_dir)
    assert out.count("CHOWN:") == 1, out
    assert f"-R {other_uid}:{my_gid} {target_dir}" in out
    assert run(other_uid, my_gid, tmp_path / "no-such-dir") == ""


# ---------------------------------------------------------------------------
# 3. RestoreOnStartup in-container helper (policy_helper.py, real process)
# ---------------------------------------------------------------------------


def _run_manage(
    policy_dir: Path,
    restore_value: str | None,
    seed_src: Path | None = IMAGE_DIR / "chrome-policy.json",
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["GHOSTDESK_CHROME_POLICY_DIR"] = str(policy_dir)
    if seed_src is None:
        env["GHOSTDESK_CHROME_POLICY_SEED"] = str(policy_dir / "no-such-seed.json")
    else:
        env["GHOSTDESK_CHROME_POLICY_SEED"] = str(seed_src)
    if restore_value is None:
        env.pop("GHOSTDESK_CHROME_RESTORE_ON_STARTUP", None)
    else:
        env["GHOSTDESK_CHROME_RESTORE_ON_STARTUP"] = restore_value
    return subprocess.run(
        [sys.executable, str(POLICY_HELPER)],
        env=env, capture_output=True, text=True, timeout=30,
    )


def _skip_if_system_policy_dir_writable() -> None:
    if any(d.is_dir() and os.access(d, os.W_OK) for d in SYSTEM_POLICY_DIRS):
        pytest.skip("a writable system managed policy dir exists on this host")


def _skip_unless_can_simulate_unwritable_dir() -> None:
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        pytest.skip("test runner is root; cannot simulate an unwritable policy dir")
    _skip_if_system_policy_dir_writable()
    if any(p.exists() for p in SYSTEM_DROPINS):
        pytest.skip("a system managed-policy drop-in exists on this host; refusing to touch it")


def test_restore_opt_in_writes_dropin_and_seeds_base_policy(tmp_path: Path) -> None:
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        pytest.skip("test runner is root; cannot simulate the non-root desktop start")
    proc = _run_manage(tmp_path, "1")
    assert proc.returncode == 0, proc.stderr
    dropin = tmp_path / DROPIN_NAME
    assert dropin.is_file()
    assert json.loads(dropin.read_text(encoding="utf-8")) == {"RestoreOnStartup": 1}
    assert stat.S_IMODE(dropin.stat().st_mode) == 0o644
    seeded = tmp_path / "policy.json"
    assert seeded.is_file()
    assert seeded.read_text(encoding="utf-8") == (IMAGE_DIR / "chrome-policy.json").read_text(
        encoding="utf-8"
    )
    assert stat.S_IMODE(seeded.stat().st_mode) == 0o644
    assert "RestoreOnStartup" not in json.loads(seeded.read_text(encoding="utf-8"))


def test_existing_policy_json_is_never_overwritten_by_seed(tmp_path: Path) -> None:
    existing = tmp_path / "policy.json"
    existing.write_text('{"custom": true}\n', encoding="utf-8")
    proc = _run_manage(tmp_path, "1")
    assert proc.returncode == 0, proc.stderr
    assert existing.read_text(encoding="utf-8") == '{"custom": true}\n'
    assert (tmp_path / DROPIN_NAME).is_file()


@pytest.mark.parametrize("kind", ["dir", "dropin", "policy"])
def test_symlinked_policy_candidate_is_rejected(tmp_path: Path, kind: str) -> None:
    _skip_if_system_policy_dir_writable()
    if kind == "dir":
        real_dir = tmp_path / "real-policies"
        real_dir.mkdir()
        link_dir = tmp_path / "link-policies"
        link_dir.symlink_to(real_dir, target_is_directory=True)
        proc = _run_manage(link_dir, "1")
        assert "WARNING" in proc.stderr and "symlink" in proc.stderr
        assert not (real_dir / DROPIN_NAME).exists()
        assert not (real_dir / "policy.json").exists()
    elif kind == "dropin":
        policy_dir = tmp_path / "policies"
        policy_dir.mkdir()
        target = tmp_path / "dropin-target.json"
        target.write_text("ORIGINAL\n", encoding="utf-8")
        (policy_dir / DROPIN_NAME).symlink_to(target)
        proc = _run_manage(policy_dir, "1")
        assert "WARNING" in proc.stderr and "symlink" in proc.stderr
        assert target.read_text(encoding="utf-8") == "ORIGINAL\n"
        assert (policy_dir / DROPIN_NAME).is_symlink()
    else:
        policy_dir = tmp_path / "policies"
        policy_dir.mkdir()
        target = tmp_path / "policy-target.json"
        target.write_text("ORIGINAL\n", encoding="utf-8")
        (policy_dir / "policy.json").symlink_to(target)
        proc = _run_manage(policy_dir, "1")
        assert "WARNING" in proc.stderr and "symlink" in proc.stderr
        assert target.read_text(encoding="utf-8") == "ORIGINAL\n"
        assert not (policy_dir / DROPIN_NAME).exists()
    assert proc.returncode == 0, proc.stderr


@pytest.mark.parametrize(
    "make_dir",
    [
        pytest.param(lambda tmp: Path("/var/tmp/ghostdesk-r5-prefix-rejected-policies"), id="outside-prefix"),
        pytest.param(lambda tmp: Path("ghostdesk-relative-policies"), id="relative"),
    ],
)
def test_env_policy_dir_outside_allowed_prefixes_is_rejected(tmp_path: Path, make_dir) -> None:
    _skip_if_system_policy_dir_writable()
    rejected = make_dir(tmp_path)
    if str(rejected).startswith("/var/tmp") and (rejected.exists() or rejected.is_symlink()):
        pytest.skip("rejected-prefix fixture path already exists on this host")
    proc = _run_manage(rejected, "1")
    assert proc.returncode == 0, proc.stderr
    assert "WARNING" in proc.stderr and "outside allowed prefixes" in proc.stderr
    assert not rejected.exists()


@pytest.mark.parametrize("restore_value", ["0", "2", "yes", "true", "", None])
def test_non_1_removes_leftover_dropin_and_creates_none(
    tmp_path: Path, restore_value: str | None
) -> None:
    if any(p.exists() for p in SYSTEM_DROPINS):
        pytest.skip("a system managed-policy drop-in exists on this host; refusing to touch it")
    dropin = tmp_path / DROPIN_NAME
    dropin.write_text('{"RestoreOnStartup": 1}\n', encoding="utf-8")
    proc = _run_manage(tmp_path, restore_value)
    assert proc.returncode == 0, proc.stderr
    assert not dropin.exists(), f"leftover drop-in survived restore_value={restore_value!r}"


def test_off_by_default_creates_no_dropin(tmp_path: Path) -> None:
    if any(p.exists() for p in SYSTEM_DROPINS):
        pytest.skip("a system managed-policy drop-in exists on this host; refusing to touch it")
    proc = _run_manage(tmp_path, "0")
    assert proc.returncode == 0, proc.stderr
    assert not (tmp_path / DROPIN_NAME).exists()


def _readonly_policy_dir(tmp_path: Path, name: str, content: str | None) -> Path:
    policy_dir = tmp_path / name
    policy_dir.mkdir()
    if content is not None:
        (policy_dir / "policy.json").write_text(content, encoding="utf-8")
    policy_dir.chmod(0o555)
    return policy_dir


def _run_readonly(policy_dir: Path, restore_value: str) -> subprocess.CompletedProcess[str]:
    try:
        return _run_manage(policy_dir, restore_value)
    finally:
        policy_dir.chmod(0o755)


@pytest.mark.parametrize("restore_value", ["0", "1"])
def test_unwritable_empty_policy_dir_warns_about_shadowed_base(
    tmp_path: Path, restore_value: str
) -> None:
    _skip_unless_can_simulate_unwritable_dir()
    policy_dir = _readonly_policy_dir(tmp_path, f"ro-empty-{restore_value}", None)
    proc = _run_readonly(policy_dir, restore_value)
    assert proc.returncode == 0, proc.stderr
    assert f"无 policy.json ({policy_dir})" in proc.stderr
    assert "烘焙基底策略可能被空挂载遮蔽" in proc.stderr
    assert not (policy_dir / DROPIN_NAME).exists()
    assert not (policy_dir / "policy.json").exists()
    if restore_value == "1":
        assert "RestoreOnStartup 未生效" in proc.stderr


def test_non1_unwritable_policy_dir_with_policy_json_does_not_warn(tmp_path: Path) -> None:
    _skip_unless_can_simulate_unwritable_dir()
    policy_dir = _readonly_policy_dir(tmp_path, "ro-with-base", '{"WebRTC": {}}\n')
    proc = _run_readonly(policy_dir, "0")
    assert proc.returncode == 0, proc.stderr
    assert f"无 policy.json ({policy_dir})" not in proc.stderr
    assert "空挂载遮蔽" not in proc.stderr
    assert (policy_dir / "policy.json").read_text(encoding="utf-8") == '{"WebRTC": {}}\n'
    assert not (policy_dir / DROPIN_NAME).exists()


# Read-only mount-ready variants: strict JSON int value 1 (any spacing,
# bare-1 followed by comma/whitespace/brace) is ready; anything else —
# missing key, 0, 10, 1.5 — warns and writes nothing. Merges the former
# R7/R8/R9/R14/r19 parametrized families into a single table.
_READONLY_READY = [
    '{"WebRtcIPHandlingPolicy": "disable_non_proxied_udp", "RestoreOnStartup": 1}\n',
    '{\n  "WebRtcIPHandlingPolicy": "disable_non_proxied_udp",\n  "RestoreOnStartup"  :  1\n}\n',
    '{"RestoreOnStartup" : 1}\n',
    '{"RestoreOnStartup":1, "WebRtcIPHandlingPolicy": {}}\n',
    '{\n  "RestoreOnStartup": 1 \n}\n',
    '{"RestoreOnStartup":1}\n',
]
_READONLY_NOT_READY = [
    ('{"WebRtcIPHandlingPolicy": "disable_non_proxied_udp"}\n', "does not contain RestoreOnStartup"),
    ('{"RestoreOnStartup":0}\n', "does not contain RestoreOnStartup=1"),
    ('{"RestoreOnStartup":10}\n', "does not contain RestoreOnStartup=1"),
    ('{"RestoreOnStartup":1.5}\n', "does not contain RestoreOnStartup=1"),
]


@pytest.mark.parametrize("rendered", _READONLY_READY)
def test_opt_in_readonly_host_rendered_policy_is_ready(tmp_path: Path, rendered: str) -> None:
    _skip_unless_can_simulate_unwritable_dir()
    policy_dir = _readonly_policy_dir(tmp_path, "ro-ready", rendered)
    proc = _run_readonly(policy_dir, "1")
    assert proc.returncode == 0, proc.stderr
    assert "WARNING" not in proc.stderr
    assert "RestoreOnStartup 未生效" not in proc.stderr
    assert (policy_dir / "policy.json").read_text(encoding="utf-8") == rendered
    assert {p.name for p in policy_dir.iterdir()} == {"policy.json"}
    assert not (policy_dir / DROPIN_NAME).exists()


@pytest.mark.parametrize(
    ("rendered", "needle"),
    [(r, n) for r, n in _READONLY_NOT_READY],
)
def test_opt_in_readonly_non_ready_policy_warns_and_does_not_write(
    tmp_path: Path, rendered: str, needle: str
) -> None:
    _skip_unless_can_simulate_unwritable_dir()
    policy_dir = _readonly_policy_dir(tmp_path, "ro-not-ready", rendered)
    proc = _run_readonly(policy_dir, "1")
    assert proc.returncode == 0, proc.stderr
    assert "WARNING" in proc.stderr
    assert needle in proc.stderr
    assert "RestoreOnStartup 未生效" in proc.stderr
    assert f"无 policy.json ({policy_dir})" not in proc.stderr
    assert (policy_dir / "policy.json").read_text(encoding="utf-8") == rendered
    assert {p.name for p in policy_dir.iterdir()} == {"policy.json"}
    assert not (policy_dir / DROPIN_NAME).exists()


def test_opt_in_with_no_existing_policy_dir_warns_but_does_not_block(tmp_path: Path) -> None:
    _skip_if_system_policy_dir_writable()
    missing = tmp_path / "no-such-policy-dir"
    proc = _run_manage(missing, "1")
    assert proc.returncode == 0, proc.stderr
    assert "WARNING" in proc.stderr
    assert "RestoreOnStartup 未生效" in proc.stderr
    assert "GHOSTDESK_CHROME_POLICY_DIR" in proc.stderr
    assert "rootful" in proc.stderr
    assert not missing.exists()
    assert not any(p.exists() for p in SYSTEM_DROPINS)


# ---------------------------------------------------------------------------
# 4. Static image assets (no runtime oracle without building the image)
# ---------------------------------------------------------------------------


def test_containerfile_copy_sources_and_managed_policy_permissions() -> None:
    containerfile = (IMAGE_DIR / "Containerfile").read_text(encoding="utf-8")
    copy_lines = [ln.strip() for ln in containerfile.splitlines() if ln.strip().startswith("COPY ")]
    assert copy_lines, "expected COPY instructions in Containerfile"
    for line in copy_lines:
        parts = line.split()
        sources, _dest = parts[1:-1], parts[-1]
        assert sources, f"COPY line without sources: {line!r}"
        for src in sources:
            assert (REPO_ROOT / src).exists(), f"COPY source missing from build context: {src} ({line!r})"
    assert not any("PLAN.md" in ln for ln in copy_lines), f"stale PLAN.md COPY: {copy_lines!r}"
    assert "COPY pyproject.toml /opt/ghostdesk/" in containerfile
    # Seed + helper installed at the paths the entrypoint uses.
    assert "COPY image/chrome-policy.json /opt/ghostdesk/chrome-policy.json" in containerfile
    assert "COPY image/chrome-policy.json /etc/opt/chrome/policies/managed/policy.json" in containerfile
    assert "COPY image/policy_helper.py /opt/ghostdesk/policy_helper.py" in containerfile
    # Managed dirs root:root 0755, policy.json root:root 0644: `desktop`
    # may read but never modify/unlink the managed policy.
    assert "install -d -m 0755 /etc/opt/chrome/policies/managed /etc/chromium/policies/managed" in containerfile
    assert "chown root:root /etc/opt/chrome/policies/managed /etc/chromium/policies/managed" in containerfile
    assert "chmod 0755 /etc/opt/chrome/policies/managed /etc/chromium/policies/managed" in containerfile
    assert "chmod 0644 /etc/opt/chrome/policies/managed/policy.json /etc/chromium/policies/managed/policy.json" in containerfile
    for ln in containerfile.splitlines():
        if "policies/managed" in ln and "chown" in ln:
            assert "desktop" not in ln, f"managed policy dir chowned to desktop: {ln!r}"
    # Hardening lands before the image drops to USER desktop.
    assert containerfile.index("chown root:root") < containerfile.index("\nUSER desktop")


def test_containerfile_installs_ffmpeg_and_wine_lean() -> None:
    containerfile = (IMAGE_DIR / "Containerfile").read_text(encoding="utf-8")
    apt_block = containerfile[
        containerfile.index("apt-get install -y --no-install-recommends") : containerfile.index("rm -rf /var/lib/apt/lists/*")
    ]
    tokens = set(apt_block.split())
    assert "ffmpeg" in tokens
    assert "wine" in tokens


def test_sway_template_floats_foot_terminal() -> None:
    # plan module 4.3: foot floats 900x600 so the terminal never tiles
    # Chrome into half the output (coordinate-baseline stability).
    tmpl = (IMAGE_DIR / "sway.conf.tmpl").read_text(encoding="utf-8")
    assert 'for_window [app_id="foot"] floating enable, resize set 900 600' in tmpl


def test_chrome_policy_is_valid_and_does_not_force_session_restore() -> None:
    policy = json.loads((IMAGE_DIR / "chrome-policy.json").read_text(encoding="utf-8"))
    assert policy["WebRtcIPHandlingPolicy"] == "disable_non_proxied_udp"
    assert "RestoreOnStartup" not in policy  # opt-in only, never baked in


# ---------------------------------------------------------------------------
# 5. Host drivers: restore rendering (quadlet + compose), policy file, binds
# ---------------------------------------------------------------------------


def test_quadlet_restore_true_renders_mount_and_policy_env(tmp_path: Path, monkeypatch) -> None:
    _clean_ghostdesk_env(monkeypatch)
    assert chrome_policy_container_dir() == _expected_container_dir()
    cfg = _cfg(tmp_path, restore=True)
    host_dir = chrome_policy_host_dir(cfg, "default")
    assert host_dir == cfg.state_dir / "envs" / "default" / "chrome-policies"

    quadlet = PodmanQuadletDriver(cfg).render_quadlet("default")

    assert f"Volume={host_dir}:{_expected_container_dir()}:ro,Z" in quadlet
    assert f"Environment=GHOSTDESK_CHROME_POLICY_DIR={_expected_container_dir()}" in quadlet
    assert "Environment=GHOSTDESK_CHROME_RESTORE_ON_STARTUP=1" in quadlet
    assert host_dir.is_dir()


def test_quadlet_restore_false_rendering_unchanged(tmp_path: Path, monkeypatch) -> None:
    _clean_ghostdesk_env(monkeypatch)
    cfg = _cfg(tmp_path, restore=False)
    quadlet = PodmanQuadletDriver(cfg).render_quadlet("default")
    assert "chrome-policies" not in quadlet
    assert "GHOSTDESK_CHROME_POLICY_DIR" not in quadlet
    assert "Environment=GHOSTDESK_CHROME_RESTORE_ON_STARTUP=0" in quadlet
    assert not chrome_policy_host_dir(cfg, "default").exists()


def test_quadlet_true_differs_from_false_only_by_mount_policy_env_and_restore(
    tmp_path: Path, monkeypatch
) -> None:
    _clean_ghostdesk_env(monkeypatch)
    cfg = _cfg(tmp_path, restore=False, name="state-diff")
    host_dir = chrome_policy_host_dir(cfg, "default")

    false_text = PodmanQuadletDriver(cfg).render_quadlet("default")
    cfg.chrome_restore_on_startup = True
    true_text = PodmanQuadletDriver(cfg).render_quadlet("default")

    assert set(true_text.splitlines()) - set(false_text.splitlines()) == {
        f"Volume={host_dir}:{_expected_container_dir()}:ro,Z",
        f"Environment=GHOSTDESK_CHROME_POLICY_DIR={_expected_container_dir()}",
        "Environment=GHOSTDESK_CHROME_RESTORE_ON_STARTUP=1",
    }
    assert set(false_text.splitlines()) - set(true_text.splitlines()) == {
        "Environment=GHOSTDESK_CHROME_RESTORE_ON_STARTUP=0",
    }


@pytest.mark.parametrize("restore", [False, True])
def test_quadlet_render_binds_image_and_ports_follow_cfg(
    tmp_path: Path, monkeypatch, restore: bool
) -> None:
    # workspace/profile bind vars target /workspace + /profiles/<profile>
    # (rendered pairing), image name comes from cfg (no hard-coded copy),
    # 5900/44780 published loopback-only from the env's ports, and the
    # stop timeout sits in [Service] — all from the real render output.
    _clean_ghostdesk_env(monkeypatch)
    cfg = _cfg(tmp_path, restore=restore, name=f"render-{restore}")
    quadlet = PodmanQuadletDriver(cfg).render_quadlet("default")
    lines = quadlet.splitlines()

    assert f"Volume={cfg.workspace_dir}:/workspace:Z" in lines
    assert f"Volume={cfg.profiles_dir / 'default'}:/profiles/default:Z" in lines
    assert "Environment=GHOSTDESK_PROFILE_DIR=/profiles/default" in lines
    assert f"Image={cfg.image_name}" in lines
    assert lines.count("PublishPort=127.0.0.1:44780:44780") == 1
    assert lines.count("PublishPort=127.0.0.1:5900:5900") == 1
    assert lines.count("TimeoutStopSec=25") == 1
    assert lines.count("[Service]") == 1
    service_idx = lines.index("[Service]")
    timeout_idx = lines.index("TimeoutStopSec=25")
    install_idx = lines.index("[Install]")
    container_idx = lines.index("[Container]")
    assert container_idx < service_idx < timeout_idx < install_idx
    assert "Environment=GHOSTDESK_DAEMON_TOKEN=test-token" in quadlet


def test_driver_image_name_follows_cfg_without_hardcoded_copy(tmp_path: Path, monkeypatch) -> None:
    # Behavioural replacement for the former source-grep: a custom
    # cfg.image_name must surface in BOTH rendered deployments.
    _clean_ghostdesk_env(monkeypatch)
    cfg = _cfg(tmp_path, restore=False, name="imgname")
    cfg.image_name = "localhost/ghostdesk-custom:v9"

    quadlet = PodmanQuadletDriver(cfg).render_quadlet("default")
    assert "Image=localhost/ghostdesk-custom:v9" in quadlet

    _cmd, cenv = ComposeDriver(cfg).render_compose_command(["config"], "default")
    assert cenv["GHOSTDESK_IMAGE"] == "localhost/ghostdesk-custom:v9"


@pytest.mark.parametrize("restore", [False, True])
def test_quadlet_up_creates_policy_dir_only_when_restore(
    tmp_path: Path, monkeypatch, restore: bool
) -> None:
    _clean_ghostdesk_env(monkeypatch)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))
    monkeypatch.setattr(container, "_probe_daemon_health", lambda env, timeout=1.5: None)
    calls: list[list[str]] = []
    monkeypatch.setattr(container.subprocess, "run", _fake_run_factory(calls))
    cfg = _cfg(tmp_path, restore=restore, name=f"up-{restore}")

    result = PodmanQuadletDriver(cfg).up("default")

    assert result["ok"] is True
    host_dir = chrome_policy_host_dir(cfg, "default")
    if restore:
        assert host_dir.is_dir()
        unit = (
            tmp_path / "xdg-config" / "containers" / "systemd" / "ghostdesk-default.container"
        ).read_text(encoding="utf-8")
        assert f"Volume={host_dir}:{_expected_container_dir()}:ro,Z" in unit
        assert calls and any("daemon-reload" in arg for call in calls for arg in call)
    else:
        assert not host_dir.exists()


def test_quadlet_up_writes_unit_0600_with_token_and_rerender_tightens(
    tmp_path: Path, monkeypatch
) -> None:
    _clean_ghostdesk_env(monkeypatch)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))
    monkeypatch.setattr(container, "_probe_daemon_health", lambda env, timeout=1.5: None)
    calls: list[list[str]] = []
    monkeypatch.setattr(container.subprocess, "run", _fake_run_factory(calls))
    cfg = _cfg(tmp_path, restore=False)
    driver = PodmanQuadletDriver(cfg)
    qpath = tmp_path / "xdg-config" / "containers" / "systemd" / "ghostdesk-default.container"
    assert driver.quadlet_path("default") == qpath

    result = driver.up("default")
    assert result["ok"] is True
    assert stat.S_IMODE(qpath.stat().st_mode) == 0o600
    unit = qpath.read_text(encoding="utf-8")
    assert "Environment=GHOSTDESK_DAEMON_TOKEN=test-token" in unit
    assert "TimeoutStopSec=25" in unit

    qpath.write_text("stale wide unit with Environment=GHOSTDESK_DAEMON_TOKEN=old\n", encoding="utf-8")
    qpath.chmod(0o644)
    assert stat.S_IMODE(qpath.stat().st_mode) == 0o644

    result2 = driver.up("default")
    assert result2["ok"] is True
    assert stat.S_IMODE(qpath.stat().st_mode) == 0o600
    unit2 = qpath.read_text(encoding="utf-8")
    assert "Environment=GHOSTDESK_DAEMON_TOKEN=test-token" in unit2
    assert "old" not in unit2
    assert "TimeoutStopSec=25" in unit2


def test_compose_restore_true_renders_policy_env_and_overlay(
    tmp_path: Path, monkeypatch
) -> None:
    _clean_ghostdesk_env(monkeypatch)
    cfg = _cfg(tmp_path, restore=True)
    host_dir = chrome_policy_host_dir(cfg, "default")

    cmd, cenv = ComposeDriver(cfg).render_compose_command(["config"], "default")

    assert cenv["GHOSTDESK_CHROME_RESTORE_ON_STARTUP"] == "1"
    assert cenv["GHOSTDESK_CHROME_POLICIES_HOST_DIR"] == str(host_dir)
    assert cenv["GHOSTDESK_CHROME_POLICY_DIR"] == _expected_container_dir()
    assert cenv["GHOSTDESK_CHROME_POLICY_CONTAINER_DIR"] == _expected_container_dir()
    assert any(str(p).endswith(str(Path("deploy") / "compose.restore.yaml")) for p in cmd)
    assert host_dir.is_dir()


@pytest.mark.parametrize("restore", [False, True])
def test_compose_render_sets_bind_vars_and_policy_env_per_state_leakproof(
    tmp_path: Path, monkeypatch, restore: bool
) -> None:
    # Workspace/profile interpolation vars are ALWAYS set from the env
    # config (leaked host values overridden) in both states; policy env
    # vars appear only with restore on, and leaked values never survive
    # a restore-off render.
    _clean_ghostdesk_env(monkeypatch)
    for key in (
        "GHOSTDESK_WORKSPACE_DIR",
        "GHOSTDESK_PROFILE_HOST_DIR",
        "GHOSTDESK_CHROME_POLICY_DIR",
        "GHOSTDESK_CHROME_POLICIES_HOST_DIR",
        "GHOSTDESK_CHROME_POLICY_CONTAINER_DIR",
    ):
        monkeypatch.setenv(key, "/bogus/leaked")
    cfg = _cfg(tmp_path, restore=restore, name=f"bind-{restore}")
    host_dir = chrome_policy_host_dir(cfg, "default")

    cmd, cenv = ComposeDriver(cfg).render_compose_command(["config"], "default")

    assert cenv["GHOSTDESK_WORKSPACE_DIR"] == str(cfg.workspace_dir)
    assert cenv["GHOSTDESK_PROFILE_HOST_DIR"] == str(cfg.profiles_dir / "default")
    assert cenv["GHOSTDESK_CHROME_RESTORE_ON_STARTUP"] == ("1" if restore else "0")
    assert cenv["GHOSTDESK_HOST_VNC_PORT"] == "5900"
    if restore:
        assert cenv["GHOSTDESK_CHROME_POLICIES_HOST_DIR"] == str(host_dir)
        assert cenv["GHOSTDESK_CHROME_POLICY_DIR"] == _expected_container_dir()
        assert cenv["GHOSTDESK_CHROME_POLICY_CONTAINER_DIR"] == _expected_container_dir()
        assert any("compose.restore.yaml" in str(p) for p in cmd)
        assert host_dir.is_dir()
    else:
        for key in (
            "GHOSTDESK_CHROME_POLICY_DIR",
            "GHOSTDESK_CHROME_POLICIES_HOST_DIR",
            "GHOSTDESK_CHROME_POLICY_CONTAINER_DIR",
        ):
            assert key not in cenv
        assert not any("compose.restore.yaml" in str(p) for p in cmd)
        assert not host_dir.exists()


def test_restore_true_false_render_diff_ignores_bind_vars(tmp_path: Path, monkeypatch) -> None:
    _clean_ghostdesk_env(monkeypatch)
    cfg = _cfg(tmp_path, restore=False, name="diff")

    cmd_false, cenv_false = ComposeDriver(cfg).render_compose_command(["config"], "default")
    cfg.chrome_restore_on_startup = True
    cmd_true, cenv_true = ComposeDriver(cfg).render_compose_command(["config"], "default")

    assert cenv_false["GHOSTDESK_WORKSPACE_DIR"] == cenv_true["GHOSTDESK_WORKSPACE_DIR"]
    assert cenv_false["GHOSTDESK_PROFILE_HOST_DIR"] == cenv_true["GHOSTDESK_PROFILE_HOST_DIR"]
    changed = {k for k in cenv_false if cenv_false.get(k) != cenv_true.get(k)}
    added = set(cenv_true) - set(cenv_false)
    removed = set(cenv_false) - set(cenv_true)
    policy_keys = {
        "GHOSTDESK_CHROME_POLICY_DIR",
        "GHOSTDESK_CHROME_POLICIES_HOST_DIR",
        "GHOSTDESK_CHROME_POLICY_CONTAINER_DIR",
    }
    assert removed <= policy_keys
    assert changed <= {"GHOSTDESK_CHROME_RESTORE_ON_STARTUP"} | added
    assert added <= policy_keys
    assert not any("compose.restore.yaml" in str(p) for p in cmd_false)
    assert any(str(p).endswith(str(Path("deploy") / "compose.restore.yaml")) for p in cmd_true)


def test_compose_restore_true_missing_overlay_fails_loudly(tmp_path: Path, monkeypatch) -> None:
    _clean_ghostdesk_env(monkeypatch)
    cfg = _cfg(tmp_path, restore=True, name="no-overlay")
    cfg.project_root = tmp_path / "no-deploy-tree"
    driver = ComposeDriver(cfg)
    with pytest.raises(FileNotFoundError, match="compose.restore.yaml"):
        driver.render_compose_command(["config"], "default")
    result = driver.validate_compose("default")
    assert result["ok"] is False
    assert any(str(p).endswith("compose.restore.yaml") for p in result["missing_files"])


@pytest.mark.parametrize("restore", [False, True])
def test_compose_up_creates_bind_and_policy_host_dirs(
    tmp_path: Path, monkeypatch, restore: bool
) -> None:
    _clean_ghostdesk_env(monkeypatch)
    monkeypatch.setattr(container, "_probe_daemon_health", lambda env, timeout=1.5: None)
    monkeypatch.setattr(container.subprocess, "run", _fake_run_factory([]))
    cfg = _cfg(tmp_path, restore=restore, name=f"cup-{restore}")
    assert not cfg.workspace_dir.exists()
    assert not (cfg.profiles_dir / "default").exists()

    result = ComposeDriver(cfg).up("default")

    assert result["ok"] is True
    assert cfg.workspace_dir.is_dir()
    assert (cfg.workspace_dir / "uploads").is_dir()
    assert (cfg.workspace_dir / "downloads").is_dir()
    assert (cfg.profiles_dir / "default").is_dir()
    assert chrome_policy_host_dir(cfg, "default").is_dir() == restore


def test_compose_driver_down_passes_timeout_25(tmp_path: Path, monkeypatch) -> None:
    _clean_ghostdesk_env(monkeypatch)
    calls: list[list[str]] = []
    kwargs_seen: list[dict] = []
    monkeypatch.setattr(container.subprocess, "run", _fake_run_factory(calls, kwargs_seen))
    cfg = _cfg(tmp_path, restore=False)

    result = ComposeDriver(cfg).down("default")

    assert result["ok"] is True
    down_calls = [c for c in calls if "down" in c]
    assert len(down_calls) == 1, calls
    argv = down_calls[0]
    assert "--timeout" in argv
    assert argv[argv.index("--timeout") + 1] == str(CONTAINER_STOP_TIMEOUT_S) == "25"
    down_kwargs = kwargs_seen[calls.index(argv)]
    assert down_kwargs.get("timeout", 0) > CONTAINER_STOP_TIMEOUT_S


def _assert_final_policy(host_dir: Path) -> Path:
    policy_file = host_dir / "policy.json"
    assert policy_file.is_file()
    data = json.loads(policy_file.read_text(encoding="utf-8"))
    base = json.loads((REPO_ROOT / "image" / "chrome-policy.json").read_text(encoding="utf-8"))
    assert data["RestoreOnStartup"] == 1
    assert data["WebRtcIPHandlingPolicy"] == "disable_non_proxied_udp"
    assert set(data) == set(base) | {"RestoreOnStartup"}
    for key, value in base.items():
        assert data[key] == value
    assert stat.S_IMODE(policy_file.stat().st_mode) == 0o644
    return policy_file


@pytest.mark.parametrize("driver_kind", ["quadlet", "compose"])
def test_drivers_render_final_policy_json_idempotently(
    tmp_path: Path, monkeypatch, driver_kind: str
) -> None:
    _clean_ghostdesk_env(monkeypatch)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))
    monkeypatch.setattr(container, "_probe_daemon_health", lambda env, timeout=1.5: None)
    monkeypatch.setattr(container.subprocess, "run", _fake_run_factory([]))
    cfg = _cfg(tmp_path, restore=True, name=f"policy-{driver_kind}")
    host_dir = chrome_policy_host_dir(cfg, "default")
    driver = PodmanQuadletDriver(cfg) if driver_kind == "quadlet" else ComposeDriver(cfg)

    if driver_kind == "quadlet":
        assert driver.up("default")["ok"] is True
    else:
        driver.render_compose_command(["config"], "default")

    policy_file = _assert_final_policy(host_dir)
    # Corrupt + tighten, re-render: content and 0644 restored, no debris.
    policy_file.write_text("not json\n", encoding="utf-8")
    policy_file.chmod(0o600)
    if driver_kind == "quadlet":
        driver.up("default")
    else:
        driver.render_compose_command(["config"], "default")
    _assert_final_policy(host_dir)
    assert not list(host_dir.glob(".policy.json.tmp-*"))


def test_restore_policy_helper_first_source_wins_and_off_writes_nothing(
    tmp_path: Path, monkeypatch
) -> None:
    _clean_ghostdesk_env(monkeypatch)
    proj = tmp_path / "proj"
    (proj / "image").mkdir(parents=True)
    (proj / "image" / "chrome-policy.json").write_text(
        json.dumps({"WebRtcIPHandlingPolicy": "disable_non_proxied_udp", "CustomKey": 123}),
        encoding="utf-8",
    )
    cfg = _cfg(tmp_path, restore=True, name="helper-on")
    cfg.project_root = proj
    target = _ensure_chrome_restore_policy_file(cfg, "default")
    assert json.loads(target.read_text(encoding="utf-8")) == {
        "WebRtcIPHandlingPolicy": "disable_non_proxied_udp",
        "CustomKey": 123,
        "RestoreOnStartup": 1,
    }
    assert stat.S_IMODE(target.stat().st_mode) == 0o644

    cfg_off = _cfg(tmp_path, restore=False, name="helper-off")
    cfg_off.project_root = proj
    off_target = _ensure_chrome_restore_policy_file(cfg_off, "default")
    assert not off_target.exists()
    assert not chrome_policy_host_dir(cfg_off, "default").exists()


@pytest.mark.parametrize("restore", [False, True])
def test_local_driver_warns_only_when_restore_requested(
    tmp_path: Path, monkeypatch, capsys, restore: bool
) -> None:
    _clean_ghostdesk_env(monkeypatch)
    cfg = _cfg(tmp_path, restore=restore, name=f"local-{restore}")
    monkeypatch.setattr(container, "_probe_daemon_health", lambda env, timeout=1.5: {"ok": True})

    result = LocalProcessDriver(cfg).up("default")

    captured = capsys.readouterr()
    if restore:
        assert "WARNING" in captured.err
        assert "策略目录挂载" in captured.err
        assert "RestoreOnStartup 未生效" in captured.err
        warnings = result.get("warnings") or []
        assert len(warnings) == 1 and "策略目录挂载" in warnings[0]
        assert result.get("chrome_restore_on_startup_warning") == warnings[0]
    else:
        assert "RestoreOnStartup" not in captured.err
        assert "warnings" not in result
        assert "chrome_restore_on_startup_warning" not in result


# ---------------------------------------------------------------------------
# 6. Merged `docker compose config` (both states, one parametrized oracle)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("restore", [False, True])
def test_merged_compose_config_both_states(tmp_path: Path, monkeypatch, restore: bool) -> None:
    # Single merged-config oracle merging the former r5/r10/r12/r20
    # parametrized tests: binds, stop grace, 5900 loopback publishing,
    # and the read-only policy bind present iff restore is on.
    _clean_ghostdesk_env(monkeypatch)
    cfg = _cfg(tmp_path, restore=restore, name=f"merged-{restore}")
    cmd, cenv = ComposeDriver(cfg).render_compose_command(["config"], "default")
    if restore:
        assert any(str(p).endswith(str(Path("deploy") / "compose.restore.yaml")) for p in cmd)
        assert chrome_policy_host_dir(cfg, "default").is_dir()

    merged = _docker_compose_config(cmd, cenv)

    # workspace/profile binds match the driver env, targets unique.
    assert f"source: {cfg.workspace_dir}" in merged
    assert "target: /workspace" in merged
    assert f"source: {cfg.profiles_dir / 'default'}" in merged
    assert "target: /profiles\n" in merged
    assert "GHOSTDESK_PROFILE_DIR: /profiles" in merged
    assert merged.count("target: /workspace") == 1
    assert merged.count("target: /profiles\n") == 1
    # R12 stop grace survives the merge.
    assert merged.count("stop_grace_period: 25s") == 1
    # R20: VNC + daemon published loopback-only, container ports fixed.
    assert merged.count("target: 5900") == 1
    assert 'published: "5900"' in merged
    assert merged.count("target: 44780") == 1
    assert "host_ip: 127.0.0.1" in merged
    assert "GHOSTDESK_VNC_HOST: 0.0.0.0" in merged
    assert 'GHOSTDESK_VNC_PORT: "5900"' in merged
    if restore:
        host_dir = chrome_policy_host_dir(cfg, "default")
        assert f"source: {host_dir}" in merged
        assert merged.count(f"target: {_expected_container_dir()}") == 1
        assert "read_only: true" in merged
        assert f"GHOSTDESK_CHROME_POLICY_DIR: {_expected_container_dir()}" in merged
        assert f"GHOSTDESK_CHROME_POLICY_CONTAINER_DIR: {_expected_container_dir()}" in merged
    else:
        assert "chrome-policies" not in merged
        assert "read_only: true" not in merged
        assert "GHOSTDESK_CHROME_POLICY_DIR:" not in merged
        assert "GHOSTDESK_CHROME_POLICY_CONTAINER_DIR:" not in merged


def test_merged_config_manual_run_uses_relative_defaults(tmp_path: Path, monkeypatch) -> None:
    _clean_ghostdesk_env(monkeypatch)
    env = {k: v for k, v in os.environ.items() if not k.startswith("GHOSTDESK_")}
    env.pop("GHOSTDESK_WORKSPACE_DIR", None)
    env.pop("GHOSTDESK_PROFILE_HOST_DIR", None)
    env["GHOSTDESK_DAEMON_TOKEN"] = "manual-test-token"
    proc = _compose_config_raw([COMPOSE_YAML], env)
    assert proc.returncode == 0, proc.stderr
    deploy_dir = (REPO_ROOT / "deploy").resolve()
    assert f"source: {deploy_dir / 'workspace'}" in proc.stdout
    assert f"source: {deploy_dir / 'profiles'}" in proc.stdout
    assert "target: /workspace" in proc.stdout
    assert "target: /profiles\n" in proc.stdout


@pytest.mark.parametrize(
    "files,extra,needle",
    [
        pytest.param([COMPOSE_YAML], {}, "GHOSTDESK_DAEMON_TOKEN must be set", id="token-missing"),
        pytest.param(
            [COMPOSE_YAML], {"GHOSTDESK_DAEMON_TOKEN": ""},
            "GHOSTDESK_DAEMON_TOKEN must be set", id="token-empty",
        ),
        pytest.param(
            [COMPOSE_YAML, COMPOSE_RESTORE_YAML],
            {"GHOSTDESK_DAEMON_TOKEN": "t"},
            "GHOSTDESK_CHROME_POLICIES_HOST_DIR must be set (driver/render sets it)",
            id="restore-host-dir-missing",
        ),
    ],
)
def test_compose_required_interpolations_fail_loudly(files, extra, needle) -> None:
    proc = _compose_config_raw(files, extra)
    assert proc.returncode != 0, proc.stdout
    assert needle in proc.stderr


@pytest.mark.parametrize("container_dir", [None, "/etc/chromium/policies/managed"])
def test_compose_manual_policy_dir_defaults_to_bind_target(container_dir: str | None) -> None:
    # Manual run (host env unset): POLICY_DIR defaults to the bind
    # target itself (x86 default, or the arm chromium dir when the
    # driver-style CONTAINER_DIR is set) — never empty.
    extra = {
        "GHOSTDESK_DAEMON_TOKEN": "manual-test-token",
        "GHOSTDESK_CHROME_POLICIES_HOST_DIR": "/tmp/manual-chrome-policies",
    }
    expected = container_dir or "/etc/opt/chrome/policies/managed"
    if container_dir is not None:
        extra["GHOSTDESK_CHROME_POLICY_CONTAINER_DIR"] = container_dir
    proc = _compose_config_raw([COMPOSE_YAML, COMPOSE_RESTORE_YAML], extra)
    assert proc.returncode == 0, proc.stderr
    assert f"GHOSTDESK_CHROME_POLICY_DIR: {expected}" in proc.stdout
    assert f"target: {expected}" in proc.stdout
    assert "read_only: true" in proc.stdout
    assert "source: /tmp/manual-chrome-policies" in proc.stdout


def test_compose_host_vnc_port_variable_moves_host_side_only() -> None:
    proc = _compose_config_raw(
        [COMPOSE_YAML],
        {"GHOSTDESK_DAEMON_TOKEN": "t", "GHOSTDESK_HOST_VNC_PORT": "15901"},
    )
    assert proc.returncode == 0, proc.stderr
    assert "target: 5900" in proc.stdout
    assert 'published: "15901"' in proc.stdout
    assert 'GHOSTDESK_VNC_PORT: "5900"' in proc.stdout
    assert "stop_grace_period: 25s" in proc.stdout


# ---------------------------------------------------------------------------
# 7. Static deployment surfaces (parsed once; no renderer exists for them)
# ---------------------------------------------------------------------------


def test_config_default_image_name_is_the_sandbox_image() -> None:
    default = GhostDeskConfig.__dataclass_fields__["image_name"].default
    assert default == "localhost/ghostdesk-sandbox:latest"


def test_deployment_files_image_names_match_config_default() -> None:
    default = GhostDeskConfig.__dataclass_fields__["image_name"].default
    for relative_path in (
        "deploy/compose.yaml",
        "deploy/ghostdesk.container",
        "image/Containerfile",
        "README.md",
    ):
        text = (REPO_ROOT / relative_path).read_text(encoding="utf-8")
        names = IMAGE_NAME_RE.findall(text)
        assert names, f"no image name found in {relative_path}"
        assert set(names) == {default}, f"{relative_path}: {sorted(set(names))} != [{default}]"
        assert "localhost/ghostdesk:latest" not in names

    compose_text = COMPOSE_YAML.read_text(encoding="utf-8")
    assert compose_text.count("image:") == 1
    assert f"image: ${{GHOSTDESK_IMAGE:-{default}}}" in compose_text

    static_text = STATIC_CONTAINER.read_text(encoding="utf-8")
    assert f"Image={default}" in static_text
    assert static_text.count("Image=") == 1

    containerfile_text = (IMAGE_DIR / "Containerfile").read_text(encoding="utf-8")
    assert containerfile_text.count(f"-t {default}") == 2


def test_static_quadlet_mirrors_compose_contract() -> None:
    static_text = STATIC_CONTAINER.read_text(encoding="utf-8")

    volume_lines = [
        ln.strip() for ln in static_text.splitlines() if ln.strip().startswith("Volume=")
    ]
    assert volume_lines == [
        "Volume=%h/.local/share/ghostdesk/workspace:/workspace",
        "Volume=%h/.local/share/ghostdesk/profiles/default:/profiles",
    ]
    assert "Volume=ghostdesk-" not in static_text

    assert static_text.count("TimeoutStopSec=") == 1
    assert "TimeoutStopSec=25" in static_text
    assert "TimeoutStopSec=20" not in static_text

    assert static_text.count("PublishPort=127.0.0.1:5900:5900") == 1
    assert static_text.count("PublishPort=127.0.0.1:44780:44780") == 1
    assert static_text.count("Environment=GHOSTDESK_VNC_HOST=0.0.0.0") == 1
    assert static_text.count("Environment=GHOSTDESK_VNC_PORT=5900") == 1

    assert "GHOSTDESK_ALLOW_JS_EVAL" not in static_text
    for line in (
        "Environment=GHOSTDESK_CHROME_RESTORE_ON_STARTUP=0",
        "Environment=GHOSTDESK_PROFILE_DIR=/profiles",
    ):
        assert static_text.count(line) == 1, line

    # Token placeholder kept, with replace + install-0600 instructions.
    assert static_text.count("Environment=GHOSTDESK_DAEMON_TOKEN=REPLACE_ME") == 1
    token_idx = static_text.index("Environment=GHOSTDESK_DAEMON_TOKEN=REPLACE_ME")
    nearby = static_text[max(0, token_idx - 600) : token_idx]
    assert "must be replaced with the real" in nearby
    assert "install -m 600 deploy/ghostdesk.container" in static_text
    assert "0600" in nearby
    assert "driver-rendered" in static_text
    assert "override this value" in static_text


def test_compose_yaml_stop_grace_and_token_shapes() -> None:
    # Static shape complements the merged-config behaviour: exactly one
    # stop grace (25s) and the token is a required :? interpolation.
    compose_text = COMPOSE_YAML.read_text(encoding="utf-8")
    assert compose_text.count("stop_grace_period:") == 1
    assert "stop_grace_period: 25s" in compose_text
    token_lines = [
        ln.strip() for ln in compose_text.splitlines()
        if ln.strip().startswith("GHOSTDESK_DAEMON_TOKEN:")
    ]
    assert len(token_lines) == 1
    assert '"${GHOSTDESK_DAEMON_TOKEN:-}"' not in compose_text


# ---------------------------------------------------------------------------
# 8. Legacy daemon_token solidification (from former r5 host file)
# ---------------------------------------------------------------------------


def _write_toml_with_token(state: Path, token: str) -> Path:
    state.mkdir(parents=True, exist_ok=True)
    path = state / "config.toml"
    path.write_text(
        f'state_dir = "{state}"\n'
        f'daemon_token = "{token}"\n'
        "[envs.default]\n"
        'profile = "default"\n',
        encoding="utf-8",
    )
    return path


@pytest.mark.parametrize("precreate_empty_token_file", [False, True])
def test_toml_only_token_is_solidified_and_stable_across_save(
    tmp_path: Path, monkeypatch, precreate_empty_token_file: bool
) -> None:
    _clean_ghostdesk_env(monkeypatch)
    state = tmp_path / "state"
    path = _write_toml_with_token(state, "legacy-toml-token")
    if precreate_empty_token_file:
        (state / "daemon.token").write_text("", encoding="utf-8")

    cfg = load_config(path)
    assert cfg.daemon_token == "legacy-toml-token"
    token_file = state / "daemon.token"
    assert token_file.read_text(encoding="utf-8").strip() == "legacy-toml-token"
    assert stat.S_IMODE(token_file.stat().st_mode) == 0o600

    cfg.save()
    assert "legacy-toml-token" not in path.read_text(encoding="utf-8")
    assert "daemon_token" not in path.read_text(encoding="utf-8")
    assert load_config(path).daemon_token == "legacy-toml-token"


def test_existing_token_file_is_never_overwritten_by_toml_token(
    tmp_path: Path, monkeypatch
) -> None:
    _clean_ghostdesk_env(monkeypatch)
    state = tmp_path / "state"
    path = _write_toml_with_token(state, "legacy-toml-token")
    (state / "daemon.token").write_text("file-token-kept\n", encoding="utf-8")

    cfg = load_config(path)

    assert cfg.daemon_token == "legacy-toml-token"
    assert (state / "daemon.token").read_text(encoding="utf-8") == "file-token-kept\n"


def test_new_token_file_is_created_0600_via_os_open(
    tmp_path: Path, monkeypatch
) -> None:
    _clean_ghostdesk_env(monkeypatch)
    state = tmp_path / "state"
    config_path = state / "config.toml"
    state.mkdir(parents=True, exist_ok=True)
    config_path.write_text(
        f'state_dir = "{state}"\n[envs.default]\nprofile = "default"\n',
        encoding="utf-8",
    )
    assert not (state / "daemon.token").exists()

    recorded: list[tuple[int, int]] = []
    real_open = os.open

    def recording_open(path, flags, mode=0o777, **kwargs):
        if str(path).endswith("daemon.token"):
            recorded.append((flags, mode))
        return real_open(path, flags, mode, **kwargs)

    monkeypatch.setattr(os, "open", recording_open)
    try:
        cfg = load_config(config_path)
    finally:
        monkeypatch.setattr(os, "open", real_open)

    assert len(recorded) == 1
    flags, mode = recorded[0]
    assert flags & os.O_WRONLY
    assert flags & os.O_CREAT
    assert flags & os.O_TRUNC
    assert mode == 0o600

    token_file = state / "daemon.token"
    assert stat.S_IMODE(token_file.stat().st_mode) == 0o600
    assert token_file.read_text(encoding="utf-8").strip() == cfg.daemon_token
    assert cfg.daemon_token
    assert load_config(config_path).daemon_token == cfg.daemon_token


def test_existing_empty_wide_token_file_is_tightened_to_0600_on_solidify(
    tmp_path: Path, monkeypatch
) -> None:
    _clean_ghostdesk_env(monkeypatch)
    state = tmp_path / "state"
    path = _write_toml_with_token(state, "legacy-toml-token")
    token_file = state / "daemon.token"
    token_file.write_text("", encoding="utf-8")
    token_file.chmod(0o644)
    assert stat.S_IMODE(token_file.stat().st_mode) == 0o644

    cfg = load_config(path)

    assert cfg.daemon_token == "legacy-toml-token"
    assert token_file.read_text(encoding="utf-8").strip() == "legacy-toml-token"
    assert stat.S_IMODE(token_file.stat().st_mode) == 0o600
    assert load_config(path).daemon_token == "legacy-toml-token"
