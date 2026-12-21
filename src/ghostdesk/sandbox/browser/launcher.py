"""Headed real Google Chrome / Chromium launcher supporting `stealth_cdp` (L0) and `zero_cdp` (L0z).

Enforces all 4 Chrome container runtime invariants from `PLAN.md` Section 4.A:
1. ZERO `--no-sandbox` and ZERO `--test-type` (runs under non-root `desktop` user with UserNS).
2. ZERO `--disable-dev-shm-usage` (backed by 2 GB `/dev/shm`).
3. ZERO `--disable-gpu` and ZERO `--use-gl=swiftshader` (uses hardware Mesa/NVIDIA/D3D12 EGL).
4. ZERO `--remote-debugging-port` TCP listener (`stealth_cdp` uses OS pipe FDs 3/4; `zero_cdp`
   passes zero debugging/automation flags at all).
"""

from __future__ import annotations

import asyncio
import ctypes
import json
import logging
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import time
from typing import Any

from ghostdesk.proc_utils import (
    SINGLETON_FILES,
    clear_stale_singleton_files,
    is_pid_alive,
    list_profile_processes,
)
from ghostdesk.sandbox.browser.cdp import PipeCDPClient
from ghostdesk.sandbox.desktop.sway import SwayController
from ghostdesk.sandbox.subproc_log import (
    close_subprocess_log,
    open_subprocess_log,
    tail_subprocess_log,
)

logger = logging.getLogger(__name__)

FORBIDDEN_CHROME_FLAGS = (
    "--no-sandbox",
    "--test-type",
    "--disable-dev-shm-usage",
    "--disable-gpu",
    "--use-gl=swiftshader",
    "--headless",
    "--remote-debugging-port",
)

# Prefer direct ELF binaries ahead of Debian's `/usr/bin/chromium` shell wrapper, because
# Debian's `/etc/chromium.d/dev-shm` injects `--disable-dev-shm-usage` whenever `/dev/shm < 3.8 GB`!
CHROME_BINARY_CANDIDATES = (
    "/opt/google/chrome/chrome",
    "/opt/google/chrome/google-chrome",
    "google-chrome-stable",
    "/usr/lib/chromium/chromium",
    "/usr/lib/chromium-browser/chromium-browser",
    "google-chrome",
    "chromium",
    "chromium-browser",
)

DEFAULT_GHOSTDESK_POLICY: dict[str, Any] = {
    "WebRtcIPHandlingPolicy": "disable_non_proxied_udp",
    "BrowserSignin": 0,
    "SyncDisabled": True,
    "DefaultBrowserSettingEnabled": False,
    "MetricsReportingEnabled": False,
    "PromotionalTabsEnabled": False,
    "BackgroundModeEnabled": False,
    "TranslateEnabled": False,
    "PasswordManagerEnabled": False,
    "PrivacySandboxPromptEnabled": False,
}

CLONE_NEWNS = 0x00020000
CLONE_NEWUSER = 0x10000000
MS_BIND = 4096
MS_REC = 16384

# Flatpak-installed Google Chrome. Host-native (`GHOSTDESK_BACKEND=x11`) machines
# often have no distro Chrome at all, only the Flatpak app; its exported wrapper
# at `…/exports/bin/com.google.Chrome` is a plain executable we can spawn like any
# other binary (it transparently calls `flatpak run com.google.Chrome`).
FLATPAK_CHROME_APP_ID = "com.google.Chrome"
FLATPAK_CHROME_EXPORT_CANDIDATES = (
    "/var/lib/flatpak/exports/bin/com.google.Chrome",
    "~/.local/share/flatpak/exports/bin/com.google.Chrome",
)


def find_flatpak_chrome() -> str | None:
    """Return the Flatpak Chrome wrapper path when `flatpak info com.google.Chrome` succeeds."""
    flatpak_bin = shutil.which("flatpak")
    if not flatpak_bin:
        return None
    try:
        res = subprocess.run(
            [flatpak_bin, "info", FLATPAK_CHROME_APP_ID],
            check=False,
            capture_output=True,
            text=True,
            timeout=10.0,
        )
    except Exception as exc:
        logger.debug("flatpak info %s failed: %s", FLATPAK_CHROME_APP_ID, exc)
        return None
    if res.returncode != 0:
        return None

    for candidate in FLATPAK_CHROME_EXPORT_CANDIDATES:
        path = os.path.expanduser(candidate)
        if os.access(path, os.X_OK):
            return path
    exported = shutil.which(FLATPAK_CHROME_APP_ID)
    if exported:
        return exported
    logger.warning(
        "Flatpak %s is installed but no exported wrapper was found; run it with "
        "`flatpak run %s` or set GHOSTDESK_CHROME_BIN",
        FLATPAK_CHROME_APP_ID,
        FLATPAK_CHROME_APP_ID,
    )
    return None


def find_chrome_binary() -> str:
    """Locate installed real Google Chrome or Chromium ELF binary."""
    env_bin = os.environ.get("GHOSTDESK_CHROME_BIN")
    if env_bin:
        if os.path.isabs(env_bin) and os.access(env_bin, os.X_OK):
            return env_bin
        found = shutil.which(env_bin)
        if found:
            return found

    for cand in CHROME_BINARY_CANDIDATES:
        if os.path.isabs(cand):
            if os.access(cand, os.X_OK):
                return cand
        else:
            found = shutil.which(cand)
            if found:
                # If google-chrome is a Debian symlink to /usr/bin/chromium shell wrapper, prefer raw ELF
                real = os.path.realpath(found)
                if real in ("/usr/bin/chromium", "/usr/bin/chromium-browser"):
                    for elf in ("/usr/lib/chromium/chromium", "/usr/lib/chromium-browser/chromium-browser"):
                        if os.access(elf, os.X_OK):
                            return elf
                return found

    flatpak_chrome = find_flatpak_chrome()
    if flatpak_chrome:
        return flatpak_chrome

    raise FileNotFoundError(
        "No Google Chrome or Chromium binary found (checked /opt/google/chrome/chrome, "
        "/usr/lib/chromium/chromium, google-chrome-stable, and Flatpak "
        f"{FLATPAK_CHROME_APP_ID}; set GHOSTDESK_CHROME_BIN to override)"
    )


def sync_system_ca_to_nssdb() -> int:
    """Import custom system/enterprise gateway CAs from `/usr/local/share/ca-certificates` into `~/.pki/nssdb`."""
    ca_dir = Path("/usr/local/share/ca-certificates")
    certutil_bin = shutil.which("certutil")
    if not certutil_bin or not ca_dir.is_dir():
        return 0
    crts = sorted(ca_dir.glob("*.crt"))
    if not crts:
        return 0
    nss_dir = Path.home() / ".pki" / "nssdb"
    try:
        nss_dir.mkdir(parents=True, exist_ok=True)
        if not (nss_dir / "cert9.db").exists():
            init_res = subprocess.run(
                [certutil_bin, "-d", f"sql:{nss_dir}", "-N", "--empty-password"],
                check=False,
                capture_output=True,
                text=True,
                timeout=5.0,
            )
            if init_res.returncode != 0:
                logger.warning("certutil init nssdb rc=%s: %s", init_res.returncode, init_res.stderr.strip())
        imported = 0
        for crt in crts:
            add_res = subprocess.run(
                [
                    certutil_bin,
                    "-d",
                    f"sql:{nss_dir}",
                    "-A",
                    "-t",
                    "CT,C,C",
                    "-n",
                    f"ghostdesk-ca-{crt.stem}",
                    "-i",
                    str(crt),
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=5.0,
            )
            if add_res.returncode == 0:
                imported += 1
            else:
                logger.warning(
                    "certutil import %s failed rc=%s: %s",
                    crt,
                    add_res.returncode,
                    add_res.stderr.strip(),
                )
        return imported
    except Exception:
        return 0


def _derive_browser_lang() -> str:
    explicit = os.environ.get("GHOSTDESK_BROWSER_LANG")
    if explicit:
        return explicit
    sys_lang = os.environ.get("LANG", "zh_CN.UTF-8").split(".")[0].replace("_", "-")
    if not sys_lang or sys_lang.upper() in ("C", "POSIX"):
        return "zh-CN"
    return sys_lang


def _derive_window_size_arg() -> str:
    res = os.environ.get("GHOSTDESK_RESOLUTION", "1920x1080").strip().lower()
    m = re.match(r"^(\d{3,4})x(\d{3,4})$", res)
    if m:
        return f"--window-size={m.group(1)},{m.group(2)}"
    return "--window-size=1920,1080"


def _host_has_conflicting_managed_policy() -> bool:
    """Detect non-GhostDesk host managed policies (e.g. VM sandbox URLBlocklist / DeveloperToolsAvailability=0)."""
    for base in ("/etc/chromium/policies/managed", "/etc/opt/chrome/policies/managed"):
        if not os.path.isdir(base):
            continue
        try:
            for fname in os.listdir(base):
                if not fname.endswith(".json"):
                    continue
                fpath = os.path.join(base, fname)
                with open(fpath, "r", encoding="utf-8", errors="ignore") as fh:
                    data = json.load(fh)
                if isinstance(data, dict) and any(
                    k in data
                    for k in (
                        "URLBlocklist",
                        "DeveloperToolsAvailability",
                        "DownloadRestrictions",
                        "AllowFileSelectionDialogs",
                    )
                ):
                    return True
        except Exception:
            continue
    return False


def _prepare_clean_policy_dir() -> bytes | None:
    """Stage GhostDesk's clean `chrome-policy.json` in `$XDG_RUNTIME_DIR` if host `/etc` conflicts."""
    if not _host_has_conflicting_managed_policy():
        return None
    xdg = os.environ.get("XDG_RUNTIME_DIR") or "/tmp"
    pol_root = Path(xdg) / "ghostdesk-chrome-policies"
    managed_dir = pol_root / "managed"
    try:
        managed_dir.mkdir(parents=True, exist_ok=True)
        repo_policy = Path(__file__).resolve().parents[4] / "image" / "chrome-policy.json"
        dst = managed_dir / "policy.json"
        if repo_policy.is_file():
            shutil.copyfile(repo_policy, dst)
        else:
            dst.write_text(json.dumps(DEFAULT_GHOSTDESK_POLICY, indent=2) + "\n", encoding="utf-8")
        return str(pol_root).encode("utf-8")
    except Exception as exc:
        logger.debug("Could not prepare isolated Chrome policy dir: %s", exc)
        return None


def _make_chrome_preexec(
    child_read_fd: int | None = None,
    child_write_fd: int | None = None,
    policy_bind_src: bytes | None = None,
):
    """Build post-fork single-threaded `preexec_fn`:
    1. `os.setsid()` for clean process-group teardown.
    2. Optional private user+mount namespace bind-mounting GhostDesk's `chrome-policy.json` over
       conflicting host `/etc/chromium/policies` without touching host `/etc`, preserving non-root
       UID/GID and nested Chrome UserNS renderer sandboxing.
    3. Optional `child_read_fd -> FD 3` and `child_write_fd -> FD 4` for `--remote-debugging-pipe`.
    """
    uid = os.getuid()
    gid = os.getgid()
    libc = None
    if policy_bind_src is not None and uid != 0:
        try:
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
        except Exception:
            libc = None

    uid_map_bytes = f"{uid} {uid} 1\n".encode("ascii")
    gid_map_bytes = f"{gid} {gid} 1\n".encode("ascii")
    targets_b = [
        p.encode("utf-8")
        for p in ("/etc/chromium/policies", "/etc/opt/chrome/policies")
        if os.path.isdir(p)
    ]

    def _preexec() -> None:
        os.setsid()

        if libc is not None and policy_bind_src is not None and targets_b:
            if libc.unshare(CLONE_NEWUSER | CLONE_NEWNS) == 0:
                try:
                    with open("/proc/self/setgroups", "wb") as f:
                        f.write(b"deny\n")
                except OSError:
                    pass
                try:
                    with open("/proc/self/uid_map", "wb") as f:
                        f.write(uid_map_bytes)
                    with open("/proc/self/gid_map", "wb") as f:
                        f.write(gid_map_bytes)
                    for dst_b in targets_b:
                        libc.mount(policy_bind_src, dst_b, None, MS_BIND | MS_REC, None)
                except OSError:
                    pass

        if child_read_fd is not None and child_write_fd is not None:
            r_fd = child_read_fd
            w_fd = child_write_fd
            if w_fd == 3:
                w_fd = os.dup(w_fd)
            if r_fd != 3:
                os.dup2(r_fd, 3)
                if r_fd > 4:
                    os.close(r_fd)
            if w_fd != 4:
                os.dup2(w_fd, 4)
                if w_fd > 4:
                    os.close(w_fd)
            os.set_inheritable(3, True)
            os.set_inheritable(4, True)

    return _preexec


class ChromeLauncher:
    """Manages real headed Chrome lifecycle in `stealth_cdp` (Pipe CDP) or `zero_cdp` mode."""

    def __init__(
        self,
        profile_dir: str | None = None,
        download_dir: str | None = None,
        sway: SwayController | None = None,
    ) -> None:
        default_profile = os.environ.get(
            "GHOSTDESK_PROFILE_DIR",
            "/profiles/default" if os.path.isdir("/profiles") else "/tmp/ghostdesk-profile-default",
        )
        default_downloads = os.environ.get(
            "GHOSTDESK_DOWNLOAD_DIR",
            "/workspace/downloads" if os.path.isdir("/workspace") else "/tmp/ghostdesk-downloads",
        )
        self.profile_dir = os.path.abspath(profile_dir or default_profile)
        self.download_dir = os.path.abspath(download_dir or default_downloads)
        self.sway = sway or SwayController()

        self.mode: str = "stealth_cdp"
        self.proc: asyncio.subprocess.Process | None = None
        self.pgid: int | None = None
        self.cdp: PipeCDPClient | None = None
        self.last_cmdline: list[str] = []
        self.log_path: str | None = None

    @property
    def is_running(self) -> bool:
        if self.proc is not None and self.proc.returncode is None:
            return True
        return bool(list_profile_processes(self.profile_dir))

    @property
    def pid(self) -> int | None:
        return self.proc.pid if self.proc and self.proc.returncode is None else None

    def build_command_args(
        self,
        mode: str = "stealth_cdp",
        initial_url: str | None = None,
        proxy_server: str | None = None,
    ) -> list[str]:
        """Construct clean headed Chrome command line strictly free of forbidden flags."""
        binary = find_chrome_binary()
        os.makedirs(self.profile_dir, exist_ok=True)
        os.makedirs(self.download_dir, exist_ok=True)

        lang = _derive_browser_lang()
        default_ozone = (
            "x11"
            if os.environ.get("GHOSTDESK_BACKEND", "").strip().lower() == "x11"
            else "wayland"
        )
        ozone_hint = os.environ.get("GHOSTDESK_CHROME_OZONE", default_ozone)
        win_size = _derive_window_size_arg()
        proxy = proxy_server or os.environ.get("GHOSTDESK_PROXY_SERVER") or os.environ.get("GHOSTDESK_PROXY")

        if mode == "zero_cdp":
            # L0z: ZERO debugging or automation flags
            cmd = [
                binary,
                f"--user-data-dir={self.profile_dir}",
                "--password-store=basic",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-session-crashed-bubble",
                win_size,
                f"--lang={lang}",
                f"--ozone-platform-hint={ozone_hint}",
                "--force-renderer-accessibility",
            ]
        elif mode == "stealth_cdp":
            # L0: Pipe CDP (FD 3/4) + Blink AutomationControlled suppression.
            #
            # Trade-off accepted: `--disable-blink-features=AutomationControlled` can
            # surface Chrome's program UI banner (browser chrome above the web
            # content rect, not page content), so screenshot/OCR perception must
            # stay below that chrome (see `content_rect_screen` / chrome top
            # offset calibration). Do NOT replace this flag with a
            # `Page.addScriptToEvaluateOnNewDocument` JS override of
            # `navigator.webdriver`: it cannot cover Workers/ServiceWorkers,
            # races synchronous iframes created before injection, is detectable
            # via its getter, and violates this mode's zero-JS / zero
            # `Runtime.evaluate` contract (enforced by smoke tests). Agents that
            # need a zero-banner browser should use `zero_cdp` instead, which
            # passes no debugging/automation flags at all.
            cmd = [
                binary,
                f"--user-data-dir={self.profile_dir}",
                "--remote-debugging-pipe",
                "--disable-blink-features=AutomationControlled",
                "--password-store=basic",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-session-crashed-bubble",
                win_size,
                f"--lang={lang}",
                f"--ozone-platform-hint={ozone_hint}",
            ]
            # `--force-renderer-accessibility` is default-OFF in stealth_cdp:
            # full AT-SPI tree sync adds D-Bus cost and freeze risk, while CDP
            # (AX tree + DOMSnapshot + box model) is the primary perception
            # channel here. Opt in with GHOSTDESK_FORCE_A11Y=1. zero_cdp keeps
            # the flag always (see above) because AT-SPI is its only channel.
            if os.environ.get("GHOSTDESK_FORCE_A11Y", "").strip().lower() in ("1", "true", "yes"):
                cmd.append("--force-renderer-accessibility")
        else:
            raise ValueError(f"Unsupported browser mode: {mode!r} (expected 'stealth_cdp' or 'zero_cdp')")

        if proxy:
            cmd.append(f"--proxy-server={proxy}")

        if initial_url:
            cmd.append(initial_url)

        # Hard invariant check: guarantee zero forbidden flags
        for arg in cmd:
            for forbidden in FORBIDDEN_CHROME_FLAGS:
                if arg == forbidden or arg.startswith(f"{forbidden}="):
                    raise AssertionError(f"Forbidden flag {arg!r} detected in Chrome cmdline")

        return cmd

    def _build_chrome_env(self) -> dict[str, str]:
        env = dict(os.environ)
        xdg = env.setdefault("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
        wdisp = self.sway.resolve_wayland_display()
        if wdisp:
            env["WAYLAND_DISPLAY"] = wdisp
        swaysock = self.sway.resolve_swaysock()
        if swaysock:
            env["SWAYSOCK"] = swaysock
        xdisp = self.sway.resolve_xwayland_display()
        if xdisp:
            env["DISPLAY"] = xdisp
        if not env.get("DBUS_SESSION_BUS_ADDRESS") and os.path.exists(os.path.join(xdg, "bus")):
            env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={os.path.join(xdg, 'bus')}"
        if env.get("LANG", "").upper() in ("", "C", "C.UTF-8", "POSIX"):
            env["LANG"] = "zh_CN.UTF-8"
        if env.get("GPU_MODE", "intel").strip().lower() != "cpu":
            env.pop("LIBGL_ALWAYS_SOFTWARE", None)
        env["GTK_MODULES"] = "gail:atk-bridge"
        env["ACCESSIBILITY_ENABLED"] = "1"
        return env

    async def launch(
        self,
        mode: str = "stealth_cdp",
        initial_url: str = "about:blank",
        proxy_server: str | None = None,
    ) -> PipeCDPClient | None:
        """Launch headed Chrome (restarting cleanly if mode changed) and connect PipeCDPClient."""
        if self.is_running:
            if self.mode == mode and (mode == "zero_cdp" or (self.cdp and self.cdp.is_connected)):
                return self.cdp
            await self.stop()

        await asyncio.to_thread(sync_system_ca_to_nssdb)
        await asyncio.to_thread(clear_stale_singleton_files, self.profile_dir)
        cmd = self.build_command_args(mode=mode, initial_url=initial_url, proxy_server=proxy_server)
        self.last_cmdline = list(cmd)
        self.mode = mode
        env = self._build_chrome_env()
        policy_bind_src = _prepare_clean_policy_dir()

        if mode == "stealth_cdp":
            # Pipe 1: parent writes -> child reads on FD 3
            child_read_fd, parent_write_fd = os.pipe()
            # Pipe 2: child writes on FD 4 -> parent reads
            parent_read_fd, child_write_fd = os.pipe()
            log_fp, log_path = open_subprocess_log("chrome")
            self.log_path = str(log_path) if log_path else None

            try:
                # CRITICAL: include (3, 4) in pass_fds because Python 3.11+ _posixsubprocess runs
                # preexec_fn BEFORE _close_open_fds() and would otherwise close FD 3 & FD 4!
                self.proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=log_fp,
                    stderr=log_fp,
                    env=env,
                    pass_fds=(3, 4, child_read_fd, child_write_fd),
                    preexec_fn=_make_chrome_preexec(
                        child_read_fd=child_read_fd,
                        child_write_fd=child_write_fd,
                        policy_bind_src=policy_bind_src,
                    ),
                )
            except Exception:
                for fd in (child_read_fd, parent_write_fd, parent_read_fd, child_write_fd):
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                raise
            finally:
                close_subprocess_log(log_fp)
                # Close child-side descriptors in parent immediately so EOF propagates cleanly on exit
                for fd in (child_read_fd, child_write_fd):
                    try:
                        os.close(fd)
                    except OSError:
                        pass

            self.pgid = self.proc.pid
            client = PipeCDPClient(read_fd=parent_read_fd, write_fd=parent_write_fd)
            await client.start()
            try:
                await client.enable_auto_attach()
                await client.set_download_behavior(download_path=self.download_dir)
            except Exception as exc:
                tail = tail_subprocess_log("chrome", max_bytes=1500)
                logger.warning(
                    "Chrome CDP init failed (log=%s, err=%s): %s",
                    self.log_path,
                    exc,
                    tail or "<empty>",
                )
                await client.close()
                await self.stop()
                raise

            self.cdp = client
            return client

        # zero_cdp mode: pure native OS process with zero debugging pipes
        log_fp, log_path = open_subprocess_log("chrome")
        self.log_path = str(log_path) if log_path else None
        try:
            self.proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=log_fp,
                stderr=log_fp,
                env=env,
                preexec_fn=_make_chrome_preexec(policy_bind_src=policy_bind_src),
            )
        finally:
            close_subprocess_log(log_fp)
        self.pgid = self.proc.pid
        self.cdp = None
        w_deadline = time.monotonic() + 4.5
        while time.monotonic() < w_deadline:
            win = await self.sway.find_chrome_window(self.proc.pid)
            if win is not None:
                break
            await asyncio.sleep(0.15)
        await asyncio.sleep(0.35)
        return None

    async def stop(self, timeout_sec: float = 6.0) -> dict[str, Any]:
        """Gracefully shut down Chrome via CDP Browser.close / main-PID SIGTERM (preserving SQLite Cookies & LevelDB)."""
        signaled_pids: set[int] = set()

        if self.cdp is not None:
            if self.cdp.is_connected:
                try:
                    await asyncio.wait_for(self.cdp.send("Browser.close"), timeout=2.0)
                    if self.proc is not None and self.proc.returncode is None:
                        await asyncio.wait_for(self.proc.wait(), timeout=3.5)
                except Exception:
                    pass
            await self.cdp.close()
            self.cdp = None

        # Fast path: if CDP Browser.close already terminated the process cleanly
        # and no profile processes remain, skip SIGTERM and the polling loop.
        proc_exited = self.proc is None or self.proc.returncode is not None
        remaining = await asyncio.to_thread(list_profile_processes, self.profile_dir)
        if not proc_exited or remaining:
            # Signal ONLY the main browser process (NOT utility children like NetworkService/StorageService!)
            # so Chromium cleanly checkpoints SQLite Cookies and flushes LevelDB Local Storage before exiting.
            main_pid = self.proc.pid if (self.proc is not None and self.proc.returncode is None) else self.pgid
            if main_pid and not proc_exited:
                try:
                    os.kill(main_pid, signal.SIGTERM)
                    signaled_pids.add(main_pid)
                except (ProcessLookupError, PermissionError, OSError):
                    pass
            elif remaining:
                for proc_info in remaining:
                    argv = proc_info.get("argv") or []
                    if not any(a.startswith("--type=") for a in argv):
                        pid = int(proc_info["pid"])
                        try:
                            os.kill(pid, signal.SIGTERM)
                            signaled_pids.add(pid)
                        except (ProcessLookupError, PermissionError):
                            pass

            deadline = time.monotonic() + timeout_sec
            while time.monotonic() < deadline:
                proc_done = self.proc is None or self.proc.returncode is not None
                remaining = await asyncio.to_thread(list_profile_processes, self.profile_dir)
                if proc_done and not remaining:
                    break
                if self.proc is not None and self.proc.returncode is None:
                    try:
                        await asyncio.wait_for(self.proc.wait(), timeout=0.15)
                    except asyncio.TimeoutError:
                        pass
                else:
                    await asyncio.sleep(0.15)

            # Escalate to SIGKILL only for stubborn survivors
            survivors = await asyncio.to_thread(list_profile_processes, self.profile_dir)
            if survivors or (self.proc is not None and self.proc.returncode is None):
                if self.pgid:
                    try:
                        os.killpg(self.pgid, signal.SIGKILL)
                    except OSError:
                        pass
                for p in survivors:
                    try:
                        os.kill(int(p["pid"]), signal.SIGKILL)
                    except OSError:
                        pass
                if self.proc is not None and self.proc.returncode is None:
                    try:
                        await asyncio.wait_for(self.proc.wait(), timeout=1.5)
                    except Exception:
                        pass

        self.proc = None
        self.pgid = None
        singleton_cleanup = await asyncio.to_thread(clear_stale_singleton_files, self.profile_dir)
        return {
            "ok": True,
            "signaled_pids": sorted(signaled_pids),
            "singleton_cleanup": singleton_cleanup,
        }
