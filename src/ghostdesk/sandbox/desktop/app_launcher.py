"""Desktop app launcher: `DesktopAppLauncher` plus its Qt/Wine detection helpers.

Populates the full session accessibility environment (`GTK_MODULES=gail:atk-bridge`,
`QT_ACCESSIBILITY=1`, `QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1`, `ACCESSIBILITY_ENABLED=1`),
injects `QT_QPA_PLATFORM=xcb` for Qt binaries, `--ozone-platform=x11` for
`app_type="xwayland"`, and `wine64` for `.exe`/Wine apps.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import os
from pathlib import Path
import shlex
import shutil
from typing import Any

from ghostdesk.proc_utils import await_proc_wait
from ghostdesk.sandbox.desktop.sway import SwayController
from ghostdesk.sandbox.subproc_log import close_subprocess_log, open_subprocess_log

logger = logging.getLogger(__name__)


KNOWN_QT_APPS = frozenset(
    {
        "keepassxc",
        "vlc",
        "qbittorrent",
        "okular",
        "dolphin",
        "kate",
        "kwrite",
        "konsole",
        "krita",
        "obs",
        "wireshark",
        "texstudio",
        "anki",
        "calibre",
        "freecad",
        "qgis",
        "virtualbox",
        "pcmanfm-qt",
        "featherpad",
        "ark",
        "gwenview",
        "spectacle",
    }
)



def find_wine_binary() -> str | None:
    """Locate `wine64` or `wine` binary across standard PATH and Debian multiarch `/usr/lib/wine`."""
    for cand in (
        shutil.which("wine64"),
        "/usr/lib/wine/wine64",
        shutil.which("wine"),
        "/usr/lib/wine/wine",
    ):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None



class DesktopAppLauncher:
    """Launches desktop GUI apps into Sway with AT-SPI2, Qt XWayland (`xcb`), and Wine bridges."""

    def __init__(self, sway: SwayController | None = None) -> None:
        self.sway = sway or SwayController()
        self.spawned_pids: list[int] = []
        self.spawned_wineprefixes: set[str] = set()
        # Tracked asyncio child objects (parallel to `spawned_pids`): keeping
        # the Process objects lets launch/cleanup actually `wait()`-reap
        # exited GUI apps instead of stranding `<defunct>` zombies.
        self._spawned_procs: list[Any] = []

    @staticmethod
    async def _await_spawned_wait(proc: Any, timeout: float = 0.5) -> None:
        """Await `proc.wait()` (tolerating sync/async test doubles), bounded."""
        await await_proc_wait(proc, timeout=timeout)

    def _forget_spawned_proc(self, proc: Any) -> None:
        try:
            self._spawned_procs.remove(proc)
        except ValueError:
            pass
        pid = getattr(proc, "pid", None)
        if pid is not None:
            try:
                self.spawned_pids.remove(pid)
            except ValueError:
                pass

    async def _reap_exited(self) -> None:
        """Zero-blocking reap of already-exited tracked children.

        Only procs whose `returncode` is already set are touched: awaiting
        their `wait()` returns immediately (the child watcher has reaped the
        pid; this finalizes our bookkeeping) and the entry leaves both
        tracking tables. Still-running procs are left untouched.
        """
        for proc in list(self._spawned_procs):
            if getattr(proc, "returncode", None) is None:
                continue
            await self._await_spawned_wait(proc, timeout=0.5)
            self._forget_spawned_proc(proc)

    @staticmethod
    def _detect_qt_binary(executable: str) -> bool:
        base = os.path.basename(executable).lower()
        for prefix in KNOWN_QT_APPS:
            if base == prefix or base.startswith(f"{prefix}-"):
                return True
        resolved = shutil.which(executable) if not os.path.isabs(executable) else executable
        if resolved and os.path.isfile(resolved):
            try:
                # Fast binary header/symbol scan (first 256 KB) for libQt5 / libQt6 linkage
                with open(resolved, "rb") as fh:
                    chunk = fh.read(262144)
                if b"libQt5" in chunk or b"libQt6" in chunk or b"Qt_5" in chunk or b"Qt_6" in chunk:
                    return True
            except Exception:
                pass
        return False

    def _detect_x11_display(self) -> str:
        resolved = self.sway.resolve_xwayland_display()
        if resolved:
            return resolved
        if os.environ.get("DISPLAY"):
            return os.environ["DISPLAY"]
        return ":0"

    def prepare_launch_spec(
        self,
        command: str | None = None,
        argv: list[str] | None = None,
        app_type: str = "auto",
        extra_env: dict[str, str] | None = None,
    ) -> tuple[list[str], dict[str, str], str]:
        """Build final `(cmd_argv, env, resolved_app_type)` applying Pitfall 3 rules."""
        if argv:
            cmd_list = [str(a) for a in argv if str(a)]
        elif command:
            cmd_list = shlex.split(command)
        else:
            raise ValueError("Either command or argv must be provided")

        if not cmd_list:
            raise ValueError("Empty application command")

        exe = cmd_list[0]
        exe_low = exe.lower()
        mode = (app_type or "auto").lower().strip()

        if mode == "auto":
            if exe_low.endswith((".exe", ".msi")):
                mode = "wine"
            elif self._detect_qt_binary(exe):
                mode = "qt"
            else:
                mode = "wayland"

        env = dict(os.environ)
        xdg = env.setdefault("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
        wdisp = self.sway.resolve_wayland_display()
        if wdisp:
            env["WAYLAND_DISPLAY"] = wdisp
        swaysock = self.sway.resolve_swaysock()
        if swaysock:
            env["SWAYSOCK"] = swaysock
        env["DISPLAY"] = self._detect_x11_display()
        if not env.get("DBUS_SESSION_BUS_ADDRESS") and os.path.exists(os.path.join(xdg, "bus")):
            env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={os.path.join(xdg, 'bus')}"

        # Universal AT-SPI2 accessibility bridge variables
        env["GTK_MODULES"] = "gail:atk-bridge"
        env["QT_ACCESSIBILITY"] = "1"
        env["QT_LINUX_ACCESSIBILITY_ALWAYS_ON"] = "1"
        env["ACCESSIBILITY_ENABLED"] = "1"
        env["GNOME_ACCESSIBILITY"] = "1"

        if mode == "qt":
            # Route Qt through XWayland so Qt's AT-SPI2 D-Bus bridge exposes complete trees
            env["QT_QPA_PLATFORM"] = "xcb"
        elif mode == "wayland":
            base_name = os.path.basename(exe_low)
            if any(k in base_name for k in ("electron", "code", "slack", "discord", "obsidian")):
                env.setdefault("ELECTRON_OZONE_PLATFORM_HINT", "auto")
                if not any(a.startswith("--force-renderer-accessibility") for a in cmd_list):
                    cmd_list.append("--force-renderer-accessibility")
        elif mode == "xwayland":
            env["GDK_BACKEND"] = "x11"
            env["QT_QPA_PLATFORM"] = "xcb"
            env["SDL_VIDEODRIVER"] = "x11"
            env["ELECTRON_OZONE_PLATFORM_HINT"] = "x11"
            if not any(a.startswith("--ozone-platform") for a in cmd_list):
                # Append --ozone-platform=x11 for Electron / Chromium apps when explicitly requested
                base_name = os.path.basename(exe_low)
                if any(k in base_name for k in ("electron", "code", "slack", "discord", "obsidian", "chrome", "chromium")):
                    cmd_list.append("--ozone-platform=x11")
        elif mode == "wine":
            wine_bin = find_wine_binary() or "wine64"
            if os.path.basename(exe_low) in ("wine", "wine64") and not os.path.isabs(exe):
                cmd_list[0] = wine_bin
            elif os.path.basename(exe_low) not in ("wine", "wine64"):
                cmd_list = [wine_bin, *cmd_list]
            if os.path.isdir("/usr/lib/wine"):
                cur_path = env.get("PATH", "/usr/bin:/bin")
                if "/usr/lib/wine" not in cur_path.split(os.pathsep):
                    env["PATH"] = f"/usr/lib/wine{os.pathsep}{cur_path}"
            env.setdefault("WINEDLLOVERRIDES", "mscoree,mshtml=;winemenubuilder.exe=d")
            env.setdefault("WINEDEBUG", "-all")

        if extra_env:
            for k, v in extra_env.items():
                env[str(k)] = str(v)

        return (cmd_list, env, mode)

    @staticmethod
    def _resolve_work_dir(cwd: str | None) -> str:
        """Resolve the launch `cwd` and create it (sync; run off-loop).

        (R23) The `os.path.isdir` probes + `os.makedirs` were the last
        loop-thread filesystem stalls after R20 offloaded
        `prepare_launch_spec`; keep them in this sync helper so `launch`
        can `asyncio.to_thread` the whole resolution.
        """
        ws_fallback = os.environ.get("GHOSTDESK_WORKSPACE_DIR") or os.getcwd()
        if not cwd:
            work_dir = "/workspace" if os.path.isdir("/workspace") else ws_fallback
        elif cwd == "/workspace" and not os.path.isdir("/workspace"):
            work_dir = ws_fallback
        elif cwd.startswith("/workspace/") and not os.path.isdir("/workspace"):
            work_dir = os.path.join(ws_fallback, cwd[len("/workspace/") :])
        else:
            work_dir = cwd
        os.makedirs(work_dir, exist_ok=True)
        return work_dir

    async def launch(
        self,
        command: str | None = None,
        argv: list[str] | None = None,
        app_type: str = "auto",
        cwd: str | None = None,
        env: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        # Recycle children that exited on their own since the last launch
        # (wait + untrack) before spawning anything new, so long-lived
        # launchers do not accumulate <defunct> entries for GUI apps that
        # were closed by the user without cleanup_all().
        await self._reap_exited()
        # (R20, P2) `prepare_launch_spec` does blocking sync work on the
        # event loop otherwise: reading up to 256 KB of the target binary
        # for Qt detection (`_detect_qt_binary`) and the Sway display
        # resolvers (glob/stat over `XDG_RUNTIME_DIR`, a `/proc` scan,
        # and a 0.15 s-timeout AF_UNIX `socket.connect` probe in
        # `resolve_xwayland_display`). Offload the whole sync spec build
        # to a worker thread; the public sync `prepare_launch_spec`
        # entry point is unchanged for sync callers. `argv`/`env` are
        # copied so the thread never shares mutable caller state.
        cmd_list, proc_env, resolved_mode = await asyncio.to_thread(
            self.prepare_launch_spec,
            command=command,
            argv=list(argv) if argv else None,
            app_type=app_type,
            extra_env=dict(env) if env else None,
        )
        # (R23) Work-dir resolution/mkdir is sync filesystem work; run
        # it off the event loop alongside the (R20) spec build above.
        work_dir = await asyncio.to_thread(self._resolve_work_dir, cwd)

        app_slug = Path(cmd_list[0]).name if cmd_list else "app"
        log_fp, log_path = open_subprocess_log(f"app-{app_slug}")
        try:
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd_list,
                    cwd=work_dir,
                    env=proc_env,
                    stdout=log_fp,
                    stderr=log_fp,
                    start_new_session=True,
                )
            except PermissionError as exc:
                if cmd_list and cmd_list[0].endswith(".sh") and os.path.isfile(cmd_list[0]):
                    cmd_list = ["/bin/sh", *cmd_list]
                    try:
                        proc = await asyncio.create_subprocess_exec(
                            *cmd_list,
                            cwd=work_dir,
                            env=proc_env,
                            stdout=log_fp,
                            stderr=log_fp,
                            start_new_session=True,
                        )
                    except OSError as exc2:
                        return {"ok": False, "error": f"Permission denied launching {cmd_list}: {exc2} (check if filesystem is mounted noexec, e.g. /dev/shm)"}
                else:
                    return {"ok": False, "error": f"Permission denied launching {cmd_list[0]}: {exc} (note: /dev/shm is mounted noexec; place binaries under /tmp or workspace)"}
            except OSError as exc:
                return {"ok": False, "error": f"Failed to launch {cmd_list}: {exc}"}
        finally:
            close_subprocess_log(log_fp)
        self._spawned_procs.append(proc)
        _new_pid = getattr(proc, "pid", None)
        if _new_pid is not None and _new_pid not in self.spawned_pids:
            self.spawned_pids.append(_new_pid)
        if resolved_mode == "wine":
            wp = proc_env.get("WINEPREFIX") or os.path.join(
                proc_env.get("HOME") or os.path.expanduser("~"), ".wine"
            )
            self.spawned_wineprefixes.add(wp)
        await asyncio.sleep(0.15)
        return {
            "ok": True,
            "pid": proc.pid,
            "argv": cmd_list,
            "app_type": resolved_mode,
            "display": proc_env.get("DISPLAY"),
            "qt_qpa_platform": proc_env.get("QT_QPA_PLATFORM"),
            "log_path": str(log_path) if log_path else None,
        }

    @staticmethod
    def _proc_already_exited(proc: Any) -> bool:
        """True when a tracked child has already exited (no signal needed).

        Prefers `poll()` when the proc object offers it (Popen-style
        doubles; asyncio processes have no `poll`), falling back to the
        `returncode` attribute asyncio processes maintain. Either way a
        non-None result means the pid may already be REUSED by an
        unrelated process, so `cleanup_all` must not `killpg` it — the
        child is still reaped via `wait()` bookkeeping.
        """
        poll = getattr(proc, "poll", None)
        if callable(poll):
            try:
                return poll() is not None
            except Exception:
                pass
        return getattr(proc, "returncode", None) is not None

    async def cleanup_all(self) -> None:
        """Cleanly shut down any spawned Wine prefixes (`wineserver -k`) and desktop app process groups."""
        import signal as _signal

        wineserver_bin = (
            shutil.which("wineserver")
            or ("/usr/lib/wine/wineserver" if os.path.isfile("/usr/lib/wine/wineserver") else None)
            or ("/usr/lib/wine/wineserver64" if os.path.isfile("/usr/lib/wine/wineserver64") else None)
        )
        if wineserver_bin and self.spawned_wineprefixes:
            for wp in list(self.spawned_wineprefixes):
                log_fp, _ = open_subprocess_log("wineserver")
                try:
                    p = await asyncio.create_subprocess_exec(
                        wineserver_bin,
                        "-k",
                        env={**os.environ, "WINEPREFIX": wp},
                        stdout=log_fp,
                        stderr=log_fp,
                    )
                    await asyncio.wait_for(p.wait(), timeout=2.5)
                except Exception:
                    pass
                finally:
                    close_subprocess_log(log_fp)
            self.spawned_wineprefixes.clear()

        tracked_procs = list(self._spawned_procs)
        # (R20, P2) PID-reuse guard: a tracked child that already exited
        # (`poll()`/`returncode` non-None) must NOT be `killpg`'d — its
        # pid/pgid may belong to an unrelated process by now. Such procs
        # skip both signal rounds and are still reaped via `wait()`
        # below. Pid-only legacy entries (no proc object) keep the
        # historical killpg behaviour: there is no exit evidence to skip
        # on. Exit state is re-checked per round (a child may exit
        # between SIGTERM and SIGKILL).
        _proc_by_pid = {
            getattr(p, "pid", None): p for p in tracked_procs if getattr(p, "pid", None) is not None
        }

        def _already_exited(pid: int) -> bool:
            _p = _proc_by_pid.get(pid)
            return _p is not None and self._proc_already_exited(_p)

        sent_term = False
        for pid in reversed(list(self.spawned_pids)):
            if pid <= 1 or _already_exited(pid):
                continue
            sent_term = True
            try:
                os.killpg(pid, _signal.SIGTERM)
            except OSError:
                try:
                    os.kill(pid, _signal.SIGTERM)
                except OSError:
                    pass
        if sent_term:
            await asyncio.sleep(0.15)
        for pid in reversed(list(self.spawned_pids)):
            if pid <= 1 or _already_exited(pid):
                continue
            try:
                os.killpg(pid, _signal.SIGKILL)
            except OSError:
                try:
                    os.kill(pid, _signal.SIGKILL)
                except OSError:
                    pass
        # Reap every tracked asyncio child: kill it directly when still
        # alive (process-group SIGKILL above may have raced/been a no-op
        # for e.g. a session leader already gone), then await wait() so the
        # pid is reaped (no `<defunct>` survives) and returncode is final.
        # Pid-only legacy entries have no proc object and are just dropped.
        for proc in tracked_procs:
            if not self._proc_already_exited(proc):
                try:
                    kill_res = proc.kill()
                except Exception:
                    kill_res = None
                if inspect.isawaitable(kill_res):
                    try:
                        await kill_res
                    except Exception:
                        pass
            await self._await_spawned_wait(proc, timeout=0.5)
            if getattr(proc, "returncode", None) is None:
                await self._await_spawned_wait(proc, timeout=0.5)
        self._spawned_procs.clear()
        self.spawned_pids.clear()

