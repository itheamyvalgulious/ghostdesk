"""Shared process-tracking, async reaping, and Chrome profile/SingletonLock helpers."""

from __future__ import annotations

import asyncio
import inspect
import os
from pathlib import Path
import re
import subprocess
from typing import Any

SINGLETON_FILES = ("SingletonLock", "SingletonCookie", "SingletonSocket")


class ExternalChildTracker:
    """Lightweight registry of in-flight asyncio child PIDs spawned outside the daemon core.

    `swaymsg`/`grim` (sway controller) and `wl-copy`/`wl-paste`/`wtype`/
    one-shot helpers (input client) are direct children of the daemon whose
    exit codes belong to the asyncio child watcher. The subreaper must
    never `waitpid` them, so spawn points register on spawn and unregister
    once the proc is reaped.
    """

    def __init__(self) -> None:
        self._pids: set[int] = set()

    @staticmethod
    def _pid_of(proc_or_pid: Any) -> int | None:
        pid = getattr(proc_or_pid, "pid", proc_or_pid)
        try:
            value = int(pid)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return None
        return value if value > 0 else None

    def register_proc(self, proc: Any) -> None:
        pid = self._pid_of(proc)
        if pid is not None:
            self._pids.add(pid)

    def unregister_proc(self, proc: Any) -> None:
        pid = self._pid_of(proc)
        if pid is not None:
            self._pids.discard(pid)

    def register(self, proc_or_pid: Any) -> None:
        self.register_proc(proc_or_pid)

    def unregister(self, proc_or_pid: Any) -> None:
        self.unregister_proc(proc_or_pid)

    def track(self, proc_or_pid: Any) -> None:
        self.register_proc(proc_or_pid)

    def untrack(self, proc_or_pid: Any) -> None:
        self.unregister_proc(proc_or_pid)

    def pids(self) -> set[int]:
        return set(self._pids)

    def __contains__(self, pid: object) -> bool:
        return pid in self._pids

    def __iter__(self):  # type: ignore[no-untyped-def]
        return iter(list(self._pids))

    def __len__(self) -> int:
        return len(self._pids)


class ChildTrackerMixin:
    """Mixin for controllers that spawn short-lived asyncio children under a shared tracker."""

    child_tracker: Any = None
    _inflight_child_pids: set[int]

    def _tracker_call(self, verb: str, proc: Any, pid: int | None) -> None:
        tracker = getattr(self, "child_tracker", None)
        if tracker is None:
            return
        names = (
            ("register_proc", "register", "track")
            if verb == "register"
            else ("unregister_proc", "unregister", "untrack")
        )
        for name in names:
            fn = getattr(tracker, name, None)
            if callable(fn):
                fn(proc)
                return
        try:
            if verb == "register" and pid is not None:
                tracker.add(pid)
            elif verb == "unregister" and pid is not None:
                tracker.discard(pid)
        except Exception:
            pass

    def _track_child_proc(self, proc: Any) -> None:
        pid = getattr(proc, "pid", None)
        try:
            pid_int = int(pid) if pid is not None else None
        except (TypeError, ValueError):
            pid_int = None
        if pid_int is not None:
            inflight = getattr(self, "_inflight_child_pids", None)
            if not isinstance(inflight, set):
                inflight = set()
                self._inflight_child_pids = inflight
            inflight.add(pid_int)
        self._tracker_call("register", proc, pid_int)

    def _untrack_child_proc(self, proc: Any) -> None:
        pid = getattr(proc, "pid", None)
        try:
            pid_int = int(pid) if pid is not None else None
        except (TypeError, ValueError):
            pid_int = None
        if pid_int is not None:
            inflight = getattr(self, "_inflight_child_pids", None)
            if isinstance(inflight, set):
                inflight.discard(pid_int)
        self._tracker_call("unregister", proc, pid_int)

    def tracked_child_pids(self) -> set[int]:
        """PIDs of this controller's in-flight one-shot children (reaper guard)."""
        tracked = set(getattr(self, "_inflight_child_pids", set()) or set())
        tracker = getattr(self, "child_tracker", None)
        pids_fn = getattr(tracker, "pids", None)
        if callable(pids_fn):
            try:
                tracked |= {int(v) for v in pids_fn()}
            except Exception:
                pass
        elif isinstance(tracker, (set, frozenset, list, tuple)):
            try:
                tracked |= {int(v) for v in tracker}
            except (TypeError, ValueError):
                pass
        return tracked


async def await_proc_wait(proc: Any, timeout: float = 0.5) -> None:
    """Await `proc.wait()` (tolerating sync/async test doubles), bounded."""
    try:
        res = proc.wait()
    except Exception:
        return
    if inspect.isawaitable(res):
        try:
            await asyncio.wait_for(res, timeout=timeout)
        except Exception:
            pass


async def proc_kill(proc: Any) -> None:
    """Send SIGKILL via `proc.kill()`, tolerating sync/async test doubles."""
    try:
        res = proc.kill()
    except Exception:
        return
    if inspect.isawaitable(res):
        try:
            await res
        except Exception:
            pass


async def reap_after_cancel(proc: Any, timeout: float = 0.5) -> None:
    """Unconditionally kill and bounded-wait a subprocess on cancellation/error."""
    if proc is None:
        return
    await proc_kill(proc)
    await await_proc_wait(proc, timeout=timeout)


def is_pid_alive(pid: int) -> bool:
    """Return True if `pid` is a live (non-zombie) process."""
    if pid <= 0:
        return False
    proc_path = Path(f"/proc/{pid}")
    if Path("/proc").is_dir():
        if not proc_path.exists():
            return False
        try:
            stat_text = (proc_path / "stat").read_text(encoding="utf-8", errors="ignore")
            rparen = stat_text.rfind(")")
            if rparen != -1:
                state_char = stat_text[rparen + 2 : rparen + 3]
                if state_char == "Z":
                    return False
        except OSError:
            pass
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def parse_singleton_lock(lock_path: Path | str) -> tuple[str, int | None]:
    """Inspect Chrome `SingletonLock` symlink target (`hostname-pid`)."""
    p = Path(lock_path)
    if not os.path.lexists(p):
        return "", None
    try:
        target = os.readlink(p)
    except OSError:
        return "", None
    host, sep, pid_str = target.rpartition("-")
    if not sep:
        return target, None
    try:
        return host, int(pid_str)
    except ValueError:
        return target, None


def list_profile_processes(profile_dir: Path | str) -> list[dict[str, Any]]:
    """Find running processes strictly targeting `--user-data-dir=<profile_dir>`."""
    pdir = Path(profile_dir)
    resolved = str(pdir.resolve())
    raw_path = str(pdir)
    candidates = {resolved, raw_path}
    pattern = re.compile(
        r"--user-data-dir=(?:[\"']?)("
        + "|".join(re.escape(p) for p in candidates)
        + r")(?:[\"']?)(?:\s|$|\x00)"
    )
    my_pid = os.getpid()
    found: list[dict[str, Any]] = []

    if Path("/proc").is_dir():
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            if pid == my_pid:
                continue
            try:
                cmdline_bytes = (entry / "cmdline").read_bytes()
                if not cmdline_bytes:
                    continue
                tokens = [t.decode("utf-8", errors="replace") for t in cmdline_bytes.split(b"\x00") if t]
                cmdline = " ".join(tokens)
                if not pattern.search(cmdline):
                    continue
                if not is_pid_alive(pid):
                    continue
                try:
                    pgid = os.getpgid(pid)
                except OSError:
                    pgid = pid
                found.append({"pid": pid, "pgid": pgid, "cmdline": cmdline.strip(), "argv": tokens})
            except OSError:
                continue
        return found

    try:
        out = subprocess.check_output(
            ["ps", "-eo", "pid=,pgid=,args="],
            stderr=subprocess.DEVNULL,
            text=True,
        )
        for line in out.splitlines():
            m = re.match(r"^\s*(\d+)\s+(\d+)\s+(.*)$", line)
            if not m:
                continue
            pid, pgid, args = int(m.group(1)), int(m.group(2)), m.group(3)
            if pid != my_pid and pattern.search(args):
                found.append({"pid": pid, "pgid": pgid, "cmdline": args, "argv": args.split()})
    except Exception:
        pass
    return found


def clear_stale_singleton_files(profile_dir: Path | str) -> dict[str, Any]:
    """Remove `SingletonLock/Cookie/Socket` ONLY when owning Chrome processes are dead."""
    pdir = Path(profile_dir)
    pdir.mkdir(parents=True, exist_ok=True)
    live = list_profile_processes(pdir)
    if live:
        return {
            "cleared": False,
            "reason": "processes_still_running",
            "pids": [p["pid"] for p in live],
        }

    _host, lock_pid = parse_singleton_lock(pdir / "SingletonLock")
    if lock_pid is not None and is_pid_alive(lock_pid):
        try:
            comm = Path(f"/proc/{lock_pid}/comm").read_text(encoding="utf-8").strip().lower()
            if "chrom" in comm:
                return {
                    "cleared": False,
                    "reason": "singleton_lock_pid_alive",
                    "pids": [lock_pid],
                }
        except Exception:
            pass

    removed: list[str] = []
    for name in SINGLETON_FILES:
        fpath = pdir / name
        if os.path.lexists(fpath):
            try:
                fpath.unlink()
                removed.append(name)
            except OSError:
                pass
    return {"cleared": True, "removed": removed}
