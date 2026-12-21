"""Managed terminal execution and bounded background job lifecycle for GhostDeskDaemon."""

from __future__ import annotations

import asyncio
import collections
import logging
import os
import shutil
import signal
import time
import uuid
from pathlib import Path
from typing import Any

from fastapi import HTTPException

from ghostdesk.sandbox.daemon_helpers import (
    MAX_FOREGROUND_TERMINAL_TIMEOUT_MS,
    TERMINAL_KILL_GRACE_S,
)
from ghostdesk.text_sanitize import resolve_confined_workspace_path

logger = logging.getLogger(__name__)


def host_native_enabled() -> bool:
    """Whether this daemon runs directly on a real host (desktop10) instead of a container.

    Host-native mode lifts the `/workspace` cwd confinement of `terminal_exec`
    because the daemon is no longer the sandbox boundary: it is the same
    machine and user the shell already belongs to.
    """
    return os.environ.get("GHOSTDESK_HOST_NATIVE", "").strip() == "1"


class TerminalManager:
    """Confined shell/argv execution with bounded foreground reap & background job tracking."""

    def __init__(self, daemon: Any) -> None:
        self.daemon = daemon
        self._bg_tasks: set[asyncio.Task[Any]] = set()

    def _track_task(self, coro: Any) -> asyncio.Task[Any]:
        task = asyncio.create_task(coro)
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)
        return task

    def _untrack_external_proc(self, proc: Any) -> None:
        fn = getattr(self.daemon, "_untrack_external_proc", None)
        if callable(fn):
            fn(proc)

    def _track_external_proc(self, proc: Any) -> None:
        fn = getattr(self.daemon, "_track_external_proc", None)
        if callable(fn):
            fn(proc)

    def complete_bg_job(self, job_id: str, proc: Any = None) -> None:
        """Move a finished background job out of the in-flight registry."""
        running = getattr(self.daemon, "_bg_jobs", None)
        if not isinstance(running, dict):
            return
        job = running.get(job_id)
        if job is None:
            return
        if proc is not None and isinstance(job, dict) and job.get("proc") is not proc:
            return
        running.pop(job_id, None)
        self._untrack_external_proc(
            proc if proc is not None else (job.get("proc") if isinstance(job, dict) else None)
        )
        done = getattr(self.daemon, "_bg_jobs_done", None)
        if not isinstance(done, collections.OrderedDict):
            done = collections.OrderedDict()
            self.daemon._bg_jobs_done = done
        done[job_id] = job
        done.move_to_end(job_id)
        cap = int(getattr(self.daemon, "_BG_JOBS_DONE_MAX", 50))
        while len(done) > cap:
            done.popitem(last=False)

    async def watch_bg_job(self, job_id: str, proc: Any) -> None:
        """Await a background proc's exit, then retire it to the bounded done store."""
        try:
            await proc.wait()
        except Exception:  # pragma: no cover - defensive (cancelled watcher)
            pass
        self.complete_bg_job(job_id, proc)

    def kill_grace_seconds(self, body: dict[str, Any] | None = None) -> float:
        """Bounded reap grace for killed terminal children (clamped to [0.01, 5.0]s)."""
        raw: Any = None
        if isinstance(body, dict):
            raw = body.get("kill_grace_s", body.get("terminal_kill_grace_s"))
        if raw is None:
            raw = getattr(self.daemon, "_terminal_kill_grace_s", None)
        if raw is None:
            raw = getattr(self.daemon, "_TERMINAL_KILL_GRACE_S", TERMINAL_KILL_GRACE_S)
        try:
            value = float(raw)
        except (TypeError, ValueError):
            value = float(TERMINAL_KILL_GRACE_S)
        return max(0.01, min(5.0, value))

    @staticmethod
    def signal_process_group(proc: Any, sig: int) -> None:
        """SIGKILL/SIGTERM a terminal child's whole process group (best-effort)."""
        pid = getattr(proc, "pid", None)
        if pid is not None:
            try:
                os.killpg(int(pid), sig)
                return
            except (OSError, TypeError, ValueError):
                pass
            try:
                os.kill(int(pid), sig)
            except (OSError, TypeError, ValueError):
                pass
        if sig == signal.SIGKILL:
            try:
                res = proc.kill()
            except Exception:
                res = None
            if asyncio.iscoroutine(res):
                res.close()
        elif sig == signal.SIGTERM:
            terminate = getattr(proc, "terminate", None)
            if callable(terminate):
                try:
                    res = terminate()
                except Exception:
                    res = None
                if asyncio.iscoroutine(res):
                    res.close()

    @staticmethod
    async def await_proc_bounded(awaitable_or_none: Any, timeout: float) -> bool:
        """Await a proc wait/communicate result boundedly; True iff it finished."""
        if awaitable_or_none is None:
            return True
        if not asyncio.iscoroutine(awaitable_or_none) and not hasattr(awaitable_or_none, "__await__"):
            return True
        try:
            await asyncio.wait_for(awaitable_or_none, timeout=timeout)
            return True
        except Exception:
            return False

    async def reap_killed_terminal_proc(
        self, proc: Any, grace_s: float | None = None
    ) -> tuple[bytes, bytes]:
        """SIGKILL the process group and collect pipes within a bounded grace."""
        grace = (
            self.kill_grace_seconds()
            if grace_s is None
            else max(0.01, min(5.0, float(grace_s)))
        )
        self.signal_process_group(proc, signal.SIGKILL)
        for _stage in range(2):
            try:
                res = proc.communicate()
                if asyncio.iscoroutine(res) or hasattr(res, "__await__"):
                    out_b, err_b = await asyncio.wait_for(res, timeout=grace)
                else:
                    out_b, err_b = res
                return (bytes(out_b or b""), bytes(err_b or b""))
            except Exception:
                self.signal_process_group(proc, signal.SIGKILL)
                continue
        try:
            await self.await_proc_bounded(proc.wait(), grace)
        except Exception:
            pass
        return (b"", b"")

    async def _wait_bg_proc_bounded(self, proc: Any, timeout: float) -> bool:
        if proc is None or getattr(proc, "returncode", None) is not None:
            return True
        try:
            res = proc.wait()
        except Exception:
            return getattr(proc, "returncode", None) is not None
        finished = await self.await_proc_bounded(res, timeout)
        if not finished and asyncio.iscoroutine(res):
            try:
                await self.await_proc_bounded(proc.wait(), timeout)
            except Exception:
                pass
        return getattr(proc, "returncode", None) is not None

    async def _terminate_one_bg_job(self, job_id: str, job: Any, grace: float) -> None:
        running = getattr(self.daemon, "_bg_jobs", None)
        proc = job.get("proc") if isinstance(job, dict) else None
        if proc is not None and getattr(proc, "returncode", None) is None:
            self.signal_process_group(proc, signal.SIGTERM)
            await self._wait_bg_proc_bounded(proc, grace)
            if getattr(proc, "returncode", None) is None:
                self.signal_process_group(proc, signal.SIGKILL)
                await self._wait_bg_proc_bounded(proc, grace)
        if isinstance(running, dict) and job_id in running:
            self.complete_bg_job(job_id, proc)
        else:
            self._untrack_external_proc(proc)

    async def terminate_bg_jobs(self) -> None:
        """Terminate all in-flight background jobs concurrently and retire them."""
        running = getattr(self.daemon, "_bg_jobs", None)
        if not isinstance(running, dict) or not running:
            return
        grace = self.kill_grace_seconds()
        await asyncio.gather(
            *[self._terminate_one_bg_job(jid, job, grace) for jid, job in list(running.items())],
            return_exceptions=True,
        )

    def _resolve_confined_cwd(self, raw_cwd: str, ws_root: Path) -> Path:
        if raw_cwd == "/workspace":
            return ws_root
        if raw_cwd.startswith("/workspace/"):
            rel = raw_cwd[len("/workspace/") :]
            try:
                return resolve_confined_workspace_path(ws_root, rel, box="workspace", allow_subdirs=True)
            except ValueError as exc:
                raise HTTPException(status_code=403, detail="terminal_exec cwd must reside inside /workspace") from exc
        cwd_path = (ws_root / raw_cwd).resolve() if not os.path.isabs(raw_cwd) else Path(raw_cwd).resolve()
        if cwd_path != ws_root and not str(cwd_path).startswith(str(ws_root) + os.sep):
            raise HTTPException(status_code=403, detail="terminal_exec cwd must reside inside /workspace")
        return cwd_path

    def _resolve_host_native_cwd(self, raw_cwd: Any, ws_root: Path) -> Path:
        """Resolve a `terminal_exec` cwd on the real host filesystem (host-native mode).

        Any existing directory is allowed (the host is not a sandbox boundary);
        a relative path resolves against the workspace, and an omitted `cwd`
        defaults to the workspace directory (falling back to `$HOME`).
        """
        text = str(raw_cwd).strip() if raw_cwd is not None else ""
        if not text:
            return ws_root if ws_root.is_dir() else Path.home().resolve()

        candidate = Path(os.path.expanduser(text))
        if not candidate.is_absolute():
            candidate = ws_root / candidate
        resolved = candidate.resolve()
        if not resolved.exists():
            raise HTTPException(
                status_code=400,
                detail=f"terminal_exec cwd does not exist on this host: {resolved}",
            )
        if not resolved.is_dir():
            raise HTTPException(
                status_code=400,
                detail=f"terminal_exec cwd is not a directory: {resolved}",
            )
        return resolved

    async def terminal_exec(self, body: dict[str, Any]) -> dict[str, Any]:
        """Run a sync or background shell/argv command confined within `daemon.workspace_dir`."""
        job_id = str(body.get("job_id") or "").strip()
        if job_id and not body.get("command") and not body.get("argv"):
            running = getattr(self.daemon, "_bg_jobs", None)
            job = running.get(job_id) if isinstance(running, dict) else None
            if not job:
                done = getattr(self.daemon, "_bg_jobs_done", None)
                job = done.get(job_id) if isinstance(done, dict) else None
            if not job:
                raise HTTPException(status_code=404, detail=f"Unknown background job_id {job_id!r}")
            proc: asyncio.subprocess.Process = job["proc"]
            return {
                "ok": True,
                "job_id": job_id,
                "running": proc.returncode is None,
                "returncode": proc.returncode,
                "stdout": "".join(job["stdout"])[-16384:],
                "stderr": "".join(job["stderr"])[-16384:],
            }

        ws_root = self.daemon.workspace_dir.resolve()
        if host_native_enabled():
            cwd_path = self._resolve_host_native_cwd(body.get("cwd"), ws_root)
        else:
            raw_cwd = str(body.get("cwd") or str(ws_root))
            cwd_path = self._resolve_confined_cwd(raw_cwd, ws_root)
            cwd_path.mkdir(parents=True, exist_ok=True)

        argv = body.get("argv")
        command = body.get("command")
        if argv and isinstance(argv, list):
            cmd_list = [str(x) for x in argv]
        elif command:
            cmd_str = str(command)
            cmd_list = (
                ["/bin/bash", "--noprofile", "--norc", "-c", cmd_str]
                if shutil.which("bash")
                else ["/bin/sh", "-c", cmd_str]
            )
        else:
            raise HTTPException(status_code=400, detail="Either command or argv is required")

        timeout_ms = max(100, min(int(body.get("timeout_ms") or 60000), 600000))
        background = bool(body.get("background", False))
        if not background and timeout_ms > MAX_FOREGROUND_TERMINAL_TIMEOUT_MS:
            raise HTTPException(
                status_code=400,
                detail={
                    "error_code": "foreground_terminal_timeout_too_long",
                    "error": (
                        f"Foreground terminal_exec holds serial_lock for the whole command; "
                        f"timeout_ms={timeout_ms} exceeds the {MAX_FOREGROUND_TERMINAL_TIMEOUT_MS}ms "
                        f"foreground limit and would starve other serialised actions. "
                        f"Retry with background=true for long-running commands and poll job_id."
                    ),
                    "timeout_ms": timeout_ms,
                    "max_foreground_timeout_ms": MAX_FOREGROUND_TERMINAL_TIMEOUT_MS,
                    "hint": "set background=true and poll with job_id",
                },
            )

        # Child shells must never inherit the sandbox daemon bearer secret (or
        # shell startup hooks): arbitrary bash run via terminal_exec could
        # otherwise call the daemon directly and bypass the host gateway and
        # SafetyReviewer entirely.
        exec_env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("BASH_ENV", "ENV", "GHOSTDESK_DAEMON_TOKEN")
        }
        exec_env["WORKSPACE"] = str(ws_root)
        proc = await asyncio.create_subprocess_exec(
            *cmd_list,
            cwd=str(cwd_path),
            env=exec_env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
        self._track_external_proc(proc)

        if background:
            jid = job_id or f"job_{uuid.uuid4().hex[:8]}"
            out_chunks: collections.deque[str] = collections.deque(maxlen=128)
            err_chunks: collections.deque[str] = collections.deque(maxlen=128)
            self.daemon._bg_jobs[jid] = {"proc": proc, "stdout": out_chunks, "stderr": err_chunks}

            async def _drain(
                stream: asyncio.StreamReader | None, sink: collections.deque[str]
            ) -> None:
                if stream is None:
                    return
                while True:
                    chunk = await stream.read(4096)
                    if not chunk:
                        break
                    sink.append(chunk.decode("utf-8", errors="replace"))

            self._track_task(_drain(proc.stdout, out_chunks))
            self._track_task(_drain(proc.stderr, err_chunks))
            self._track_task(self.watch_bg_job(jid, proc))
            return {"ok": True, "background": True, "job_id": jid, "pid": proc.pid}

        t0 = time.perf_counter()
        timed_out = False
        kill_grace_s = self.kill_grace_seconds(body)
        try:
            try:
                out_b, err_b = await asyncio.wait_for(
                    proc.communicate(), timeout=timeout_ms / 1000.0
                )
            except asyncio.TimeoutError:
                timed_out = True
                out_b, err_b = await self.reap_killed_terminal_proc(proc, kill_grace_s)
            except asyncio.CancelledError:
                await asyncio.shield(self.reap_killed_terminal_proc(proc, kill_grace_s))
                raise
        finally:
            self._untrack_external_proc(proc)

        return {
            "ok": not timed_out and (proc.returncode == 0),
            "returncode": proc.returncode,
            "timed_out": timed_out,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            "stdout": out_b.decode("utf-8", errors="replace")[-32768:],
            "stderr": err_b.decode("utf-8", errors="replace")[-32768:],
        }
