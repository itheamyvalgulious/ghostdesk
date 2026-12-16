"""On-demand `wayvnc 127.0.0.1 <port>` lifecycle manager with idle auto-termination."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import shutil
import time
from typing import Any

from ghostdesk.sandbox.desktop.sway import SwayController
from ghostdesk.sandbox.subproc_log import (
    close_subprocess_log,
    open_subprocess_log,
    tail_subprocess_log,
)

logger = logging.getLogger(__name__)


class WayvncManager:
    """On-demand `wayvnc 127.0.0.1 <port>` lifecycle manager with idle auto-termination."""

    def __init__(
        self,
        sway: SwayController,
        host: str | None = None,
        port: int | None = None,
        idle_sec: float | None = None,
    ) -> None:
        self.sway = sway
        self.host = (
            host
            or os.environ.get("GHOSTDESK_WAYVNC_HOST")
            or os.environ.get("GHOSTDESK_VNC_HOST")
            or "127.0.0.1"
        )
        self.port = int(
            port
            or os.environ.get("GHOSTDESK_WAYVNC_PORT")
            or os.environ.get("GHOSTDESK_VNC_PORT")
            or "5900"
        )
        self.idle_sec = float(
            idle_sec
            if idle_sec is not None
            else os.environ.get("GHOSTDESK_WAYVNC_IDLE_SEC", "60")
        )
        self._proc: asyncio.subprocess.Process | None = None
        self._clients: set[str] = set()
        self._anon_count: int = 0
        self._idle_task: asyncio.Task[None] | None = None
        self._lock = asyncio.Lock()
        self.log_path: str | None = None

    @property
    def is_running(self) -> bool:
        return self._proc is not None and self._proc.returncode is None

    @property
    def active_viewer_count(self) -> int:
        return len(self._clients) + self._anon_count

    async def _wait_tcp_ready(self, timeout: float = 3.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(self.host, self.port),
                    timeout=0.35,
                )
                writer.close()
                with contextlib.suppress(Exception):
                    await writer.wait_closed()
                _ = reader
                return True
            except Exception:
                if self._proc is not None and self._proc.returncode is not None:
                    return False
                await asyncio.sleep(0.08)
        return self.is_running

    async def acquire(self, client_id: str | None = None) -> dict[str, Any]:
        async with self._lock:
            if self._idle_task is not None:
                self._idle_task.cancel()
                self._idle_task = None

            if client_id:
                self._clients.add(str(client_id))
            else:
                self._anon_count += 1

            started_now = False
            if not self.is_running:
                wayvnc_bin = shutil.which("wayvnc")
                if wayvnc_bin and self.sway.resolve_wayland_display():
                    env = dict(os.environ)
                    wdisp = self.sway.resolve_wayland_display()
                    if wdisp:
                        env["WAYLAND_DISPLAY"] = wdisp
                    env.setdefault("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")

                    # Do not pass `--socket=` (added in wayvnc 0.7; rejected by Debian 12 wayvnc 0.5)
                    log_fp, log_path = open_subprocess_log("wayvnc")
                    self.log_path = str(log_path) if log_path else None
                    try:
                        self._proc = await asyncio.create_subprocess_exec(
                            wayvnc_bin,
                            self.host,
                            str(self.port),
                            stdout=log_fp,
                            stderr=log_fp,
                            env=env,
                        )
                    finally:
                        close_subprocess_log(log_fp)
                    started_now = True
                    await self._wait_tcp_ready(timeout=3.0)
                    if not self.is_running:
                        rc = self._proc.returncode if self._proc is not None else None
                        tail = tail_subprocess_log("wayvnc", max_bytes=1024)
                        logger.warning(
                            "wayvnc failed to stay up (rc=%s, log=%s): %s",
                            rc,
                            self.log_path,
                            tail or "<empty>",
                        )

            return {
                "ok": self.is_running,
                "host": self.host,
                "port": self.port,
                "running": self.is_running,
                "started": started_now,
                "active_clients": self.active_viewer_count,
                "log_path": self.log_path,
            }

    async def release(self, client_id: str | None = None) -> dict[str, Any]:
        async with self._lock:
            if client_id and client_id in self._clients:
                self._clients.discard(client_id)
            elif self._anon_count > 0:
                self._anon_count -= 1
            elif self._clients:
                self._clients.pop()

            if self.active_viewer_count == 0 and self._idle_task is None:
                self._idle_task = asyncio.create_task(self._idle_shutdown_timer())

            return {
                "ok": True,
                "running": self.is_running,
                "active_clients": self.active_viewer_count,
                "idle_shutdown_sec": self.idle_sec if self.active_viewer_count == 0 else None,
            }

    async def _idle_shutdown_timer(self) -> None:
        try:
            await asyncio.sleep(max(0.05, self.idle_sec))
            async with self._lock:
                self._idle_task = None
                if self.active_viewer_count == 0:
                    await self._terminate_locked()
        except asyncio.CancelledError:
            return

    async def _terminate_locked(self) -> None:
        if self._proc is not None and self._proc.returncode is None:
            try:
                self._proc.terminate()
                await asyncio.wait_for(self._proc.wait(), timeout=2.0)
            except Exception:
                with contextlib.suppress(Exception):
                    self._proc.kill()
                    await self._proc.wait()
        self._proc = None

    async def stop_now(self) -> None:
        async with self._lock:
            if self._idle_task is not None:
                self._idle_task.cancel()
                self._idle_task = None
            self._clients.clear()
            self._anon_count = 0
            await self._terminate_locked()
