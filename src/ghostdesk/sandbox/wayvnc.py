"""On-demand VNC server lifecycle manager (X11 + Wayland) with idle auto-termination.

Backend selection:
- ``GHOSTDESK_BACKEND=x11`` / ``host_x11``: manages ``x11vnc`` (fallback
  ``x0vncserver``) against ``DISPLAY`` + optional ``XAUTHORITY`` on
  ``GHOSTDESK_VNC_HOST:GHOSTDESK_VNC_PORT``.
- Wayland (default Sway sandbox or ``host_wayland``): manages ``wayvnc``
  against ``WAYLAND_DISPLAY`` + ``XDG_RUNTIME_DIR``.
- Either backend can use a custom ``GHOSTDESK_VNC_COMMAND`` (optionally with
  ``{host}``/``{port}``/``{display}``/``{wayland_display}`` placeholders).
- ``GHOSTDESK_VNC_BACKEND`` (``""``/``auto``/``x11vnc``/``x0vncserver``/
  ``wayvnc``/``custom``) overrides auto-detection.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import shlex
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

_X11_BACKENDS = frozenset({"x11", "host_x11"})
_SHELL_META_CHARS = frozenset("|&;<>()$`\n")


class WayvncManager:
    """On-demand VNC server lifecycle manager with idle auto-termination."""

    def __init__(
        self,
        sway: SwayController,
        host: str | None = None,
        port: int | None = None,
        idle_sec: float | None = None,
        *,
        backend: str | None = None,
        display: str | None = None,
        wayland_display: str | None = None,
        runtime_dir: str | None = None,
        xauthority: str | None = None,
        vnc_backend: str | None = None,
        vnc_command: str | None = None,
    ) -> None:
        self.sway = sway
        self.desktop_backend = (
            str(
                backend
                if backend is not None
                else os.environ.get("GHOSTDESK_BACKEND", "")
            ).strip().lower()
            or "wayland"
        )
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
        self.display = str(
            display if display is not None else os.environ.get("DISPLAY", "")
        ).strip()
        self._wayland_display_override = wayland_display
        self.runtime_dir = str(
            runtime_dir
            if runtime_dir is not None
            else os.environ.get("XDG_RUNTIME_DIR", "") or f"/run/user/{os.getuid()}"
        ).strip()
        self.xauthority = str(
            xauthority if xauthority is not None else os.environ.get("XAUTHORITY", "")
        ).strip()
        self.vnc_backend = str(
            vnc_backend
            if vnc_backend is not None
            else os.environ.get("GHOSTDESK_VNC_BACKEND", "")
        ).strip().lower()
        self.vnc_command = str(
            vnc_command
            if vnc_command is not None
            else os.environ.get("GHOSTDESK_VNC_COMMAND", "")
        ).strip()
        self.last_error = ""
        self.active_kind = ""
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

    def _is_x11(self) -> bool:
        return self.desktop_backend in _X11_BACKENDS

    def _resolve_wayland_display(self) -> str:
        if self._wayland_display_override:
            return str(self._wayland_display_override).strip()
        resolver = getattr(self.sway, "resolve_wayland_display", None)
        wdisp = ""
        if callable(resolver):
            try:
                wdisp = str(resolver() or "").strip()
            except Exception:
                wdisp = ""
        if not wdisp:
            wdisp = os.environ.get("WAYLAND_DISPLAY", "").strip()
        return wdisp

    def _select_backend(self) -> tuple[str, str | None, str | None]:
        """Resolve the concrete VNC implementation -> (kind, binary, error)."""
        req = self.vnc_backend
        is_x11 = self._is_x11()
        if req == "custom":
            if not self.vnc_command:
                return (
                    "custom",
                    None,
                    "GHOSTDESK_VNC_BACKEND=custom requires GHOSTDESK_VNC_COMMAND to be set",
                )
            return "custom", None, None
        if req in ("x11vnc", "x0vncserver"):
            if not is_x11:
                return (
                    req,
                    None,
                    f"VNC backend {req!r} requires GHOSTDESK_BACKEND=x11 "
                    f"(current backend={self.desktop_backend!r})",
                )
            binary = shutil.which(req)
            if not binary:
                return req, None, f"{req} binary not found on PATH"
            return req, binary, None
        if req == "wayvnc":
            if is_x11:
                return (
                    "wayvnc",
                    None,
                    "VNC backend 'wayvnc' requires a Wayland desktop, "
                    f"not GHOSTDESK_BACKEND={self.desktop_backend!r}",
                )
            binary = shutil.which("wayvnc")
            if not binary:
                return "wayvnc", None, "wayvnc binary not found on PATH"
            return "wayvnc", binary, None
        if req not in ("", "auto"):
            return (
                req,
                None,
                f"Unknown GHOSTDESK_VNC_BACKEND={req!r}; expected one of "
                "auto, x11vnc, x0vncserver, wayvnc, custom",
            )

        # Auto-detect.
        if self.vnc_command:
            return "custom", None, None
        if is_x11:
            x11vnc = shutil.which("x11vnc")
            if x11vnc:
                return "x11vnc", x11vnc, None
            x0vnc = shutil.which("x0vncserver")
            if x0vnc:
                return "x0vncserver", x0vnc, None
            return (
                "x11vnc",
                None,
                "No X11 VNC server available: install x11vnc (or x0vncserver) "
                "or set GHOSTDESK_VNC_COMMAND",
            )
        wayvnc = shutil.which("wayvnc")
        if wayvnc:
            return "wayvnc", wayvnc, None
        return (
            "wayvnc",
            None,
            "wayvnc binary not found on PATH; install wayvnc or set GHOSTDESK_VNC_COMMAND",
        )

    def _custom_argv(self, display: str, wayland_display: str) -> list[str]:
        values = {
            "host": self.host,
            "port": str(self.port),
            "display": display,
            "wayland_display": wayland_display,
            "runtime_dir": self.runtime_dir,
            "xauthority": self.xauthority,
        }
        rendered = self.vnc_command
        if "{" in rendered:
            try:
                rendered = rendered.format(**values)
            except (KeyError, IndexError, ValueError):
                pass
        if any(ch in rendered for ch in _SHELL_META_CHARS):
            return ["/bin/sh", "-c", rendered]
        try:
            argv = shlex.split(rendered)
        except ValueError:
            return ["/bin/sh", "-c", rendered]
        return argv or ["/bin/sh", "-c", rendered]

    def _build_launch(self, kind: str, binary: str | None) -> tuple[list[str], dict[str, str], str]:
        """Build `(argv, env, log_name)` for the selected backend or return an error via last_error."""
        env = dict(os.environ)
        if self.runtime_dir:
            env["XDG_RUNTIME_DIR"] = self.runtime_dir
        env["GHOSTDESK_VNC_HOST"] = self.host
        env["GHOSTDESK_VNC_PORT"] = str(self.port)
        env["VNC_HOST"] = self.host
        env["VNC_PORT"] = str(self.port)
        display = self.display
        wayland_display = self._resolve_wayland_display()

        if kind == "x11vnc":
            assert binary is not None
            if not display:
                self.last_error = (
                    "X11 VNC requires DISPLAY to be set (GHOSTDESK_BACKEND="
                    f"{self.desktop_backend})"
                )
                return [], env, kind
            env["DISPLAY"] = display
            if self.xauthority:
                env["XAUTHORITY"] = self.xauthority
            argv = [
                binary,
                "-display",
                display,
                "-rfbport",
                str(self.port),
                "-listen",
                self.host,
                "-forever",
                "-shared",
                "-nopw",
            ]
            if self.xauthority:
                argv.extend(["-auth", self.xauthority])
            return argv, env, "x11vnc"

        if kind == "x0vncserver":
            assert binary is not None
            if not display:
                self.last_error = (
                    "x0vncserver requires DISPLAY to be set (GHOSTDESK_BACKEND="
                    f"{self.desktop_backend})"
                )
                return [], env, kind
            env["DISPLAY"] = display
            if self.xauthority:
                env["XAUTHORITY"] = self.xauthority
            argv = [
                binary,
                f"-display={display}",
                f"-rfbport={self.port}",
                "-SecurityTypes=None",
                "-AlwaysShared",
            ]
            if self.host in ("127.0.0.1", "localhost", "::1"):
                argv.append("-localhost")
            return argv, env, "x0vncserver"

        if kind == "wayvnc":
            assert binary is not None
            if not wayland_display:
                self.last_error = (
                    "wayvnc requires WAYLAND_DISPLAY to be resolved "
                    f"(backend={self.desktop_backend})"
                )
                return [], env, kind
            env["WAYLAND_DISPLAY"] = wayland_display
            # Do not pass `--socket=` (added in wayvnc 0.7; rejected by Debian 12 wayvnc 0.5)
            argv = [binary, self.host, str(self.port)]
            return argv, env, "wayvnc"

        # Custom command (`GHOSTDESK_VNC_COMMAND`).
        if not self.vnc_command:
            self.last_error = "GHOSTDESK_VNC_COMMAND is empty"
            return [], env, "vnc-custom"
        if display:
            env["DISPLAY"] = display
        if wayland_display:
            env["WAYLAND_DISPLAY"] = wayland_display
        if self.xauthority:
            env["XAUTHORITY"] = self.xauthority
        return self._custom_argv(display, wayland_display), env, "vnc-custom"

    def _register_client(self, client_id: str | None) -> None:
        if client_id:
            self._clients.add(str(client_id))
        else:
            self._anon_count += 1

    def _unregister_client(self, client_id: str | None) -> None:
        if client_id and client_id in self._clients:
            self._clients.discard(client_id)
        elif self._anon_count > 0:
            self._anon_count -= 1
        elif self._clients:
            self._clients.pop()

    def _status_payload(
        self,
        *,
        ok: bool,
        started: bool,
        error: str = "",
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": ok,
            "host": self.host,
            "port": self.port,
            "running": self.is_running,
            "started": started,
            "active_clients": self.active_viewer_count,
            "log_path": self.log_path,
            "backend": self.desktop_backend,
            "vnc_backend": self.active_kind or self.vnc_backend or "auto",
        }
        if error:
            payload["error"] = error
            payload["detail"] = error
        return payload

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

            started_now = False
            if not self.is_running:
                self.last_error = ""
                kind, binary, err = self._select_backend()
                self.active_kind = kind if not err else ""
                if err:
                    self.last_error = err
                    logger.warning(
                        "VNC server unavailable for backend=%s: %s",
                        self.desktop_backend,
                        err,
                    )
                    return self._status_payload(ok=False, started=False, error=err)

                argv, env, log_name = self._build_launch(kind, binary)
                if self.last_error or not argv:
                    err = self.last_error or f"{kind} launch command could not be built"
                    self.last_error = err
                    logger.warning(
                        "VNC server unavailable for backend=%s: %s",
                        self.desktop_backend,
                        err,
                    )
                    return self._status_payload(ok=False, started=False, error=err)

                self._register_client(client_id)
                log_fp, log_path = open_subprocess_log(log_name)
                self.log_path = str(log_path) if log_path else None
                try:
                    self._proc = await asyncio.create_subprocess_exec(
                        *argv,
                        stdout=log_fp,
                        stderr=log_fp,
                        env=env,
                    )
                except Exception as exc:
                    self._unregister_client(client_id)
                    err = f"failed to launch {log_name}: {exc}"
                    self.last_error = err
                    logger.warning("Failed to launch VNC server %s: %s", log_name, exc)
                    return self._status_payload(ok=False, started=False, error=err)
                finally:
                    close_subprocess_log(log_fp)
                started_now = True
                await self._wait_tcp_ready(timeout=3.0)
                if not self.is_running:
                    rc = self._proc.returncode if self._proc is not None else None
                    tail = tail_subprocess_log(log_name, max_bytes=1024)
                    err = f"{log_name} failed to stay up (rc={rc})"
                    self.last_error = err
                    self._unregister_client(client_id)
                    logger.warning(
                        "%s failed to stay up (rc=%s, log=%s): %s",
                        log_name,
                        rc,
                        self.log_path,
                        tail or "<empty>",
                    )
                    return self._status_payload(ok=False, started=False, error=err)
            else:
                self._register_client(client_id)

            return self._status_payload(ok=self.is_running, started=started_now)

    async def release(self, client_id: str | None = None) -> dict[str, Any]:
        async with self._lock:
            self._unregister_client(client_id)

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
