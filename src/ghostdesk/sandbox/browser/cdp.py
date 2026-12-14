"""Zero-TCP-port native Python asyncio Chrome DevTools Protocol client over `--remote-debugging-pipe`.

STRICT ANTI-DETECTION CONTRACT:
- Communicates exclusively over OS pipe FDs (child FD 3 read, child FD 4 write) using `\0`
  NUL-byte-delimited UTF-8 JSON messages — zero TCP ports opened (`ss -tlnp` shows no 9222).
- NEVER sends `Runtime.enable`, `Debugger.enable`, `Console.enable`, `Log.enable`, or
  `Inspector.enable`! `send()` enforces a hard guard raising `ValueError` if any caller attempts a
  forbidden method, and records all sent method names in `sent_methods_log` for smoke verification.
"""

from __future__ import annotations

import asyncio
import collections
import errno
import inspect
import json
import logging
import os
from collections.abc import Callable
from typing import Any

logger = logging.getLogger(__name__)

FORBIDDEN_CDP_METHODS: frozenset[str] = frozenset(
    {
        "Runtime.enable",
        "Debugger.enable",
        "Console.enable",
        "Log.enable",
        "Inspector.enable",
    }
)


class PipeCDPClient:
    """Async multiplexed CDP client operating over Chrome `--remote-debugging-pipe` FDs."""

    def __init__(self, read_fd: int, write_fd: int, log_capacity: int = 4096) -> None:
        self.read_fd = int(read_fd)
        self.write_fd = int(write_fd)
        self.sent_methods_log: collections.deque[str] = collections.deque(maxlen=log_capacity)

        self._next_id = 1
        self._pending: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self._event_listeners: dict[str, list[Callable[[dict[str, Any], str | None], Any]]] = (
            collections.defaultdict(list)
        )

        # Flat target & session registries
        self.targets: dict[str, dict[str, Any]] = {}
        self.target_to_session: dict[str, str] = {}
        self.session_to_target: dict[str, str] = {}

        self._rx_buf = bytearray()
        self._write_lock = asyncio.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._reader_registered = False
        self._reader_task: asyncio.Task[None] | None = None
        self._closed = False

        # Register built-in target/session lifecycle handlers
        self.on("Target.attachedToTarget", self._on_target_attached)
        self.on("Target.detachedFromTarget", self._on_target_detached)
        self.on("Target.targetCreated", self._on_target_created)
        self.on("Target.targetInfoChanged", self._on_target_changed)
        self.on("Target.targetDestroyed", self._on_target_destroyed)

    @property
    def is_connected(self) -> bool:
        return not self._closed and self.read_fd >= 0 and self.write_fd >= 0

    def on(
        self,
        event_method: str,
        callback: Callable[[dict[str, Any], str | None], Any],
    ) -> None:
        """Subscribe to a CDP event `(params, session_id)`."""
        self._event_listeners[event_method].append(callback)

    async def start(self) -> None:
        """Attach non-blocking pipe reader to the running asyncio event loop."""
        if self._closed:
            raise RuntimeError("PipeCDPClient is already closed")
        self._loop = asyncio.get_running_loop()
        os.set_blocking(self.read_fd, False)
        os.set_blocking(self.write_fd, False)

        try:
            self._loop.add_reader(self.read_fd, self._on_fd_readable)
            self._reader_registered = True
        except (NotImplementedError, PermissionError):
            # Fallback background polling/thread reader if event loop rejects pipe FD
            self._reader_task = asyncio.create_task(self._fallback_read_loop())

    async def _fallback_read_loop(self) -> None:  # pragma: no cover - fallback path
        os.set_blocking(self.read_fd, True)
        while not self._closed and self.read_fd >= 0:
            try:
                chunk = await asyncio.to_thread(os.read, self.read_fd, 65536)
            except OSError:
                break
            if not chunk:
                break
            self._ingest_bytes(chunk)
        self._handle_eof()

    def _on_fd_readable(self) -> None:
        if self._closed or self.read_fd < 0:
            return
        while True:
            try:
                chunk = os.read(self.read_fd, 65536)
            except BlockingIOError:
                break
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    break
                self._handle_eof()
                return
            if not chunk:
                self._handle_eof()
                return
            self._ingest_bytes(chunk)

    def _ingest_bytes(self, chunk: bytes) -> None:
        self._rx_buf.extend(chunk)
        while True:
            nul_idx = self._rx_buf.find(0)
            if nul_idx == -1:
                break
            raw_frame = bytes(self._rx_buf[:nul_idx])
            del self._rx_buf[: nul_idx + 1]
            if not raw_frame:
                continue
            try:
                msg = json.loads(raw_frame.decode("utf-8"))
            except Exception as exc:
                logger.debug("Malformed CDP pipe JSON frame ignored: %s", exc)
                continue
            self._dispatch_message(msg)

    def _dispatch_message(self, msg: dict[str, Any]) -> None:
        msg_id = msg.get("id")
        if isinstance(msg_id, int) and msg_id in self._pending:
            fut = self._pending.pop(msg_id)
            if not fut.done():
                if "error" in msg and msg["error"]:
                    err = msg["error"]
                    err_text = err.get("message") if isinstance(err, dict) else str(err)
                    fut.set_exception(RuntimeError(f"CDP error ({err.get('code', '?')}): {err_text}"))
                else:
                    res = msg.get("result")
                    fut.set_result(res if isinstance(res, dict) else {})
            return

        method = msg.get("method")
        if isinstance(method, str):
            params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
            session_id = msg.get("sessionId")
            for cb in list(self._event_listeners.get(method, ())):
                try:
                    ret = cb(params, session_id)
                    if inspect.isawaitable(ret) and self._loop is not None:
                        self._loop.create_task(ret)
                except Exception as exc:
                    logger.debug("CDP event handler error on %s: %s", method, exc)

    def _handle_eof(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._reader_registered and self._loop is not None and self.read_fd >= 0:
            try:
                self._loop.remove_reader(self.read_fd)
            except Exception:
                pass
            self._reader_registered = False

        for fut in self._pending.values():
            if not fut.done():
                fut.set_exception(ConnectionError("Chrome CDP pipe closed"))
        self._pending.clear()

    async def _write_all(self, data: bytes) -> None:
        """Write complete frame bytes + trailing NUL byte to non-blocking `write_fd`."""
        assert self._loop is not None
        view = memoryview(data)
        offset = 0
        total = len(data)
        while offset < total:
            if self._closed or self.write_fd < 0:
                raise ConnectionError("Chrome CDP pipe closed during write")
            try:
                written = os.write(self.write_fd, view[offset:])
                if written == 0:
                    raise ConnectionError("Chrome CDP pipe write returned 0")
                offset += written
            except BlockingIOError:
                writable = self._loop.create_future()

                def _on_writable(f: asyncio.Future[None] = writable) -> None:
                    if self._loop is not None and self.write_fd >= 0:
                        try:
                            self._loop.remove_writer(self.write_fd)
                        except Exception:
                            pass
                    if not f.done():
                        f.set_result(None)

                self._loop.add_writer(self.write_fd, _on_writable)
                await writable

    async def send(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        session_id: str | None = None,
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        """Send a `\0`-delimited CDP command and await response, strictly blocking `Runtime.enable`."""
        if method in FORBIDDEN_CDP_METHODS:
            raise ValueError(
                f"Anti-detection violation: CDP method {method!r} is strictly forbidden in GhostDesk"
            )
        if not self.is_connected or self._loop is None:
            raise ConnectionError("PipeCDPClient is not connected")

        req_id = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {
            "id": req_id,
            "method": method,
            "params": params or {},
        }
        if session_id:
            payload["sessionId"] = session_id

        frame = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\x00"
        fut: asyncio.Future[dict[str, Any]] = self._loop.create_future()
        self._pending[req_id] = fut
        self.sent_methods_log.append(method)

        try:
            async with self._write_lock:
                await self._write_all(frame)
            return await asyncio.wait_for(fut, timeout=timeout)
        except asyncio.TimeoutError as exc:
            self._pending.pop(req_id, None)
            raise TimeoutError(f"CDP {method} timed out after {timeout:.1f}s") from exc
        except Exception:
            self._pending.pop(req_id, None)
            raise

    async def close(self) -> None:
        self._handle_eof()
        if self._reader_task is not None:
            self._reader_task.cancel()
            try:
                await self._reader_task
            except (asyncio.CancelledError, Exception):
                pass
            self._reader_task = None

        for fd_attr in ("read_fd", "write_fd"):
            fd_val = getattr(self, fd_attr)
            if fd_val >= 0:
                setattr(self, fd_attr, -1)
                try:
                    os.close(fd_val)
                except OSError:
                    pass

    # ------------------------------------------------------------------
    # Target & Session Event Handlers
    # ------------------------------------------------------------------

    def _on_target_attached(self, params: dict[str, Any], _parent_session: str | None) -> None:
        sid = params.get("sessionId")
        tinfo = params.get("targetInfo") or {}
        tid = tinfo.get("targetId")
        if isinstance(sid, str) and isinstance(tid, str):
            self.targets[tid] = tinfo
            self.target_to_session[tid] = sid
            self.session_to_target[sid] = tid

    def _on_target_detached(self, params: dict[str, Any], _parent_session: str | None) -> None:
        sid = params.get("sessionId")
        if isinstance(sid, str):
            tid = self.session_to_target.pop(sid, None)
            if tid and self.target_to_session.get(tid) == sid:
                self.target_to_session.pop(tid, None)

    def _on_target_created(self, params: dict[str, Any], _session: str | None) -> None:
        tinfo = params.get("targetInfo") or {}
        tid = tinfo.get("targetId")
        if isinstance(tid, str):
            self.targets[tid] = tinfo

    def _on_target_changed(self, params: dict[str, Any], _session: str | None) -> None:
        tinfo = params.get("targetInfo") or {}
        tid = tinfo.get("targetId")
        if isinstance(tid, str):
            self.targets[tid] = tinfo

    def _on_target_destroyed(self, params: dict[str, Any], _session: str | None) -> None:
        tid = params.get("targetId")
        if isinstance(tid, str):
            self.targets.pop(tid, None)
            sid = self.target_to_session.pop(tid, None)
            if sid:
                self.session_to_target.pop(sid, None)

    # ------------------------------------------------------------------
    # High-Level Stealth CDP Helpers (Zero Runtime.enable!)
    # ------------------------------------------------------------------

    async def enable_auto_attach(self) -> None:
        await self.send("Target.setDiscoverTargets", {"discover": True})
        await self.send(
            "Target.setAutoAttach",
            {"autoAttach": True, "waitForDebuggerOnStart": False, "flatten": True},
        )

    async def enable_child_auto_attach(self, session_id: str) -> None:
        """Enable recursive flat auto-attach on a page session so cross-origin OOPIFs attach."""
        await self.send(
            "Target.setAutoAttach",
            {"autoAttach": True, "waitForDebuggerOnStart": False, "flatten": True},
            session_id=session_id,
        )

    async def get_targets(self) -> list[dict[str, Any]]:
        res = await self.send("Target.getTargets")
        infos = res.get("targetInfos") or []
        for t in infos:
            tid = t.get("targetId")
            if isinstance(tid, str):
                self.targets[tid] = t
        return infos

    async def attach_to_target(self, target_id: str) -> str:
        if target_id in self.target_to_session:
            return self.target_to_session[target_id]
        res = await self.send(
            "Target.attachToTarget",
            {"targetId": target_id, "flatten": True},
        )
        sid = str(res["sessionId"])
        self.target_to_session[target_id] = sid
        self.session_to_target[sid] = target_id
        return sid

    async def activate_target(self, target_id: str) -> None:
        await self.send("Target.activateTarget", {"targetId": target_id})

    async def create_target(self, url: str = "about:blank") -> str:
        res = await self.send("Target.createTarget", {"url": url})
        return str(res["targetId"])

    async def close_target(self, target_id: str) -> bool:
        res = await self.send("Target.closeTarget", {"targetId": target_id})
        return bool(res.get("success", True))

    async def set_download_behavior(
        self,
        download_path: str = "/workspace/downloads",
        behavior: str = "allow",
    ) -> None:
        os.makedirs(download_path, exist_ok=True)
        await self.send(
            "Browser.setDownloadBehavior",
            {
                "behavior": behavior,
                "downloadPath": download_path,
                "eventsEnabled": True,
            },
        )

    async def page_enable(self, session_id: str) -> None:
        await self.send("Page.enable", {}, session_id=session_id)

    async def navigate(self, url: str, session_id: str, timeout: float = 25.0) -> dict[str, Any]:
        return await self.send("Page.navigate", {"url": url}, session_id=session_id, timeout=timeout)

    async def reload(self, session_id: str, ignore_cache: bool = False) -> None:
        await self.send("Page.reload", {"ignoreCache": ignore_cache}, session_id=session_id)

    async def get_navigation_history(self, session_id: str) -> dict[str, Any]:
        return await self.send("Page.getNavigationHistory", {}, session_id=session_id)

    async def navigate_to_history_entry(self, entry_id: int, session_id: str) -> None:
        await self.send("Page.navigateToHistoryEntry", {"entryId": int(entry_id)}, session_id=session_id)

    async def get_layout_metrics(self, session_id: str) -> dict[str, Any]:
        return await self.send("Page.getLayoutMetrics", {}, session_id=session_id)

    async def get_frame_tree(self, session_id: str) -> dict[str, Any]:
        return await self.send("Page.getFrameTree", {}, session_id=session_id)

    async def get_document(
        self,
        session_id: str,
        depth: int = -1,
        pierce: bool = True,
    ) -> dict[str, Any]:
        return await self.send(
            "DOM.getDocument",
            {"depth": depth, "pierce": pierce},
            session_id=session_id,
        )

    async def get_box_model(
        self,
        session_id: str,
        backend_node_id: int | None = None,
        node_id: int | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {}
        if backend_node_id is not None:
            params["backendNodeId"] = int(backend_node_id)
        elif node_id is not None:
            params["nodeId"] = int(node_id)
        else:
            raise ValueError("Either backend_node_id or node_id is required for DOM.getBoxModel")
        return await self.send("DOM.getBoxModel", params, session_id=session_id, timeout=5.0)

    async def scroll_into_view_if_needed(
        self,
        session_id: str,
        backend_node_id: int,
    ) -> None:
        await self.send(
            "DOM.scrollIntoViewIfNeeded",
            {"backendNodeId": int(backend_node_id)},
            session_id=session_id,
            timeout=5.0,
        )

    async def get_full_ax_tree(
        self,
        session_id: str,
        frame_id: str | None = None,
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {}
        if frame_id:
            params["frameId"] = frame_id
        res = await self.send("Accessibility.getFullAXTree", params, session_id=session_id, timeout=15.0)
        nodes = res.get("nodes")
        return nodes if isinstance(nodes, list) else []

    async def capture_dom_snapshot(
        self,
        session_id: str,
        computed_styles: list[str] | None = None,
    ) -> dict[str, Any]:
        styles = computed_styles or ["display", "visibility", "opacity", "pointer-events"]
        return await self.send(
            "DOMSnapshot.captureSnapshot",
            {
                "computedStyles": styles,
                "includeDOMRects": True,
                "includePaintOrder": False,
            },
            session_id=session_id,
            timeout=15.0,
        )
