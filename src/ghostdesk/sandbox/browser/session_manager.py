"""CDP target/session, tab, navigation, download, and iframe-offset management (`BrowserSessionMixin`).

Extracted from `BrowserAdapter` to keep `adapter.py` focused on snapshot
observation, element grounding, and public facade coordination. Mixin methods
access adapter state (`self.launcher`, `self.sway`, `self.active_target_id`,
etc.) at runtime; this module never imports `adapter`.
"""

from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path
import time
from typing import Any

from ghostdesk.models import sniff_file_mime as _sniff_file_mime
from ghostdesk.sandbox.browser.cdp import PipeCDPClient
from ghostdesk.sandbox.browser.dom_index import PageDomIndex
from ghostdesk.text_sanitize import sanitize_untrusted_text

logger = logging.getLogger(__name__)

# Bounded CDP download tracker (R14): guid -> entry, insertion-ordered.
CDP_DOWNLOADS_MAXLEN = 100


class _BoundedDownloads(dict):
    """Insertion-ordered `dict` capped at `maxlen` entries (oldest evicted).

    Eviction prefers the oldest *completed* entry so a still-running transfer is
    never dropped while completed history remains; when every retained entry is
    in progress, the oldest overall is evicted.
    """

    def __init__(self, maxlen: int = CDP_DOWNLOADS_MAXLEN) -> None:
        super().__init__()
        self._maxlen = max(1, int(maxlen))

    def _evict_one(self) -> None:
        victim = None
        for key, value in self.items():
            if not (isinstance(value, dict) and value.get("state") == "inProgress"):
                victim = key
                break
        if victim is None:
            victim = next(iter(self))
        del self[victim]

    def __setitem__(self, key, value) -> None:
        if key not in self:
            while len(self) >= self._maxlen:
                self._evict_one()
        super().__setitem__(key, value)

    def setdefault(self, key, default=None):
        if key in self:
            return self[key]
        self[key] = default
        return default

    def update(self, *args, **kwargs) -> None:
        for key, value in dict(*args, **kwargs).items():
            self[key] = value


def _quad_to_bbox(quad: list[float]) -> list[float] | None:
    if not isinstance(quad, list) or len(quad) < 8:
        return None
    xs = [float(quad[0]), float(quad[2]), float(quad[4]), float(quad[6])]
    ys = [float(quad[1]), float(quad[3]), float(quad[5]), float(quad[7])]
    x0, x1 = min(xs), max(xs)
    y0, y1 = min(ys), max(ys)
    return [x0, y0, max(0.0, x1 - x0), max(0.0, y1 - y0)]


class BrowserSessionMixin:
    """CDP target/session lifecycle, tab/nav/download APIs, and frame-offset mapping."""

    def _attach_cache_sets(self) -> tuple[set[tuple[int, str]], set[tuple[int, str]]]:
        """Lazily-created per-session attach caches (bare `__new__` adapters in tests)."""
        auto = getattr(self, "_auto_attach_done", None)
        if auto is None:
            auto = set()
            self._auto_attach_done = auto
        security = getattr(self, "_security_session_done", None)
        if security is None:
            security = set()
            self._security_session_done = security
        return (auto, security)

    def _reset_cdp_attach_caches(self) -> None:
        auto, security = self._attach_cache_sets()
        auto.clear()
        security.clear()
        self._security_browser_done_for = None
        self._clear_eval_worlds()

    def _forget_cdp_session(self, cdp: PipeCDPClient, session_id: str | None) -> None:
        if not session_id:
            return
        auto, security = self._attach_cache_sets()
        key = (id(cdp), str(session_id))
        auto.discard(key)
        security.discard(key)
        self._clear_eval_worlds(session_id=str(session_id))

    def _bind_cdp_events(self, cdp: PipeCDPClient) -> None:
        if getattr(self, "_registered_cdp", None) is cdp:
            return
        self._registered_cdp = cdp
        self._reset_cdp_attach_caches()

        def _on_dl_begin(params: dict[str, Any], _sid: str | None) -> None:
            guid = str(params.get("guid") or "")
            if not guid:
                return
            fname = str(params.get("suggestedFilename") or "")
            self._cdp_downloads[guid] = {
                "guid": guid,
                "url": str(params.get("url") or ""),
                "filename": fname,
                "suggested_filename": fname,
                "state": "inProgress",
                "received_bytes": 0,
                "total_bytes": 0,
                "started_at": time.time(),
            }

        def _on_dl_progress(params: dict[str, Any], _sid: str | None) -> None:
            guid = str(params.get("guid") or "")
            if not guid:
                return
            entry = self._cdp_downloads.setdefault(guid, {"guid": guid, "started_at": time.time()})
            entry["state"] = str(params.get("state") or entry.get("state", "inProgress"))
            entry["received_bytes"] = int(params.get("receivedBytes") or 0)
            entry["total_bytes"] = int(params.get("totalBytes") or 0)
            if params.get("filePath"):
                entry["path"] = str(params["filePath"])
                entry["filename"] = os.path.basename(str(params["filePath"]))

        def _on_target_created(params: dict[str, Any], _sid: str | None) -> None:
            info = params.get("targetInfo") or {}
            if info.get("type") != "page":
                return
            url_str = str(info.get("url") or "")
            if url_str.startswith("devtools://") or url_str.startswith("chrome-extension://"):
                return
            tid = str(info.get("targetId") or "")
            if not tid or tid == self.active_target_id:
                return
            known_targets = getattr(cdp, "targets", None) or {}
            active_gone = bool(self.active_target_id) and self.active_target_id not in known_targets
            is_foreground = bool(info.get("focused") or info.get("foreground"))
            if not self.active_target_id or active_gone or is_foreground:
                self.active_target_id = tid

        def _on_target_destroyed(params: dict[str, Any], _sid: str | None) -> None:
            tid = str(params.get("targetId") or "")
            if tid and tid == self.active_target_id:
                self.active_target_id = None
            if tid:
                self._clear_eval_worlds(frame_id=tid)
                dest_sid = (getattr(cdp, "target_to_session", None) or {}).get(tid)
                if dest_sid:
                    self._clear_eval_worlds(session_id=str(dest_sid))
                session_to_target = getattr(cdp, "session_to_target", None)
                if isinstance(session_to_target, dict) and session_to_target:
                    cache = self._eval_world_cache()
                    for cached_sid in {k[0] for k in list(cache.keys())}:
                        if cached_sid not in session_to_target:
                            self._clear_eval_worlds(session_id=cached_sid)

        def _on_session_detached(params: dict[str, Any], _sid: str | None) -> None:
            self._forget_cdp_session(cdp, str(params.get("sessionId") or "") or None)

        def _on_frame_navigated(params: dict[str, Any], sid: str | None) -> None:
            frame_id = (
                str((params.get("frame") or {}).get("id") or "")
                if isinstance(params.get("frame"), dict)
                else ""
            )
            if sid:
                self._clear_eval_worlds(session_id=str(sid), frame_id=frame_id or None)
                if not frame_id:
                    self._clear_eval_worlds(session_id=str(sid))
            else:
                self._clear_eval_worlds()

        cdp.on("Target.targetCreated", _on_target_created)
        cdp.on("Target.targetDestroyed", _on_target_destroyed)
        cdp.on("Target.detachedFromTarget", _on_session_detached)
        cdp.on("Page.frameNavigated", _on_frame_navigated)
        cdp.on("Browser.downloadWillBegin", _on_dl_begin)
        cdp.on("Browser.downloadProgress", _on_dl_progress)
        cdp.on("Page.downloadWillBegin", _on_dl_begin)
        cdp.on("Page.downloadProgress", _on_dl_progress)

    async def ensure_started(
        self,
        mode: str | None = None,
        initial_url: str = "about:blank",
    ) -> PipeCDPClient | None:
        desired_mode = mode or self.launcher.mode or "stealth_cdp"
        cdp = await self.launcher.launch(mode=desired_mode, initial_url=initial_url)
        if cdp is not None:
            self._bind_cdp_events(cdp)
            ca_dir = Path("/usr/local/share/ca-certificates")
            if os.environ.get("GHOSTDESK_TRUST_SYSTEM_PROXY_CA") == "1" or (
                ca_dir.is_dir() and any(ca_dir.glob("*.crt"))
            ):
                if getattr(self, "_security_browser_done_for", None) != id(cdp):
                    try:
                        await cdp.send("Security.setIgnoreCertificateErrors", {"ignore": True})
                        self._security_browser_done_for = id(cdp)
                    except Exception:
                        pass
        return cdp

    async def stop(self) -> dict[str, Any]:
        self.active_target_id = None
        self._registered_cdp = None
        self._reset_cdp_attach_caches()
        self._last_page_index = None
        return await self.launcher.stop()

    def _remember_page_index(self, index: PageDomIndex | None) -> None:
        if index is not None:
            self._last_page_index = index

    def _cached_scroll_containers(self) -> list[dict[str, Any]]:
        index = getattr(self, "_last_page_index", None)
        if index is None:
            return []
        try:
            return [dict(c) for c in index.scroll_containers()]
        except Exception:
            return []

    async def _get_page_targets(
        self,
        cdp: PipeCDPClient,
        cache: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Page targets, optionally reusing one fetch within a single top-level call."""
        if cache is not None and "pages" in cache:
            return list(cache["pages"])
        infos = await cdp.get_targets()
        pages = [
            t
            for t in infos
            if t.get("type") == "page"
            and not str(t.get("url") or "").startswith("devtools://")
            and not str(t.get("url") or "").startswith("chrome-extension://")
        ]
        if not pages:
            pages = [t for t in infos if t.get("type") == "page"]
        if cache is not None:
            cache["infos"] = infos
            cache["pages"] = pages
        return pages

    async def _ensure_active_page_session(
        self,
        cdp: PipeCDPClient,
        targets_cache: dict[str, Any] | None = None,
    ) -> tuple[str, str, dict[str, Any]]:
        """Resolve `(target_id, session_id, target_info)` for the currently active tab."""
        pages = await self._get_page_targets(cdp, cache=targets_cache)
        if not pages:
            tid = await cdp.create_target("about:blank")
            if targets_cache is not None:
                targets_cache.clear()
            pages = await self._get_page_targets(cdp, cache=targets_cache)
            self.active_target_id = tid

        chosen: dict[str, Any] | None = None
        if self.active_target_id:
            for p in pages:
                if p.get("targetId") == self.active_target_id:
                    chosen = p
                    break
        if chosen is None:
            chosen = pages[0]
            self.active_target_id = str(chosen["targetId"])

        tid = str(chosen["targetId"])
        sid = await cdp.attach_to_target(tid)
        session_to_target = getattr(cdp, "session_to_target", None)
        if isinstance(session_to_target, dict) and session_to_target and sid not in session_to_target:
            self._forget_cdp_session(cdp, str(sid))
        auto_done, security_done = self._attach_cache_sets()
        session_key = (id(cdp), str(sid))
        ca_dir = Path("/usr/local/share/ca-certificates")
        if session_key not in security_done and (
            os.environ.get("GHOSTDESK_TRUST_SYSTEM_PROXY_CA") == "1"
            or (ca_dir.is_dir() and any(ca_dir.glob("*.crt")))
        ):
            try:
                await cdp.send("Security.setIgnoreCertificateErrors", {"ignore": True}, session_id=sid)
                security_done.add(session_key)
            except Exception:
                pass
        if session_key not in auto_done:
            try:
                await cdp.enable_child_auto_attach(sid)
                auto_done.add(session_key)
            except Exception:
                pass
        return (tid, sid, chosen)

    # ------------------------------------------------------------------
    # Tab, Navigation & Download Operations
    # ------------------------------------------------------------------

    async def open_url(
        self,
        url: str,
        new_tab: bool = False,
        mode: str = "stealth_cdp",
        wait_until: str = "settled",
    ) -> dict[str, Any]:
        was_running = self.is_running and self.mode == mode
        start_url = "about:blank" if mode == "stealth_cdp" else (url if not was_running else "about:blank")
        cdp = await self.ensure_started(mode=mode, initial_url=start_url)

        if mode == "zero_cdp" or cdp is None:
            if was_running:
                await self.launcher.stop()
                await self.launcher.launch(mode="zero_cdp", initial_url=url)
            await asyncio.sleep(0.8)
            return {"ok": True, "mode": "zero_cdp", "url": url}

        if not was_running:
            w_deadline = time.monotonic() + 3.5
            while time.monotonic() < w_deadline:
                cwin = await self.sway.find_chrome_window(self.launcher.pid)
                if cwin and int((cwin.get("rect") or {}).get("height") or 0) > 100:
                    await asyncio.sleep(0.35)
                    break
                await asyncio.sleep(0.1)

        if new_tab:
            tid = await cdp.create_target(url)
            self.active_target_id = tid
            await cdp.activate_target(tid)
            sid = await cdp.attach_to_target(tid)
        else:
            tid, sid, tinfo = await self._ensure_active_page_session(cdp)
            if url != "about:blank" or str(tinfo.get("url") or "") != url:
                await cdp.navigate(url, session_id=sid)
                self._clear_eval_worlds(session_id=str(sid))

        if wait_until == "settled":
            await self.wait_for(state="settled", timeout_ms=8000)

        state = await self.get_browser_state()
        return {"ok": True, "mode": mode, "target_id": tid, **state}

    async def list_tabs(self) -> dict[str, Any]:
        if not self.is_running:
            return {"tabs": [], "mode": self.mode, "running": False}
        if self.mode == "zero_cdp" or self.launcher.cdp is None:
            win = await self.sway.find_chrome_window(self.launcher.pid)
            tabs = (
                [{"index": 0, "tab_id": "window-0", "title": win.get("name", ""), "url": "", "active": True}]
                if win
                else []
            )
            return {"tabs": tabs, "mode": "zero_cdp", "running": True}

        cdp = self.launcher.cdp
        pages = await self._get_page_targets(cdp)
        if not self.active_target_id and pages:
            self.active_target_id = str(pages[0]["targetId"])

        out_tabs = []
        for idx, p in enumerate(pages):
            tid = str(p.get("targetId") or "")
            out_tabs.append(
                {
                    "index": idx,
                    "tab_id": tid,
                    "title": sanitize_untrusted_text(p.get("title"), 120),
                    "url": str(p.get("url") or ""),
                    "active": tid == self.active_target_id,
                }
            )
        return {"tabs": out_tabs, "mode": self.mode, "running": True}

    async def switch_tab(
        self,
        tab_id: str | None = None,
        index: int | None = None,
        close: bool = False,
    ) -> dict[str, Any]:
        cdp = self.launcher.cdp
        if cdp is None or not cdp.is_connected:
            return {"ok": False, "error": "Pipe CDP not active (browser stopped or in zero_cdp mode)"}

        pages = await self._get_page_targets(cdp)
        target: dict[str, Any] | None = None
        if tab_id:
            for p in pages:
                if p.get("targetId") == tab_id:
                    target = p
                    break
        elif index is not None and 0 <= int(index) < len(pages):
            target = pages[int(index)]

        if target is None:
            return {"ok": False, "error": "Target tab not found"}

        tid = str(target["targetId"])
        if close:
            closed = await cdp.close_target(tid)
            remaining = await self._get_page_targets(cdp)
            if self.active_target_id == tid:
                self.active_target_id = str(remaining[0]["targetId"]) if remaining else None
                if self.active_target_id:
                    await cdp.activate_target(self.active_target_id)
            return {"ok": closed, "closed_tab_id": tid, "active_tab_id": self.active_target_id}

        self.active_target_id = tid
        await cdp.activate_target(tid)
        await cdp.attach_to_target(tid)
        return {
            "ok": True,
            "active_tab_id": tid,
            "title": sanitize_untrusted_text(target.get("title"), 120),
            "url": str(target.get("url") or ""),
        }

    async def navigate_action(self, action: str, url: str | None = None) -> dict[str, Any]:
        act = action.lower().strip()
        cdp = self.launcher.cdp
        if cdp is None or not cdp.is_connected:
            if self.input_client is not None:
                if act == "back":
                    await self.input_client.press("Alt+Left")
                    return {"ok": True, "action": act, "mode": "zero_cdp"}
                if act == "forward":
                    await self.input_client.press("Alt+Right")
                    return {"ok": True, "action": act, "mode": "zero_cdp"}
                if act == "reload":
                    await self.input_client.press("Ctrl+r")
                    return {"ok": True, "action": act, "mode": "zero_cdp"}
            return {"ok": False, "error": "CDP not connected"}

        _, sid, _ = await self._ensure_active_page_session(cdp)
        if act == "goto":
            if not url:
                raise ValueError("url is required when action == 'goto'")
            await cdp.navigate(url, session_id=sid)
            self._clear_eval_worlds(session_id=str(sid))
        elif act == "reload":
            await cdp.reload(session_id=sid)
            self._clear_eval_worlds(session_id=str(sid))
        elif act in ("back", "forward"):
            hist = await cdp.get_navigation_history(session_id=sid)
            cur_idx = int(hist.get("currentIndex", 0))
            entries = hist.get("entries") or []
            next_idx = cur_idx - 1 if act == "back" else cur_idx + 1
            if 0 <= next_idx < len(entries):
                await cdp.navigate_to_history_entry(int(entries[next_idx]["id"]), session_id=sid)
                self._clear_eval_worlds(session_id=str(sid))
            else:
                return {"ok": False, "action": act, "reason": "history_boundary"}
        else:
            raise ValueError(f"Unsupported browser nav action: {action!r}")

        await self.wait_for(state="settled", timeout_ms=5000)
        state = await self.get_browser_state()
        return {"ok": True, "action": act, **state}

    async def wait_for(
        self,
        selector: str | None = None,
        text: str | None = None,
        state: str = "settled",
        timeout_ms: int = 10000,
    ) -> dict[str, Any]:
        """Wait for DOM/AX tree text match or structural quietness without `Runtime.enable`."""
        deadline = time.monotonic() + max(0.1, float(timeout_ms) / 1000.0)
        cdp = self.launcher.cdp
        if cdp is None or not cdp.is_connected:
            await asyncio.sleep(min(0.6, float(timeout_ms) / 1000.0))
            return {"ok": True, "matched": True, "mode": self.mode}

        _, sid, _ = await self._ensure_active_page_session(cdp)
        prev_node_count = -1
        stable_ticks = 0

        while time.monotonic() < deadline:
            try:
                if text:
                    ax_nodes = await cdp.get_full_ax_tree(sid)
                    needle = text.lower()
                    for n in ax_nodes:
                        nm = str((n.get("name") or {}).get("value") or "").lower()
                        vl = str((n.get("value") or {}).get("value") or "").lower()
                        if needle in nm or needle in vl:
                            return {"ok": True, "matched": True, "condition": f"text:{text}"}
                elif selector:
                    doc = await cdp.get_document(sid, depth=1)
                    root_id = int((doc.get("root") or {}).get("nodeId") or 0)
                    if root_id > 0:
                        qres = await cdp.send(
                            "DOM.querySelector",
                            {"nodeId": root_id, "selector": selector},
                            session_id=sid,
                        )
                        if int(qres.get("nodeId") or 0) > 0:
                            return {"ok": True, "matched": True, "condition": f"selector:{selector}"}
                else:
                    ax_nodes = await cdp.get_full_ax_tree(sid)
                    cnt = len(ax_nodes)
                    if cnt > 1 and cnt == prev_node_count:
                        stable_ticks += 1
                        if stable_ticks >= 2:
                            return {"ok": True, "matched": True, "condition": state, "ax_nodes": cnt}
                    else:
                        stable_ticks = 0
                    prev_node_count = cnt
            except Exception:
                pass
            await asyncio.sleep(0.14)

        return {"ok": False, "matched": False, "timed_out": True}

    async def list_downloads(
        self,
        wait_for_new: bool = False,
        timeout_ms: int = 5000,
    ) -> dict[str, Any]:
        """List completed downloads in `download_dir`, ignoring `.crdownload` partials until done."""
        dl_dir = self.launcher.download_dir
        os.makedirs(dl_dir, exist_ok=True)

        def _scan() -> tuple[list[dict[str, Any]], bool]:
            completed: list[dict[str, Any]] = []
            has_partial = False
            try:
                entries = sorted(os.listdir(dl_dir))
            except OSError:
                return ([], False)

            for fname in entries:
                if fname.startswith("."):
                    continue
                if fname.endswith((".crdownload", ".part", ".tmp")):
                    has_partial = True
                    continue
                fpath = os.path.join(dl_dir, fname)
                if not os.path.isfile(fpath):
                    continue
                try:
                    st = os.stat(fpath)
                except OSError:
                    continue
                suggested = next(
                    (
                        str(v.get("suggested_filename") or v.get("filename") or "")
                        for v in reversed(list(self._cdp_downloads.values()))
                        if v.get("suggested_filename") or v.get("filename")
                    ),
                    "",
                )
                completed.append(
                    {
                        "filename": fname,
                        "suggested_filename": suggested or fname,
                        "detected_mime": _sniff_file_mime(fpath),
                        "path": fpath,
                        "size_bytes": int(st.st_size),
                        "mtime": round(float(st.st_mtime), 3),
                        "status": "completed",
                    }
                )
            completed.sort(key=lambda d: d["mtime"], reverse=True)
            return (completed, has_partial)

        initial_files, has_partial = _scan()
        in_progress_cdp = any(d.get("state") == "inProgress" for d in self._cdp_downloads.values())

        if wait_for_new or has_partial or in_progress_cdp:
            initial_names = {f["filename"] for f in initial_files}
            deadline = time.monotonic() + max(0.1, float(timeout_ms) / 1000.0)
            while time.monotonic() < deadline:
                cur_files, cur_partial = _scan()
                cur_in_prog = any(d.get("state") == "inProgress" for d in self._cdp_downloads.values())
                new_names = {f["filename"] for f in cur_files} - initial_names
                if wait_for_new:
                    if new_names and not cur_partial and not cur_in_prog:
                        initial_files = cur_files
                        break
                else:
                    if not cur_partial and not cur_in_prog:
                        initial_files = cur_files
                        break
                await asyncio.sleep(0.15)
                initial_files = cur_files

        return {
            "download_dir": dl_dir,
            "files": initial_files,
            "active_transfers": [
                v for v in self._cdp_downloads.values() if v.get("state") == "inProgress"
            ],
        }

    async def viewport_css_size(self) -> tuple[float, float] | None:
        """Return the active page's CSS viewport `(width, height)` or None when unavailable."""
        if not self.is_running:
            return None
        cdp = self.launcher.cdp
        if self.mode == "zero_cdp" or cdp is None or not cdp.is_connected:
            return None
        try:
            _tid, sid, _tinfo = await self._ensure_active_page_session(cdp)
            metrics = await cdp.get_layout_metrics(sid)
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("viewport_css_size unavailable: %s", exc)
            return None
        viewport = (metrics or {}).get("cssVisualViewport") or {}
        try:
            width = float(viewport.get("clientWidth") or 0.0)
            height = float(viewport.get("clientHeight") or 0.0)
        except (TypeError, ValueError):
            return None
        if width <= 0 or height <= 0:
            return None
        return (width, height)

    async def get_browser_state(
        self,
        fresh: bool = False,
        refresh: bool = False,
        **_kwargs: Any,
    ) -> dict[str, Any]:
        """Lightweight browser state; `scroll_containers` replay the cached index unless `fresh=True`."""
        want_fresh = bool(
            fresh
            or refresh
            or _kwargs.get("force_refresh")
            or _kwargs.get("force")
        )
        if not self.is_running:
            return {
                "running": False,
                "mode": self.mode,
                "url": "",
                "title": "",
                "scroll_containers": self._cached_scroll_containers(),
            }
        cdp = self.launcher.cdp
        if self.mode == "zero_cdp" or cdp is None or not cdp.is_connected:
            win = await self.sway.find_chrome_window(self.launcher.pid)
            return {
                "running": True,
                "mode": "zero_cdp",
                "url": "",
                "title": sanitize_untrusted_text(win.get("name") if win else "", 120),
                "untrusted_content": True,
                "scroll_containers": self._cached_scroll_containers(),
            }
        try:
            targets_cache: dict[str, Any] = {}
            tid, sid, tinfo = await self._ensure_active_page_session(cdp, targets_cache=targets_cache)
            if want_fresh and sid:
                try:
                    await self._load_page_index(cdp, str(sid))
                except Exception as fresh_exc:
                    logger.debug(
                        "get_browser_state fresh snapshot failed, using cached index: %s",
                        fresh_exc,
                    )
            latest = tinfo
            for info in targets_cache.get("infos") or []:
                if isinstance(info, dict) and info.get("targetId") == tid:
                    latest = info
                    break
            else:
                latest = cdp.targets.get(tid, tinfo)
            return {
                "running": True,
                "mode": self.mode,
                "tab_id": tid,
                "url": str(latest.get("url") or ""),
                "title": sanitize_untrusted_text(latest.get("title"), 140),
                "untrusted_content": True,
                "scroll_containers": self._cached_scroll_containers(),
            }
        except Exception as exc:
            logger.debug("get_browser_state fallback: %s", exc)
            return {
                "running": True,
                "mode": self.mode,
                "url": "",
                "title": "",
                "scroll_containers": self._cached_scroll_containers(),
            }

    # ------------------------------------------------------------------
    # Frame tree, iframe ownership & frame offset calibration
    # ------------------------------------------------------------------

    def _collect_iframe_owners_from_dom(
        self,
        root_node: dict[str, Any],
    ) -> tuple[dict[str, int], dict[str, str], dict[str, int]]:
        """Walk pierced `DOM.getDocument` tree to map subframes to their owner `<iframe>` nodes."""
        frame_to_owner: dict[str, int] = {}
        frame_parent: dict[str, str] = {}
        frame_doc_root: dict[str, int] = {}

        def _walk(node: dict[str, Any], current_frame_id: str) -> None:
            fid = str(node.get("frameId") or current_frame_id)
            nname = str(node.get("nodeName") or "").upper()
            b_id = node.get("backendNodeId")

            if nname == "HTML" and isinstance(b_id, int) and fid and fid not in frame_doc_root:
                frame_doc_root[fid] = b_id

            if nname in ("IFRAME", "FRAME") and isinstance(b_id, int):
                cdoc = node.get("contentDocument")
                child_fid = ""
                if isinstance(cdoc, dict):
                    child_fid = str(cdoc.get("frameId") or "")
                if not child_fid and node.get("frameId") and str(node.get("frameId")) != current_frame_id:
                    child_fid = str(node["frameId"])
                if child_fid:
                    frame_to_owner[child_fid] = b_id
                    if current_frame_id:
                        frame_parent[child_fid] = current_frame_id

            for child in node.get("children") or []:
                if isinstance(child, dict):
                    _walk(child, fid)
            for sroot in node.get("shadowRoots") or []:
                if isinstance(sroot, dict):
                    _walk(sroot, fid)
            cdoc = node.get("contentDocument")
            if isinstance(cdoc, dict):
                c_fid = str(cdoc.get("frameId") or fid)
                _walk(cdoc, c_fid)

        if isinstance(root_node, dict):
            _walk(root_node, str(root_node.get("frameId") or ""))
        return (frame_to_owner, frame_parent, frame_doc_root)

    @staticmethod
    def _build_doc_frame_ids(
        index: PageDomIndex,
        frame_doc_root: dict[str, int],
        default_frame_id: str,
    ) -> dict[int, str]:
        """Map DOMSnapshot `doc_index -> frameId` (R17 item 3)."""
        html_bid_to_frame: dict[int, str] = {}
        for fid, html_bid in (frame_doc_root or {}).items():
            try:
                html_bid_to_frame[int(html_bid)] = str(fid)
            except (TypeError, ValueError):
                continue
        out: dict[int, str] = {0: str(default_frame_id or "")}
        for bid, tag in (getattr(index, "name", {}) or {}).items():
            if str(tag).upper() != "HTML":
                continue
            try:
                bid_int = int(bid)
            except (TypeError, ValueError):
                continue
            doc_idx = int((getattr(index, "node_doc", {}) or {}).get(bid_int, 0))
            if doc_idx == 0 or doc_idx in out:
                continue
            real_bid = int((getattr(index, "node_real_bid", {}) or {}).get(bid_int, bid_int))
            fid = html_bid_to_frame.get(real_bid)
            if fid:
                out[doc_idx] = fid
        return out

    async def _frame_tree_for_capture(
        self,
        cdp: PipeCDPClient,
        session_id: str,
        dom_index: PageDomIndex | None = None,
        *,
        frame_tree: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """`Page.getFrameTree` once per snapshot capture (R19 item 4)."""
        if frame_tree is not None:
            return frame_tree
        if dom_index is not None:
            cached = getattr(dom_index, "_frame_tree_cache", None)
            if cached is not None:
                return cached  # type: ignore[return-value]
            cached_error = getattr(dom_index, "_frame_tree_fetch_error", None)
            if cached_error is not None:
                raise cached_error
        try:
            ftree = await cdp.get_frame_tree(session_id)
        except Exception as exc:
            if dom_index is not None:
                try:
                    dom_index._frame_tree_fetch_error = exc
                except Exception:
                    pass
            raise
        if dom_index is not None and isinstance(ftree, dict):
            try:
                dom_index._frame_tree_cache = ftree
            except Exception:
                pass
        return ftree  # type: ignore[return-value]

    @staticmethod
    def _session_needs_dom_frame_walk(
        cdp: PipeCDPClient,
        index: PageDomIndex | None,
    ) -> bool:
        """True only when iframes/sub-documents/OOPIF targets exist and need DOM.getDocument."""
        if index is None:
            return True
        if len(getattr(index, "document_urls", ()) or ()) > 1:
            return True
        if any(
            str(tag).upper() in ("IFRAME", "FRAME")
            for tag in (getattr(index, "name", {}) or {}).values()
        ):
            return True
        targets_map = getattr(cdp, "targets", None) or {}
        if isinstance(targets_map, dict):
            for info in targets_map.values():
                if isinstance(info, dict) and info.get("type") == "iframe":
                    return True
        return False

    async def _frame_maps_for_session(
        self,
        cdp: PipeCDPClient,
        session_id: str,
        index: PageDomIndex | None,
        default_frame_id: str,
    ) -> tuple[str, dict[int, str], dict[str, tuple[float, float]], dict[str, tuple[float, float]]]:
        """Shared frame maps for one CDP session (main page and OOPIF children)."""
        ftree: dict[str, Any] = {}
        if index is not None:
            try:
                ftree = await self._frame_tree_for_capture(cdp, session_id, dom_index=index)
            except Exception as exc:
                logger.debug("Page.getFrameTree prefetch failed on session %s: %s", session_id, exc)
        # Skip expensive pierced `DOM.getDocument(depth=-1)` when the snapshot
        # has no iframes/sub-documents and no OOPIF targets (nor childFrames).
        child_frames = ((ftree.get("frameTree") or {}).get("childFrames") or []) if isinstance(ftree, dict) else []
        if not child_frames and not self._session_needs_dom_frame_walk(cdp, index):
            frame_id_from_tree = ""
            if isinstance(ftree, dict):
                tree_node = ftree.get("frameTree") or {}
                if isinstance(tree_node, dict) and isinstance(tree_node.get("frame"), dict):
                    frame_id_from_tree = str(tree_node["frame"].get("id") or "")
            effective_default = frame_id_from_tree or str(default_frame_id or "")
            return (effective_default, {0: effective_default}, {}, {})

        try:
            doc_res = await cdp.get_document(session_id, depth=-1, pierce=True)
        except Exception as exc:
            logger.warning("DOM.getDocument failed on session %s: %s", session_id, exc)
            doc_res = {}
        root_doc = (doc_res.get("root") or {}) if isinstance(doc_res, dict) else {}
        if not isinstance(root_doc, dict):
            root_doc = {}
        effective_default = str(root_doc.get("frameId") or default_frame_id or "")
        frame_to_owner, frame_parent, frame_doc_root = self._collect_iframe_owners_from_dom(root_doc)
        same_offsets, oopif_offsets = await self._compute_frame_offsets(
            cdp, session_id, frame_to_owner, frame_parent, frame_doc_root
        )
        if index is not None:
            doc_frame_ids = self._build_doc_frame_ids(index, frame_doc_root, effective_default)
        else:
            doc_frame_ids = {0: effective_default}
        return (effective_default, doc_frame_ids, same_offsets, oopif_offsets)

    @staticmethod
    def _target_parent_map(cdp: PipeCDPClient) -> dict[str, str]:
        targets_map = getattr(cdp, "targets", None) or {}
        parent_map: dict[str, str] = {}
        if isinstance(targets_map, dict):
            for sub_tid, sub_info in list(targets_map.items()):
                if not isinstance(sub_info, dict):
                    continue
                parent = ""
                for key in ("openerId", "parentId", "parentTargetId", "parent"):
                    raw = sub_info.get(key)
                    if isinstance(raw, str) and raw:
                        parent = raw
                        break
                if parent:
                    parent_map[str(sub_tid)] = parent
        return parent_map

    @classmethod
    def _target_chain_reaches(
        cls, cdp: PipeCDPClient, sub_tid: str, active_tid: str | None
    ) -> bool:
        if not active_tid or str(sub_tid) == str(active_tid):
            return False
        parent_map = cls._target_parent_map(cdp)
        seen: set[str] = set()
        cur = parent_map.get(str(sub_tid), "")
        while cur and cur not in seen:
            if cur == str(active_tid):
                return True
            seen.add(cur)
            cur = parent_map.get(cur, "")
        return False

    @classmethod
    def _iframe_target_belongs(
        cls,
        cdp: PipeCDPClient,
        sub_tid: str,
        active_tid: str | None,
        *,
        known_descendants: set[str] | frozenset[str] | None = None,
    ) -> bool:
        """Whether iframe target `sub_tid` is a descendant of the active tab."""
        if known_descendants is not None and str(sub_tid) in known_descendants:
            return True
        if cls._target_chain_reaches(cdp, sub_tid, active_tid):
            return True
        if known_descendants is None and not cls._target_parent_map(cdp):
            return True
        return False

    async def _compute_frame_offsets(
        self,
        cdp: PipeCDPClient,
        main_session_id: str,
        frame_to_owner: dict[str, int],
        frame_parent: dict[str, str],
        frame_doc_root: dict[str, int],
    ) -> tuple[dict[str, tuple[float, float]], dict[str, tuple[float, float]]]:
        """Compute exact CSS `(offset_x, offset_y)` for both OOPIF sessions and same-origin frames."""
        sem = asyncio.Semaphore(24)

        async def _fetch_box(
            kind: str, fid: str, bid: int
        ) -> tuple[str, str, list[float] | None, bool]:
            async with sem:
                try:
                    bm = await cdp.get_box_model(main_session_id, backend_node_id=bid)
                except Exception:
                    return (kind, fid, None, True)
                model = bm.get("model") or {} if isinstance(bm, dict) else {}
                if kind == "owner":
                    quad = model.get("content") or model.get("border") or []
                else:
                    quad = model.get("border") or []
                return (kind, fid, _quad_to_bbox(quad), False)

        fetch_jobs: list[tuple[str, str, int]] = [
            ("owner", fid, int(owner_bid)) for fid, owner_bid in frame_to_owner.items()
        ]
        fetch_jobs.extend(
            ("doc", fid, int(frame_doc_root[fid]))
            for fid in frame_to_owner
            if frame_doc_root.get(fid) is not None
        )
        owner_content_origin: dict[str, tuple[float, float]] = {}
        doc_boxes: dict[str, tuple[list[float] | None, bool]] = {}
        for _kind, _fid, _box, _failed in await asyncio.gather(
            *(_fetch_box(kind, fid, bid) for kind, fid, bid in fetch_jobs)
        ):
            if _kind == "owner":
                if _box:
                    owner_content_origin[_fid] = (_box[0], _box[1])
            else:
                doc_boxes[_fid] = (_box, _failed)

        def _accumulated_origin(fid: str, visited: set[str] | None = None) -> tuple[float, float]:
            vis = visited or set()
            if fid in vis:
                return (0.0, 0.0)
            vis.add(fid)
            ox, oy = owner_content_origin.get(fid, (0.0, 0.0))
            pfid = frame_parent.get(fid)
            if pfid:
                px, py = _accumulated_origin(pfid, vis)
                return (ox + px, oy + py)
            return (ox, oy)

        oopif_offsets: dict[str, tuple[float, float]] = {}
        same_session_offsets: dict[str, tuple[float, float]] = {}

        for fid in frame_to_owner:
            acc_x, acc_y = _accumulated_origin(fid)
            oopif_offsets[fid] = (acc_x, acc_y)

            doc_bid = frame_doc_root.get(fid)
            if doc_bid is not None:
                d_box, d_failed = doc_boxes.get(fid, (None, True))
                if d_failed:
                    same_session_offsets[fid] = (0.0, 0.0)
                elif d_box and abs(d_box[0] - acc_x) <= 3.0 and abs(d_box[1] - acc_y) <= 3.0:
                    same_session_offsets[fid] = (0.0, 0.0)
                else:
                    same_session_offsets[fid] = (acc_x, acc_y)
            else:
                same_session_offsets[fid] = (0.0, 0.0)

        return (same_session_offsets, oopif_offsets)
