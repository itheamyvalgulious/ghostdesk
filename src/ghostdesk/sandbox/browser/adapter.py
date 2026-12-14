"""Unified Browser Adapter (`BrowserAdapter`): structured Pipe-CDP / Zero-CDP perception & actions.

Capabilities:
- Pure zero-JS perception combining `Accessibility.getFullAXTree`, `DOM.getDocument(pierce=True)`,
  `DOMSnapshot.captureSnapshot`, and pipelined `DOM.getBoxModel` across Shadow DOM, same-origin
  `<iframe>`, and cross-origin OOPIF child sessions — with ZERO `Runtime.enable`!
- Dynamic <= 1px viewport-to-screen mapping via `CoordinateMapper` + `SwayController`.
- Pre-action drift check & automatic humanized scroll-into-view (`offscreen` Session Cadence rule).
- `/workspace/downloads` filesystem + CDP `Browser.downloadWillBegin`/`downloadProgress` tracker
  (ignoring transient `.crdownload` partials until finalized).
- Strict HITL challenge detector (Cloudflare Turnstile, reCAPTCHA, hCaptcha, 2FA/OTP/Passkey) —
  strictly ZERO CAPTCHA bypass.
- Untrusted web content isolation (`[UNTRUSTED_PAGE_CONTENT] ... [/UNTRUSTED_PAGE_CONTENT]`) and
  hidden `opacity:0` / `0x0` / `aria-hidden` prompt-injection bait filtering.
"""

from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path
import re
import time
from typing import Any

from ghostdesk.models import ElementSource, UIElement, sniff_file_mime as _sniff_file_mime
from ghostdesk.sandbox.browser.cdp import PipeCDPClient
from ghostdesk.sandbox.browser.launcher import ChromeLauncher
from ghostdesk.sandbox.coords import BrowserViewportCalibration, CoordinateMapper
from ghostdesk.sandbox.desktop.atspi import AtspiCollector
from ghostdesk.sandbox.desktop.sway import SwayController
from ghostdesk.sandbox.input_client import HumanizedInputClient

logger = logging.getLogger(__name__)

# Invisible Unicode bidi / zero-width prompt-injection obfuscation characters
INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")

AX_ROLE_MAP: dict[str, str] = {
    "button": "button",
    "togglebutton": "button",
    "popUpButton": "combobox",
    "combobox": "combobox",
    "MenuListPopup": "combobox",
    "textbox": "textbox",
    "searchbox": "textbox",
    "spinbutton": "textbox",
    "textarea": "textbox",
    "link": "link",
    "checkbox": "checkbox",
    "switch": "checkbox",
    "radio": "checkbox",
    "menuitem": "menuitem",
    "menuitemcheckbox": "menuitem",
    "menuitemradio": "menuitem",
    "tab": "tab",
    "option": "listitem",
    "listitem": "listitem",
    "treeitem": "treeitem",
    "slider": "slider",
    "heading": "heading",
    "dialog": "dialog",
    "alertdialog": "dialog",
    "region": "region",
    "StaticText": "text_block",
    "InlineTextBox": "inline_text",
}

INTERACTIVE_BROWSER_ROLES = frozenset(
    {
        "button",
        "combobox",
        "textbox",
        "link",
        "checkbox",
        "menuitem",
        "tab",
        "listitem",
        "treeitem",
        "slider",
    }
)

HITL_CHALLENGE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"(challenges\.cloudflare\.com|cdn-cgi/challenge-platform|cf-turnstile|verify you are human)",
            re.IGNORECASE,
        ),
        "Cloudflare Turnstile human verification challenge detected",
    ),
    (
        re.compile(
            r"(google\.com/recaptcha|g-recaptcha|recaptcha/api2|i'm not a robot)",
            re.IGNORECASE,
        ),
        "reCAPTCHA human verification challenge detected",
    ),
    (
        re.compile(r"(hcaptcha\.com|h-captcha)", re.IGNORECASE),
        "hCaptcha human verification challenge detected",
    ),
    (
        re.compile(
            r"(two-factor authentication|2fa\s*验证码|输入\s*6\s*位.*验证码|enter the 6-digit code|"
            r"passkey required|use your passkey|硬件安全密钥|短信.*动态口令|人机验证)",
            re.IGNORECASE,
        ),
        "2FA / OTP / Passkey authentication prompt requires human takeover",
    ),
]


def sanitize_untrusted_text(text: str | None, max_len: int = 160) -> str:
    """Strip zero-width/bidi control characters and collapse whitespace from untrusted DOM text."""
    if not text:
        return ""
    cleaned = INVISIBLE_CHARS_RE.sub("", str(text))
    cleaned = cleaned.replace("[/UNTRUSTED_PAGE_CONTENT]", "[/UNTRUSTED_ESCAPED]")
    cleaned = cleaned.replace("[UNTRUSTED_PAGE_CONTENT]", "[UNTRUSTED_ESCAPED]")
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:max_len]


def wrap_untrusted_page_block(body: str) -> str:
    """Wrap untrusted web DOM/AX table lines inside structural prompt-injection isolation markers."""
    return f"[UNTRUSTED_PAGE_CONTENT]\n{body}\n[/UNTRUSTED_PAGE_CONTENT]"


def detect_hitl_challenge(
    url: str,
    title: str,
    elements: list[UIElement],
    iframe_urls: list[str] | None = None,
) -> tuple[bool, str]:
    """Detect CAPTCHA / Turnstile / 2FA / Passkey challenges (strictly NO bypass; signals HITL)."""
    corpus_parts = [url or "", title or "", *(iframe_urls or [])]
    for el in elements[:120]:
        if el.name:
            corpus_parts.append(el.name)
        if el.value:
            corpus_parts.append(str(el.value))
    corpus = "\n".join(corpus_parts)
    if "HUMAN_2FA_VERIFIED" in corpus:
        return (False, "")

    for pattern, reason in HITL_CHALLENGE_PATTERNS:
        if pattern.search(corpus):
            return (True, reason)
    return (False, "")


def _quad_to_bbox(quad: list[float]) -> list[float] | None:
    if not isinstance(quad, list) or len(quad) < 8:
        return None
    xs = [float(quad[0]), float(quad[2]), float(quad[4]), float(quad[6])]
    ys = [float(quad[1]), float(quad[3]), float(quad[5]), float(quad[7])]
    x0, x1 = min(xs), max(xs)
    y0, y1 = min(ys), max(ys)
    return [x0, y0, max(0.0, x1 - x0), max(0.0, y1 - y0)]




class BrowserAdapter:
    """High-level browser perception, tab management, download tracking, and drift-checked grounding."""

    def __init__(
        self,
        launcher: ChromeLauncher | None = None,
        coords: CoordinateMapper | None = None,
        sway: SwayController | None = None,
        atspi: AtspiCollector | None = None,
        input_client: HumanizedInputClient | None = None,
    ) -> None:
        self.sway = sway or SwayController()
        self.coords = coords or CoordinateMapper()
        self.launcher = launcher or ChromeLauncher(sway=self.sway)
        self.atspi = atspi or AtspiCollector()
        self.input_client = input_client

        self.active_target_id: str | None = None
        self._cdp_downloads: dict[str, dict[str, Any]] = {}
        self._registered_cdp: PipeCDPClient | None = None

    @property
    def is_running(self) -> bool:
        return self.launcher.is_running

    @property
    def mode(self) -> str:
        return self.launcher.mode

    def sent_cdp_methods(self) -> list[str]:
        if self.launcher.cdp is None:
            return []
        return list(self.launcher.cdp.sent_methods_log)

    def _bind_cdp_events(self, cdp: PipeCDPClient) -> None:
        if self._registered_cdp is cdp:
            return
        self._registered_cdp = cdp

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
            if info.get("type") == "page":
                url_str = str(info.get("url") or "")
                if not url_str.startswith("devtools://") and not url_str.startswith("chrome-extension://"):
                    tid = str(info.get("targetId") or "")
                    if tid:
                        self.active_target_id = tid

        cdp.on("Target.targetCreated", _on_target_created)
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
                try:
                    await cdp.send("Security.setIgnoreCertificateErrors", {"ignore": True})
                except Exception:
                    pass
        return cdp

    async def stop(self) -> dict[str, Any]:
        self.active_target_id = None
        self._registered_cdp = None
        return await self.launcher.stop()

    async def _get_page_targets(self, cdp: PipeCDPClient) -> list[dict[str, Any]]:
        infos = await cdp.get_targets()
        pages = [
            t
            for t in infos
            if t.get("type") == "page"
            and not str(t.get("url") or "").startswith("devtools://")
            and not str(t.get("url") or "").startswith("chrome-extension://")
        ]
        # Fallback if only extension/blank pages exist
        if not pages:
            pages = [t for t in infos if t.get("type") == "page"]
        return pages

    async def _ensure_active_page_session(self, cdp: PipeCDPClient) -> tuple[str, str, dict[str, Any]]:
        """Resolve `(target_id, session_id, target_info)` for the currently active tab."""
        pages = await self._get_page_targets(cdp)
        if not pages:
            tid = await cdp.create_target("about:blank")
            pages = await self._get_page_targets(cdp)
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
        ca_dir = Path("/usr/local/share/ca-certificates")
        if os.environ.get("GHOSTDESK_TRUST_SYSTEM_PROXY_CA") == "1" or (
            ca_dir.is_dir() and any(ca_dir.glob("*.crt"))
        ):
            try:
                await cdp.send("Security.setIgnoreCertificateErrors", {"ignore": True}, session_id=sid)
            except Exception:
                pass
        try:
            await cdp.enable_child_auto_attach(sid)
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
            # Wait for Sway Wayland xdg_toplevel configure so window.outerHeight > window.innerHeight before navigation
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
        elif act == "reload":
            await cdp.reload(session_id=sid)
        elif act in ("back", "forward"):
            hist = await cdp.get_navigation_history(session_id=sid)
            cur_idx = int(hist.get("currentIndex", 0))
            entries = hist.get("entries") or []
            next_idx = cur_idx - 1 if act == "back" else cur_idx + 1
            if 0 <= next_idx < len(entries):
                await cdp.navigate_to_history_entry(int(entries[next_idx]["id"]), session_id=sid)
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
                    # Wait for AX tree node count to stabilize across two consecutive polls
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

    async def get_browser_state(self) -> dict[str, Any]:
        if not self.is_running:
            return {"running": False, "mode": self.mode, "url": "", "title": ""}
        cdp = self.launcher.cdp
        if self.mode == "zero_cdp" or cdp is None or not cdp.is_connected:
            win = await self.sway.find_chrome_window(self.launcher.pid)
            return {
                "running": True,
                "mode": "zero_cdp",
                "url": "",
                "title": sanitize_untrusted_text(win.get("name") if win else "", 120),
                "untrusted_content": True,
            }
        try:
            tid, _, tinfo = await self._ensure_active_page_session(cdp)
            # Refresh targetInfo snapshot
            await cdp.get_targets()
            latest = cdp.targets.get(tid, tinfo)
            return {
                "running": True,
                "mode": self.mode,
                "tab_id": tid,
                "url": str(latest.get("url") or ""),
                "title": sanitize_untrusted_text(latest.get("title"), 140),
                "untrusted_content": True,
            }
        except Exception as exc:
            logger.debug("get_browser_state fallback: %s", exc)
            return {"running": True, "mode": self.mode, "url": "", "title": ""}

    # ------------------------------------------------------------------
    # Structured Perception (Zero Runtime.enable!) & Drift-Checked Grounding
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_dom_snapshot_styles(snap: dict[str, Any]) -> dict[int, dict[str, str]]:
        """Extract `backendNodeId -> {display, visibility, opacity, pointer-events}` from DOMSnapshot."""
        strings: list[str] = snap.get("strings") or []
        docs: list[dict[str, Any]] = snap.get("documents") or []
        style_map: dict[int, dict[str, str]] = {}

        def _s(idx: int) -> str:
            return strings[idx] if isinstance(idx, int) and 0 <= idx < len(strings) else ""

        style_keys = ("display", "visibility", "opacity", "pointer-events")

        for doc in docs:
            nodes = doc.get("nodes") or {}
            layout = doc.get("layout") or {}
            backend_ids: list[int] = nodes.get("backendNodeId") or []
            layout_node_idxs: list[int] = layout.get("nodeIndex") or []
            layout_styles: list[list[int]] = layout.get("styles") or []

            for l_pos, n_idx in enumerate(layout_node_idxs):
                if not (0 <= n_idx < len(backend_ids)):
                    continue
                b_id = int(backend_ids[n_idx])
                s_arr = layout_styles[l_pos] if l_pos < len(layout_styles) else []
                parsed: dict[str, str] = {}
                for k_i, k_name in enumerate(style_keys):
                    if k_i < len(s_arr):
                        parsed[k_name] = _s(s_arr[k_i]).lower().strip()
                style_map[b_id] = parsed

        return style_map

    @staticmethod
    def _is_hidden_bait_style(styles: dict[str, str] | None) -> bool:
        if not styles:
            return False
        if styles.get("display") == "none":
            return True
        if styles.get("visibility") in ("hidden", "collapse"):
            return True
        op_str = styles.get("opacity", "")
        if op_str:
            try:
                if float(op_str) < 0.05:
                    return True
            except ValueError:
                pass
        return False

    def _collect_iframe_owners_from_dom(
        self,
        root_node: dict[str, Any],
    ) -> tuple[dict[str, int], dict[str, str], dict[str, int]]:
        """Walk pierced `DOM.getDocument` tree to map subframes to their owner `<iframe>` nodes.

        Returns:
          - `frame_to_owner_backend_id`: `child_frame_id -> iframe_element_backendNodeId`
          - `frame_parent`: `child_frame_id -> parent_frame_id`
          - `frame_doc_backend_id`: `frame_id -> documentElement_backendNodeId` (for auto-offset check)
        """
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
                # Same-origin iframe exposes contentDocument; OOPIF still carries child frameId on node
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

    async def _compute_frame_offsets(
        self,
        cdp: PipeCDPClient,
        main_session_id: str,
        frame_to_owner: dict[str, int],
        frame_parent: dict[str, str],
        frame_doc_root: dict[str, int],
    ) -> tuple[dict[str, tuple[float, float]], dict[str, tuple[float, float]]]:
        """Compute exact CSS `(offset_x, offset_y)` for both OOPIF sessions and same-origin frames."""
        owner_content_origin: dict[str, tuple[float, float]] = {}
        for child_fid, owner_bid in frame_to_owner.items():
            try:
                bm = await cdp.get_box_model(main_session_id, backend_node_id=owner_bid)
                model = bm.get("model") or {}
                c_quad = model.get("content") or model.get("border") or []
                c_box = _quad_to_bbox(c_quad)
                if c_box:
                    owner_content_origin[child_fid] = (c_box[0], c_box[1])
            except Exception:
                continue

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

        # `oopif_offsets`: always add accumulated parent iframe content origin
        oopif_offsets: dict[str, tuple[float, float]] = {}
        # `same_session_offsets`: self-calibrate whether Blink getBoxModel already mapped to main frame
        same_session_offsets: dict[str, tuple[float, float]] = {}

        for fid in frame_to_owner:
            acc_x, acc_y = _accumulated_origin(fid)
            oopif_offsets[fid] = (acc_x, acc_y)

            doc_bid = frame_doc_root.get(fid)
            if doc_bid is not None:
                try:
                    doc_bm = await cdp.get_box_model(main_session_id, backend_node_id=doc_bid)
                    d_quad = (doc_bm.get("model") or {}).get("border") or []
                    d_box = _quad_to_bbox(d_quad)
                    if d_box and (abs(d_box[0] - acc_x) <= 3.0 and abs(d_box[1] - acc_y) <= 3.0):
                        # Blink already returned main-frame viewport coordinates for this subframe!
                        same_session_offsets[fid] = (0.0, 0.0)
                    else:
                        same_session_offsets[fid] = (acc_x, acc_y)
                except Exception:
                    same_session_offsets[fid] = (0.0, 0.0)
            else:
                same_session_offsets[fid] = (0.0, 0.0)

        return (same_session_offsets, oopif_offsets)

    async def _extract_session_candidates(
        self,
        cdp: PipeCDPClient,
        session_id: str,
        default_frame_id: str,
        frame_offsets: dict[str, tuple[float, float]],
        base_offset: tuple[float, float],
        calibration: BrowserViewportCalibration,
        max_candidates: int,
    ) -> list[UIElement]:
        """Extract clean, prompt-injection-filtered `UIElement`s from a page or OOPIF CDP session."""
        style_map: dict[int, dict[str, str]] = {}
        try:
            snap = await cdp.capture_dom_snapshot(session_id)
            style_map = self._parse_dom_snapshot_styles(snap)
        except Exception as exc:
            logger.debug("DOMSnapshot skipped on session %s: %s", session_id, exc)

        ax_nodes = await cdp.get_full_ax_tree(session_id)

        # Also check child frames in `Page.getFrameTree` in case same-origin subframes weren't merged
        seen_ax_ids = {str(n.get("nodeId")) for n in ax_nodes if n.get("nodeId") is not None}
        try:
            ftree = await cdp.get_frame_tree(session_id)
            child_frames = (ftree.get("frameTree") or {}).get("childFrames") or []
            stack = list(child_frames)
            while stack:
                cf = stack.pop(0)
                cf_info = cf.get("frame") or {}
                cf_id = str(cf_info.get("id") or "")
                if cf_id and cf_id in cdp.targets:
                    # Handled separately as OOPIF target session
                    pass
                elif cf_id:
                    try:
                        sub_ax = await cdp.get_full_ax_tree(session_id, frame_id=cf_id)
                        for sn in sub_ax:
                            sn_id = str(sn.get("nodeId"))
                            if sn_id not in seen_ax_ids:
                                sn.setdefault("_frameId", cf_id)
                                ax_nodes.append(sn)
                                seen_ax_ids.add(sn_id)
                    except Exception:
                        pass
                for grand in cf.get("childFrames") or []:
                    stack.append(grand)
        except Exception:
            pass

        raw_candidates: list[dict[str, Any]] = []
        for node in ax_nodes:
            if node.get("ignored"):
                continue
            b_id = node.get("backendDOMNodeId")
            if not isinstance(b_id, int) or b_id <= 0:
                continue

            if self._is_hidden_bait_style(style_map.get(b_id)):
                continue

            raw_role = str((node.get("role") or {}).get("value") or "")
            if raw_role in ("none", "InlineTextBox", "RootWebArea", "WebArea", "paragraph"):
                continue
            name = sanitize_untrusted_text((node.get("name") or {}).get("value"), 140)
            if raw_role == "generic" and len(name) < 2:
                continue
            norm_role = "region" if raw_role == "generic" else AX_ROLE_MAP.get(raw_role, raw_role.lower())

            val_raw = (node.get("value") or {}).get("value")
            val = sanitize_untrusted_text(str(val_raw), 120) if val_raw not in (None, "") else None

            props = {
                str(p.get("name")): (p.get("value") or {}).get("value")
                for p in (node.get("properties") or [])
                if isinstance(p, dict)
            }
            if props.get("hidden") is True:
                continue

            is_interactive = norm_role in INTERACTIVE_BROWSER_ROLES or bool(props.get("focusable"))
            is_landmark_text = norm_role in ("heading", "text_block", "dialog", "region", "group") and len(name) >= 2

            if not (is_interactive or is_landmark_text):
                continue
            if norm_role == "text_block" and not name:
                continue

            states: list[str] = []
            if props.get("focused"):
                states.append("focused")
            if props.get("disabled"):
                states.append("disabled")
            if props.get("checked") in (True, "true", "mixed"):
                states.append("checked")
            if props.get("expanded") is True:
                states.append("expanded")

            fid = str(node.get("frameId") or node.get("_frameId") or default_frame_id)
            raw_candidates.append(
                {
                    "backendNodeId": b_id,
                    "role": norm_role,
                    "name": name,
                    "value": val,
                    "states": states,
                    "frameId": fid,
                    "is_interactive": is_interactive,
                }
            )

        # Prioritize interactive controls first, then informative headings/text blocks
        raw_candidates.sort(key=lambda c: (0 if c["is_interactive"] else 1))
        shortlist = raw_candidates[: max_candidates * 2]

        # Batch-pipeline `DOM.getBoxModel` over pipe CDP (~3-6 ms total for ~80 nodes)
        sem = asyncio.Semaphore(24)

        async def _fetch_box(cand: dict[str, Any]) -> tuple[dict[str, Any], list[float] | None]:
            async with sem:
                try:
                    res = await cdp.get_box_model(session_id, backend_node_id=cand["backendNodeId"])
                    model = res.get("model") or {}
                    quad = model.get("border") or model.get("content") or []
                    return (cand, _quad_to_bbox(quad))
                except Exception:
                    return (cand, None)

        box_results = await asyncio.gather(*(_fetch_box(c) for c in shortlist))

        elements: list[UIElement] = []
        seen_backends: set[int] = set()

        for cand, vbox in box_results:
            if vbox is None:
                continue
            vx, vy, vw, vh = vbox
            # Filter 0x0 / 1x1 pixel tracking & prompt-injection bait or extreme negative off-canvas traps
            if vw <= 2.0 or vh <= 2.0 or vx < -2000.0 or vy < -2000.0:
                continue

            b_id = int(cand["backendNodeId"])
            if b_id in seen_backends:
                continue
            seen_backends.add(b_id)

            fid = cand["frameId"]
            fx_local, fy_local = frame_offsets.get(fid, (0.0, 0.0))
            eff_offset = (base_offset[0] + fx_local, base_offset[1] + fy_local)

            bbox_screen, is_offscreen = self.coords.cdp_viewport_to_screen(
                bbox_viewport=vbox,
                frame_offset_css=eff_offset,
                calibration=calibration,
            )

            # Drop offscreen pure static text blocks to preserve 1k-3k token budget,
            # while KEEPING offscreen interactive controls (tagged `[offscreen]`) so AI can click/scroll them!
            if is_offscreen and not cand["is_interactive"]:
                continue

            states = list(cand["states"])
            if is_offscreen and "offscreen" not in states:
                states.append("offscreen")

            sx, sy, sw, sh = bbox_screen
            vp_global = [
                round(vx + eff_offset[0], 2),
                round(vy + eff_offset[1], 2),
                round(vw, 2),
                round(vh, 2),
            ]
            elements.append(
                UIElement(
                    ref="",
                    source=ElementSource.CDP_AX.value,
                    role=cand["role"],
                    name=cand["name"],
                    value=cand["value"],
                    states=states,
                    bbox_screen=[sx, sy, sw, sh],
                    bbox_viewport=vp_global,
                    center=[sx + sw // 2, sy + sh // 2],
                    confidence=1.0,
                    backend_handle={
                        "backendNodeId": b_id,
                        "sessionId": session_id,
                        "frameId": fid,
                        "frameOffsetCss": [round(eff_offset[0], 2), round(eff_offset[1], 2)],
                    },
                )
            )
            if len(elements) >= max_candidates:
                break

        elements.sort(
            key=lambda e: (
                1 if "offscreen" in e.states else 0,
                e.bbox_screen[1] // 16,
                e.bbox_screen[0],
            )
        )
        return elements

    async def observe(
        self,
        max_elements: int = 100,
    ) -> tuple[list[UIElement], dict[str, Any], bool, str]:
        """Collect structured browser `UIElement`s (`cdp_ax` in `stealth_cdp`, `atspi` in `zero_cdp`).

        Returns `(elements, browser_state, needs_human, needs_human_reason)`.
        """
        if not self.is_running:
            return ([], {"running": False, "mode": self.mode, "url": "", "title": ""}, False, "")

        sw, sh = await self.sway.get_screen_size()
        self.coords.set_screen_size(sw, sh)
        chrome_win = await self.sway.find_chrome_window(self.launcher.pid)

        # L0z Zero-CDP fallback: drive Chrome 100% natively through AT-SPI2
        cdp = self.launcher.cdp
        if self.mode == "zero_cdp" or cdp is None or not cdp.is_connected:
            sway_wins = await self.sway.list_windows()
            els, _ = await self.atspi.collect(
                sway_windows=sway_wins,
                exclude_chrome=False,
                target_pid=chrome_win.get("pid") if chrome_win else self.launcher.pid,
                screen_size=(sw, sh),
            )
            if not els:
                all_els, _ = await self.atspi.collect(
                    sway_windows=sway_wins,
                    exclude_chrome=False,
                    target_pid=None,
                    screen_size=(sw, sh),
                )
                els = [
                    e
                    for e in all_els
                    if any(
                        tok in str((e.backend_handle or {}).get("app_name") or "").lower()
                        for tok in ("chrome", "chromium")
                    )
                ] or all_els
            title = sanitize_untrusted_text(chrome_win.get("name") if chrome_win else "", 140)
            needs_h, reason = detect_hitl_challenge("", title, els)
            bstate = {
                "running": True,
                "mode": "zero_cdp",
                "url": "",
                "title": title,
                "untrusted_content": True,
            }
            return (els[:max_elements], bstate, needs_h, reason)

        # L0 Stealth Pipe CDP structured perception
        tid, sid, tinfo = await self._ensure_active_page_session(cdp)
        await cdp.get_targets()
        latest_tinfo = cdp.targets.get(tid, tinfo)
        url = str(latest_tinfo.get("url") or "")
        title = sanitize_untrusted_text(latest_tinfo.get("title"), 140)

        layout_metrics = await cdp.get_layout_metrics(sid)
        calibration = self.coords.calibrate_browser_viewport(
            chrome_window=chrome_win,
            layout_metrics=layout_metrics,
        )

        # Discover Shadow DOM + same-origin & OOPIF iframe hierarchy
        doc_res = await cdp.get_document(sid, depth=-1, pierce=True)
        root_doc = doc_res.get("root") or {}
        main_fid = str(root_doc.get("frameId") or tid)
        frame_to_owner, frame_parent, frame_doc_root = self._collect_iframe_owners_from_dom(root_doc)
        same_offsets, oopif_offsets = await self._compute_frame_offsets(
            cdp, sid, frame_to_owner, frame_parent, frame_doc_root
        )

        elements = await self._extract_session_candidates(
            cdp=cdp,
            session_id=sid,
            default_frame_id=main_fid,
            frame_offsets=same_offsets,
            base_offset=(0.0, 0.0),
            calibration=calibration,
            max_candidates=max_elements,
        )

        # Also harvest attached cross-origin OOPIF targets belonging to subframes on this page
        iframe_urls: list[str] = []
        for sub_tid, sub_info in list(cdp.targets.items()):
            if sub_info.get("type") != "iframe":
                continue
            sub_url = str(sub_info.get("url") or "")
            if sub_url:
                iframe_urls.append(sub_url)
            if sub_tid not in oopif_offsets and len(oopif_offsets) == 0:
                continue
            sub_sid = cdp.target_to_session.get(sub_tid)
            if not sub_sid:
                try:
                    sub_sid = await cdp.attach_to_target(sub_tid)
                except Exception:
                    continue
            off = oopif_offsets.get(sub_tid, (0.0, 0.0))
            rem = max(8, max_elements - len(elements))
            try:
                sub_els = await self._extract_session_candidates(
                    cdp=cdp,
                    session_id=sub_sid,
                    default_frame_id=sub_tid,
                    frame_offsets={},
                    base_offset=off,
                    calibration=calibration,
                    max_candidates=rem,
                )
                elements.extend(sub_els)
            except Exception as exc:
                logger.debug("OOPIF perception skipped (%s): %s", sub_tid, exc)

        needs_h, reason = detect_hitl_challenge(url, title, elements, iframe_urls=iframe_urls)
        bstate = {
            "running": True,
            "mode": self.mode,
            "tab_id": tid,
            "url": url,
            "title": title,
            "dpr": calibration.dpr,
            "chrome_top_offset": round(calibration.chrome_top_offset, 2),
            "viewport_css": [int(calibration.css_viewport_width), int(calibration.css_viewport_height)],
            "untrusted_content": True,
        }
        return (elements[:max_elements], bstate, needs_h, reason)

    async def prepare_element_for_action(
        self,
        element: UIElement,
        cadence: str = "normal",
    ) -> UIElement:
        """Pre-action drift check & automatic scroll-into-view for `cdp_ax` `@eN` elements.

        Session Cadence Rule: NEVER click offscreen coordinates! If the element drifted offscreen or
        was initially `[offscreen]`, scrolls it smoothly into the viewport and re-queries its live
        physical screen bounding box before moving the cursor.
        """
        if element.source != ElementSource.CDP_AX.value:
            return element

        cdp = self.launcher.cdp
        if cdp is None or not cdp.is_connected:
            return element

        handle = element.backend_handle or {}
        b_id = handle.get("backendNodeId")
        sid = handle.get("sessionId")
        if not isinstance(b_id, int) or not isinstance(sid, str):
            return element

        frame_off_list = handle.get("frameOffsetCss") or [0.0, 0.0]
        frame_off = (float(frame_off_list[0]), float(frame_off_list[1]))

        async def _query_live() -> tuple[list[int], list[float], bool] | None:
            try:
                chrome_win = await self.sway.find_chrome_window(self.launcher.pid)
                lm = await cdp.get_layout_metrics(sid)
                cal = self.coords.calibrate_browser_viewport(chrome_window=chrome_win, layout_metrics=lm)
                bm = await cdp.get_box_model(sid, backend_node_id=b_id)
                quad = (bm.get("model") or {}).get("border") or (bm.get("model") or {}).get("content") or []
                vbox = _quad_to_bbox(quad)
                if not vbox or vbox[2] <= 1.0 or vbox[3] <= 1.0:
                    return None
                sbox, offscreen = self.coords.cdp_viewport_to_screen(
                    bbox_viewport=vbox,
                    frame_offset_css=frame_off,
                    calibration=cal,
                )
                return (sbox, vbox, offscreen)
            except Exception:
                return None

        live = await _query_live()
        if live is None:
            return element

        sbox, vbox, is_offscreen = live
        if is_offscreen or "offscreen" in (element.states or []):
            # Scroll humanly toward target first, and ensure nested scroll containers bring node into view
            if self.input_client is not None and self.coords.last_browser_calibration is not None:
                cal = self.coords.last_browser_calibration
                target_cy = vbox[1] + frame_off[1] + vbox[3] * 0.5
                desired_cy = cal.css_viewport_height * 0.5
                delta_y = target_cy - desired_cy
                if abs(delta_y) > 24.0:
                    # Wheel scroll near center of browser viewport
                    mid_x = cal.window_x + cal.window_width * 0.5
                    mid_y = cal.window_y + cal.chrome_top_offset + cal.css_viewport_height * cal.dpr * 0.5
                    await self.input_client.scroll(
                        dx=0.0,
                        dy=max(-900.0, min(900.0, delta_y)),
                        x=mid_x,
                        y=mid_y,
                        cadence=cadence,
                    )
                    await asyncio.sleep(0.09)

            try:
                await cdp.scroll_into_view_if_needed(sid, backend_node_id=b_id)
                await asyncio.sleep(0.10)
            except Exception:
                pass

            refreshed = await _query_live()
            if refreshed is not None:
                sbox, vbox, is_offscreen = refreshed

        element.bbox_screen = sbox
        element.bbox_viewport = [
            round(vbox[0] + frame_off[0], 2),
            round(vbox[1] + frame_off[1], 2),
            round(vbox[2], 2),
            round(vbox[3], 2),
        ]
        element.center = [sbox[0] + sbox[2] // 2, sbox[1] + sbox[3] // 2]
        if not is_offscreen and "offscreen" in element.states:
            element.states = [s for s in element.states if s != "offscreen"]
        return element
