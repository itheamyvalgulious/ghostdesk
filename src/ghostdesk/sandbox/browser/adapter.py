"""Unified Browser Adapter (`BrowserAdapter`): structured Pipe-CDP / Zero-CDP perception & actions.

Capabilities:
- Pure zero-JS perception combining `Accessibility.getFullAXTree`, `DOM.getDocument(pierce=True)`,
  `DOMSnapshot.captureSnapshot`, and pipelined `DOM.getBoxModel` across Shadow DOM, same-origin
  `<iframe>`, and cross-origin OOPIF child sessions — with ZERO `Runtime.enable`!
- Phase-2 unified observation (`observe_page` / `observe`): `mode="markdown"` main-content
  pruning + live form state with inline `@eN` handles, `mode="browser"` grouped interactive tree
  with a <=20% sidebar budget, real `scroll_y`, embedded `|SCROLL|` containers and node diff,
  plus whole-page zero-JS `ui_find` (text / regex / role / CSS / checked / near_text).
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
import collections
import inspect
import json
import logging
import os
from pathlib import Path
import re
import time
from typing import Any, Callable
from urllib.parse import urlparse
import uuid

from ghostdesk.models import ElementSource, UIElement, sniff_file_mime as _sniff_file_mime
from ghostdesk.sandbox.browser.cdp import PipeCDPClient
# Split-out submodules: authoritative definitions live there; re-exported
# here so every name formerly importable from `adapter` still is.
from ghostdesk.sandbox.browser.dom_index import (
    AX_ROLE_MAP,
    BROWSER_RICH_STYLE_KEYS,
    HEADING_TAGS,
    INTERACTIVE_BROWSER_ROLES,
    MARKDOWN_BLOCK_TAGS,
    PageDomIndex,
    _BLOCK_DISPLAYS,
    _BOILERPLATE_ROLES,
    _BOILERPLATE_TAGS,
    _CONTROL_INPUT_TYPES,
    _DOM_SNAPSHOT_STYLE_KEYS,
    _LINK_FARM_CONTAINER_TAGS,
    _SCROLL_OVERFLOW_VALUES,
    _aggregate_descendant_text,
    _parse_dom_snapshot_info,
)
from ghostdesk.sandbox.browser.eval import (
    BROWSER_EVAL_DEFAULT_TIMEOUT_S,
    BROWSER_EVAL_MAX_RESULT_CHARS,
    BROWSER_EVAL_MAX_TIMEOUT_S,
    BROWSER_EVAL_WORLD_NAME,
    INVISIBLE_CHARS_RE,
    BrowserEvalMixin,
    _escape_untrusted_boundary_markers,
    format_browser_eval_result,
    normalize_browser_eval_timeout,
    sanitize_browser_eval_value,
    sanitize_untrusted_text,
    serialize_browser_eval_value,
    wrap_untrusted_page_block,
)
from ghostdesk.sandbox.browser.finder import BrowserFinderMixin
from ghostdesk.sandbox.browser.launcher import ChromeLauncher
from ghostdesk.sandbox.browser.markdown import (
    _SKIP_RENDER_TAGS,
    _diff_markdown_lines,
    _markdown_escape,
    _paginate_text_lines,
    render_page_markdown,
)
from ghostdesk.sandbox.coords import BrowserViewportCalibration, CoordinateMapper
from ghostdesk.sandbox.desktop.atspi import AtspiCollector
from ghostdesk.sandbox.desktop.sway import SwayController
from ghostdesk.sandbox.input_client import HumanizedInputClient

logger = logging.getLogger(__name__)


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


# Bounded CDP download tracker (R14): guid -> entry, insertion-ordered.
# `list_downloads` only consumes the newest suggested filename plus the
# in-progress set (completed files are authoritative from the download-dir
# filesystem scan), so retaining the newest 100 entries is ample while
# capping long-session memory regardless of download count.
CDP_DOWNLOADS_MAXLEN = 100


class _BoundedDownloads(dict):
    """Insertion-ordered `dict` capped at `maxlen` entries (oldest evicted).

    Eviction prefers the oldest *completed* entry so a still-running
    transfer is never dropped while completed history remains; when every
    retained entry is in progress, the oldest overall is evicted. Updates
    to an existing guid keep their insertion position (plain-dict
    semantics), and reads never clear entries (existing consumer口径:
    `list_downloads` reads `.values()` without clearing).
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


def detect_hitl_challenge(
    url: str,
    title: str,
    elements: list[UIElement],
    iframe_urls: list[str] | None = None,
    extra_texts: list[str] | None = None,
) -> tuple[bool, str]:
    """Detect CAPTCHA / Turnstile / 2FA / Passkey challenges (strictly NO bypass; signals HITL).

    Scans *all* passed elements (no arbitrary 120-element slice: a CAPTCHA prompt
    buried on a long page must still trigger HITL) plus any ``extra_texts``
    pre-scan corpus captured during ``observe`` (e.g. AX names/values that were
    truncated out of the final element budget).
    """
    corpus_parts = [url or "", title or "", *(iframe_urls or [])]
    for el in elements:
        if el.name:
            corpus_parts.append(el.name)
        if el.value:
            corpus_parts.append(str(el.value))
    if extra_texts:
        corpus_parts.extend(str(t) for t in extra_texts if t)
    corpus = "\n".join(corpus_parts)
    # No page-text self-certification bypass: page content can never mark
    # itself verified. The only cleared path is the daemon's human-cleared
    # URL mechanism (set on operator hand-back), applied above this layer.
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


def normalize_observe_params(
    mode: str | None = None,
    scope: str | None = None,
    view: str | None = None,
) -> dict[str, str]:
    """Normalize the unified `observe` contract inside the browser adapter.

    ``mode``: ``auto | markdown | browser | text`` (``text`` is a compatibility alias of
    ``markdown``; legacy ``elements``/``both`` values map onto ``browser``/``markdown``).
    ``scope``: ``auto | main | viewport | document`` — desktop/window scopes belong to the
    native path and are rejected to ``auto`` here.
    ``view``: legacy daemon view (`auto|elements|text|both|viewport|document`), used only to
    disambiguate `auto`/defaults.
    """
    mode_in = str(mode or "auto").strip().lower()
    mode_alias = {
        "text": "markdown",
        "md": "markdown",
        "read": "markdown",
        "elements": "browser",
        "both": "markdown",
        "": "auto",
        "none": "auto",
    }
    norm_mode = mode_alias.get(mode_in, mode_in)
    if norm_mode not in ("auto", "markdown", "browser"):
        norm_mode = "auto"

    scope_in = str(scope or "auto").strip().lower()
    if scope_in not in ("auto", "main", "viewport", "document"):
        scope_in = "auto"

    view_in = str(view or "auto").strip().lower()
    if view_in not in ("auto", "elements", "text", "both", "viewport", "document", "main"):
        view_in = "auto"

    if norm_mode == "auto":
        if scope_in == "main" or view_in in ("text", "both"):
            norm_mode = "markdown"

    if scope_in == "auto":
        scope_in = "main" if norm_mode == "markdown" else "viewport"
        if view_in == "document":
            scope_in = "document"
        elif view_in == "viewport":
            scope_in = "viewport"
        elif view_in == "main":
            scope_in = "main"

    return {"mode": norm_mode, "scope": scope_in, "view": view_in}


class BrowserAdapter(BrowserEvalMixin, BrowserFinderMixin):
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
        self._cdp_downloads: _BoundedDownloads = _BoundedDownloads()
        self._registered_cdp: PipeCDPClient | None = None
        # Per-connection attach idempotence (R12): `Security.setIgnoreCertificateErrors`
        # (browser-level and per-session) and `Target.setAutoAttach` (per-session) are
        # connection-lifetime settings; sending them on every observe/state call is
        # both wasteful and noisy. Keyed by `(id(cdp), session_id)`; entries are
        # dropped when the session detaches or the connection is rebound/stopped.
        self._auto_attach_done: set[tuple[int, str]] = set()
        self._security_session_done: set[tuple[int, str]] = set()
        self._security_browser_done_for: int | None = None
        # Pre-scan corpus for HITL detection: sanitized AX names/values + DOM
        # heading/label aggregates from the latest observe() (reset there).
        self._last_hitl_corpus: list[str] = []

        # -- Phase-2 unified observation state (markdown/browser/ui_find) -------------------
        # `_ref_elements` is the authoritative "current snapshot" registry: `@eN` refs map to
        # index N-1, so the daemon can register it verbatim (never renumber adapter refs).
        self._ref_elements: list[UIElement] = []
        self._ref_by_id: dict[str, UIElement] = {}
        self._ref_by_backend: dict[tuple[str, int], str] = {}
        self._ref_counter: int = 0
        self._page_snapshot_id: str | None = None
        # Bounded history of element/markdown snapshots for `diff=true` + `base_snapshot_id`.
        self._page_snapshots: collections.OrderedDict[str, dict[str, Any]] = (
            collections.OrderedDict()
        )
        self._last_observe_meta: dict[str, Any] = {}
        self._ref_find_keys: dict[str, str] = {}
        # Document identity the current ref registry was built against.
        # Keyed by the DOMSnapshot document-root backendNodeId (real bid);
        # the page URL is only a fallback when no root bid is available.
        self._ref_document_key: tuple[str, Any] | None = None
        # Most recent main-session PageDomIndex (set by _load_page_index /
        # observe paths): `get_browser_state` replays its scroll_containers
        # so daemon container-scroll probes see fresh values between
        # observes. None until the first observe/ui_find load.
        self._last_page_index: PageDomIndex | None = None
        # Probe counters for the per-extraction candidate cache (R16 item 6).
        self._last_candidates_cache_stats: dict[str, int] = {}
        # Isolated-world execution-context cache for browser_eval (R17 item 2):
        # (session_id, frame_id) -> executionContextId, created once per frame
        # and reused until navigation/target-destroy/session-detach invalidates.
        self._eval_isolated_worlds: dict[tuple[str, str], int] = {}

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
        # A rebound/stopped connection invalidates every cached eval context.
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
        if self._registered_cdp is cdp:
            return
        self._registered_cdp = cdp
        # A new pipe connection is a new lifecycle: per-session attach settings
        # must be (re)sent once on it, never carried over from a dead client.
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
            # R12: a background popup must NOT hijack the active target. CDP
            # `TargetInfo` carries no focus flag in the flat pipe protocol
            # (an opener popup is marked by `openerId`; `focused`/`foreground`
            # are tolerated here if a future Chrome build exposes them), so
            # adoption is deliberately conservative: switch only when there is
            # no active target, when the active target is already gone from
            # the client's target registry (destroyed), or when the new page
            # is explicitly flagged foreground/focused. User-foregrounded
            # pages created through this adapter (`open_url(new_tab=True)`,
            # `switch_tab`) still become active via their explicit
            # `activateTarget` paths. Popups stay listed/reachable: they are
            # in `cdp.targets` (builtin handler) and `list_tabs`/`switch_tab`
            # read fresh `Target.getTargets`, never the active id alone.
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
            # R17 item 2: a destroyed target's isolated worlds are gone; the
            # session mapping may already be popped by the client handler, so
            # drop worlds for this frame/target and sweep anything left.
            self._clear_eval_worlds(frame_id=tid or None)
            if tid:
                self._clear_eval_worlds()

        def _on_session_detached(params: dict[str, Any], _sid: str | None) -> None:
            # Detached sessions lose their attach idempotence entries so the
            # next attach re-sends Security/autoAttach exactly once.
            self._forget_cdp_session(cdp, str(params.get("sessionId") or "") or None)

        def _on_frame_navigated(params: dict[str, Any], sid: str | None) -> None:
            # R17 item 2: navigation destroys execution contexts on the
            # session; cached isolated-world ids must be recreated.
            frame_id = str((params.get("frame") or {}).get("id") or "") if isinstance(params.get("frame"), dict) else ""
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
                # Browser-level Security setting is per-connection: send once.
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
        """Page targets, optionally reusing one fetch within a single top-level call.

        ``cache`` is a per-call dict owned by the caller (one `observe_page` /
        `get_browser_state` invocation): the first fetch populates
        ``cache["infos"]``/``cache["pages"]`` and later lookups in the same call
        return the snapshot instead of re-issuing `Target.getTargets`. A new
        top-level call passes a fresh cache, so cross-call freshness (popup
        visibility in tab lists) is unchanged.
        """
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
        # Fallback if only extension/blank pages exist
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
        # Opportunistic detached invalidation: a live session mapping that no
        # longer contains this sid means it detached since we cached it.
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

    async def viewport_css_size(self) -> tuple[float, float] | None:
        """Return the active page's CSS viewport `(width, height)` or None when unavailable.

        Used by scroll planning so `unit='viewport'` maps onto the real visible page area
        instead of the whole physical screen (which includes Chrome's tab/bookmark chrome).
        """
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
        """Lightweight browser state; `scroll_containers` replay the cached index.

        R19 item 1: the cached containers are the observe-time snapshot, so
        a container scrolled since then would report a stale `scroll_y`
        (daemon `scroll_to(percent)` could never converge). Callers on the
        container/percent path pass ``fresh=True`` (alias ``refresh=True``);
        that re-captures the DOMSnapshot first and refreshes the cached
        index. The default (lightweight probe) path never captures a
        snapshot. A failed fresh capture falls back to the cached index.
        """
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
                # R19 item 1: refresh the cached PageDomIndex (and thus the
                # scroll_containers replayed below) from a fresh snapshot.
                # Failure keeps the previous cache — never raises here.
                try:
                    await self._load_page_index(cdp, str(sid))
                except Exception as fresh_exc:
                    logger.debug(
                        "get_browser_state fresh snapshot failed, using cached index: %s",
                        fresh_exc,
                    )
            # Reuse this call's single Target.getTargets snapshot (populated by
            # _ensure_active_page_session) instead of fetching a second time.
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
    # Structured Perception (Zero Runtime.enable!) & Drift-Checked Grounding
    # ------------------------------------------------------------------

    _parse_dom_snapshot_info = staticmethod(_parse_dom_snapshot_info)
    _aggregate_descendant_text = staticmethod(_aggregate_descendant_text)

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

    @staticmethod
    def _build_doc_frame_ids(
        index: PageDomIndex,
        frame_doc_root: dict[str, int],
        default_frame_id: str,
    ) -> dict[int, str]:
        """Map DOMSnapshot `doc_index -> frameId` (R17 item 3).

        `frame_doc_root` (from `_collect_iframe_owners_from_dom`, the same
        mapping `_compute_frame_offsets` calibrates against) keys frameIds
        by their documentElement (`<html>`) real backend id; each snapshot
        document's `<html>` real bid identifies its frame here. Doc 0 always
        maps to the call's default (main) frame. Sub-documents without a
        matching `<html>` entry get no entry: callers fall back to the
        default frame and record a coverage warning instead of guessing.
        """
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
        """`Page.getFrameTree` once per snapshot capture (R19 item 4).

        The explicit `frame_tree` wins; otherwise the first consumer in a
        capture (the frame-offsets path in `_frame_maps_for_session`)
        fetches and caches the result on the capture's `PageDomIndex`, and
        later consumers (`_extract_session_candidates`) reuse it. A new
        capture builds a new index, so the cache never survives across
        captures. Failures are cached on the index too: a second consumer
        re-raises the same error instead of re-issuing the CDP call, so
        each consumer keeps its own existing failure handling.
        """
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

    async def _frame_maps_for_session(
        self,
        cdp: PipeCDPClient,
        session_id: str,
        index: PageDomIndex | None,
        default_frame_id: str,
    ) -> tuple[str, dict[int, str], dict[str, tuple[float, float]], dict[str, tuple[float, float]]]:
        """Shared frame maps for one CDP session (main page and OOPIF children).

        Runs the same `DOM.getDocument` -> `_collect_iframe_owners_from_dom`
        -> `_compute_frame_offsets` -> `_build_doc_frame_ids` pipeline the
        main-session path uses, so an OOPIF child session's own nested
        same-origin sub-documents get a doc->frame mapping (and the
        same-session offset calibration for those frames) instead of
        collapsing onto the child target with only `base_offset`. A failed
        `getDocument` degrades to the declared default frame with no
        sub-frame offsets; unmapped sub-documents then fall back to that
        default inside `_extract_session_candidates` with a coverage
        warning (explicit degradation, never silent).

        Returns `(effective_default_frame_id, doc_frame_ids,
        same_session_offsets, oopif_offsets)`; the effective default is the
        root document's frameId when present, else `default_frame_id`.
        """
        # R19 item 4: as the offsets path, fetch this capture's frame tree
        # once here; `_extract_session_candidates` reuses the cached result
        # instead of issuing a second `Page.getFrameTree`. A failure is
        # cached on the index and reported by the candidate path as before.
        if index is not None:
            try:
                await self._frame_tree_for_capture(cdp, session_id, dom_index=index)
            except Exception as exc:
                logger.debug("Page.getFrameTree prefetch failed on session %s: %s", session_id, exc)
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

    # -- Cross-tab OOPIF ownership (R16 item 5) -------------------------------
    # An iframe target belongs to the active page only when evidence ties it
    # there: it appears in the active page's own frame tree
    # (`_collect_iframe_owners_from_dom` offsets, fusion path) or its
    # targetInfo parent chain (`openerId` / parent keys, tolerated
    # variants) reaches the active target. Sibling tabs' iframes are never
    # fused/searched. When *no* target carries parent info at all (legacy
    # fakes / targets without opener linkage), `ui_find` keeps the old
    # enumerate-all behavior (`known_descendants=None` callers). The fusion
    # gate is global/evidence-based rather than a per-target
    # "present in `oopif_offsets`" requirement: offset presence is only one
    # form of evidence, so a child absent from a non-empty offsets dict can
    # still be included via its opener/parent chain and is then fused at a
    # (0, 0) offset (`oopif_offsets.get(sub_tid, (0, 0))`).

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
            # No parent evidence anywhere in the registry: preserve the
            # legacy enumerate-all behavior (single-tab assumption).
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
        """Compute exact CSS `(offset_x, offset_y)` for both OOPIF sessions and same-origin frames.

        All owner/doc `DOM.getBoxModel` fetches run concurrently under the
        same semaphore cap as the fusion box pipeline (24); `asyncio.gather`
        preserves input order regardless of completion order, so the offsets
        are identical to the former serial awaits.
        """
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

        _fetch_jobs: list[tuple[str, str, int]] = [
            ("owner", fid, int(owner_bid)) for fid, owner_bid in frame_to_owner.items()
        ]
        _fetch_jobs.extend(
            ("doc", fid, int(frame_doc_root[fid]))
            for fid in frame_to_owner
            if frame_doc_root.get(fid) is not None
        )
        owner_content_origin: dict[str, tuple[float, float]] = {}
        doc_boxes: dict[str, tuple[list[float] | None, bool]] = {}
        for _kind, _fid, _box, _failed in await asyncio.gather(
            *(_fetch_box(kind, fid, bid) for kind, fid, bid in _fetch_jobs)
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

        # `oopif_offsets`: always add accumulated parent iframe content origin
        oopif_offsets: dict[str, tuple[float, float]] = {}
        # `same_session_offsets`: self-calibrate whether Blink getBoxModel already mapped to main frame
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
                    # Blink already returned main-frame viewport coordinates for this subframe!
                    same_session_offsets[fid] = (0.0, 0.0)
                else:
                    same_session_offsets[fid] = (acc_x, acc_y)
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
        scroll_y: float = 0.0,
        doc_height: float | None = None,
        view: str = "auto",
        dom_index: PageDomIndex | None = None,
        doc_frame_ids: dict[int, str] | None = None,
        frame_tree: dict[str, Any] | None = None,
    ) -> tuple[list[UIElement], dict[str, Any]]:
        """Extract clean, prompt-injection-filtered `UIElement`s from a page or OOPIF CDP session.

        Design constraint (implementers): stay generic across sites/frameworks — never
        add site-, questionnaire- or CSS-class-specific extraction/click logic here;
        adapt only via standard signals (AX roles/props, DOM semantics, layout/styles).

        Fuses AX tree + DOMSnapshot (styles/cursor/clickable/layout/attrs/tree):
        - AX descendant-text aggregation fills empty/short names (LabelText etc.).
        - Unnamed AX controls fall back to `<label for>` / ancestor-label text so a radio is
          never emitted as a blank `"False"`-less handle.
        - DOM clickable/cursor-pointer promotes AX candidates to interactive and
          creates candidates for clickable DOM nodes missing from AX.
        - Hidden native controls (radio/checkbox/file) are never emitted directly;
          a visible proxy (label-for / ancestor label / clickable ancestor) is
          promoted/created instead so the AI clicks what a human would click.
        - Boilerplate subtrees (`nav`/`aside`/fixed-sticky nav/high-link-density directories)
          are capped to <=20% of `max_candidates` so sidebars can never crowd out the form.
        - Shortlisting for the capped `DOM.getBoxModel` batch is viewport-first
          (DOMSnapshot layout is *document* coords, so it is compared against
          ``[scroll_y, scroll_y + viewport_height]`` after adding frame offset),
          then interactive-first, then DOM/AX order. Finalists still get exact
          <=1px `getBoxModel` viewport coords.

        Returns ``(elements, coverage)`` where coverage counts pre-truncation
        candidates, in-viewport candidates, shown, sidebars, scroll containers and
        skipped iframe fetches.
        """
        skipped_frames = 0
        if dom_index is None:
            try:
                snap, style_keys = await self._capture_snapshot(cdp, session_id)
                dom_info = _parse_dom_snapshot_info(snap, style_keys)
                dom_index = PageDomIndex(dom_info)
            except Exception as exc:
                logger.warning("DOMSnapshot skipped on session %s: %s", session_id, exc)
                dom_info = _parse_dom_snapshot_info({})
                dom_index = PageDomIndex(dom_info)
        else:
            dom_info = dom_index.info
        scroll_containers = dom_index.scroll_containers()
        sidebar_cap = max(0, int(max(1, max_candidates) * 0.2))

        # (doc, real backend id) identity resolution for fusion candidates:
        # DOM-derived candidates carry the *internal* doc-sharded bid (a
        # synthetic id above every real bid on cross-document collision),
        # AX candidates carry the *real* backendDOMNodeId. Map either form
        # onto (doc_index, real_bid); a real bid present in several snapshot
        # documents resolves to doc_index=None (ambiguous, flagged where the
        # box is fetched) instead of silently picking one document's node.
        _node_doc_map: dict[int, int] = getattr(dom_index, "node_doc", {}) or {}
        _node_real_map: dict[int, int] = getattr(dom_index, "node_real_bid", {}) or {}
        _real_to_internals: dict[int, list[int]] = {}
        for _internal_bid, _real_bid in _node_real_map.items():
            try:
                _real_to_internals.setdefault(int(_real_bid), []).append(int(_internal_bid))
            except (TypeError, ValueError):
                continue

        def _resolve_candidate_identity(bid_value: int) -> tuple[int | None, int]:
            bid_int = int(bid_value)
            if bid_int in _node_real_map:
                return (int(_node_doc_map.get(bid_int, 0)), int(_node_real_map[bid_int]))
            _internals_for_real = _real_to_internals.get(bid_int) or []
            if len(_internals_for_real) == 1:
                return (int(_node_doc_map.get(_internals_for_real[0], 0)), bid_int)
            if len(_internals_for_real) >= 2:
                return (None, bid_int)
            # Absent from the snapshot (AX-only node): the snapshot gives
            # no collision evidence for this bid; frame/session still
            # participate in the fusion key, so default to the main doc.
            return (0, bid_int)

        # R17 item 3: doc_index -> frameId for DOM-derived candidates, so a
        # same-origin sub-document candidate keeps its own frame's offset
        # calibration instead of collapsing onto the default frame. Doc 0 is
        # the call session's default frame; a sub-document with no mapping
        # falls back to the default frame but is counted for a coverage
        # warning (never silently).
        _doc_frame_map: dict[int, str] = {0: str(default_frame_id or "")}
        for _doc_idx_key, _fid_val in (doc_frame_ids or {}).items():
            try:
                _doc_idx_int = int(_doc_idx_key)
            except (TypeError, ValueError):
                continue
            if _fid_val:
                _doc_frame_map[_doc_idx_int] = str(_fid_val)
        def _frame_id_for_doc(doc_idx: int | None) -> str:
            if doc_idx is None:
                return str(default_frame_id or "")
            fid = _doc_frame_map.get(int(doc_idx))
            if fid:
                return fid
            # No doc->frame mapping: fall back to the default frame; the
            # shortlist-level coverage warning below reports this instead
            # of letting the collapse pass silently.
            return str(default_frame_id or "")

        style_map: dict[int, dict[str, str]] = dom_info["styles"]
        dom_layout: dict[int, list[float]] = dom_info["layout"]
        dom_node_name: dict[int, str] = dom_info["node_name"]
        dom_attrs: dict[int, dict[str, str]] = dom_info["attrs"]
        dom_clickable: set[int] = dom_info["clickable"]

        # Tree/hidden/label/aggregate/order/id traversals delegate to
        # PageDomIndex (single source of truth for ancestors/descendants/
        # hidden/sidebar/scroll/label-text/aggregate-text/id/order semantics)
        # instead of re-implementing them here. `dom_index.order` replaces the
        # old local `dom_order` dict and `dom_index.ids` the old `id_to_bid`.
        def _ancestors(bid: int) -> list[int]:
            return dom_index.ancestors(bid, limit=10000)

        def _descendants(bid: int) -> list[int]:
            return dom_index.descendants(bid)

        def _chain_hidden(bid: int) -> bool:
            return dom_index.is_hidden(bid)

        def _dom_interactive(bid: int) -> bool:
            if _chain_hidden(bid):
                return False
            st = style_map.get(bid) or {}
            if st.get("cursor") == "pointer" and st.get("pointer-events") != "none":
                return True
            if bid in dom_clickable:
                lay = dom_layout.get(bid)
                if lay and lay[2] > 2 and lay[3] > 2:
                    return True
            return False

        # Prebuilt `for` -> [label bids] index (DOM order) for hidden-control
        # proxy binding below. Label *text* itself comes from
        # `dom_index.label_text_for` (single implementation); this index only
        # enumerates candidate proxy labels, preserving first-visible-wins.
        labels_by_for: dict[str, list[int]] = {}
        for _lbid, _lattrs in dom_attrs.items():
            if dom_node_name.get(_lbid) == "LABEL":
                _for = str(_lattrs.get("for") or "")
                if _for:
                    labels_by_for.setdefault(_for, []).append(_lbid)

        _fieldset_legend_cache: dict[int, str] = {}

        def _fieldset_legend_text(anc: int) -> str:
            # First <legend> descendant text of this fieldset (cached per
            # ancestor; shared by every control inside the fieldset).
            cached = _fieldset_legend_cache.get(anc)
            if cached is not None:
                return cached
            txt = ""
            for desc in _descendants(anc):
                if dom_node_name.get(desc) == "LEGEND":
                    txt = dom_index.aggregate_text(desc, max_depth=3, max_len=140)
                    break
            _fieldset_legend_cache[anc] = txt
            return txt

        def _dom_group_name(bid: int) -> str:
            attrs = dom_attrs.get(bid, {})
            for anc in _ancestors(bid):
                if dom_node_name.get(anc) == "FIELDSET":
                    txt = _fieldset_legend_text(anc)
                    if txt:
                        return txt
                    break
            # Generic question-stem heuristic for radio/checkbox groups only (never <option>).
            if dom_node_name.get(bid) == "INPUT" and str(attrs.get("type") or "").lower() in (
                "radio",
                "checkbox",
            ):
                stem = dom_index.control_group_name(bid)
                if stem:
                    return stem
            if dom_node_name.get(bid) == "INPUT" and attrs.get("name"):
                return sanitize_untrusted_text(attrs["name"], 80)
            return ""

        def _sidebar(bid: int) -> bool:
            return dom_index.is_sidebar(bid)

        def _scroll_container(bid: int) -> dict[str, Any] | None:
            return dom_index.nearest_scroll_container(bid)

        def _enrich(cand: dict[str, Any], bid_for_meta: int | None = None) -> dict[str, Any]:
            """Attach section / sidebar / scroll-container context used by grouped output."""
            meta_bid = int(bid_for_meta if bid_for_meta is not None else cand["backendNodeId"])
            extra = cand.setdefault("extra_handle", {})
            if "section_title" not in extra:
                section_title = dom_index.heading_before(meta_bid)
                if section_title:
                    extra["section_title"] = section_title
            if _sidebar(meta_bid):
                extra["sidebar"] = True
                cand["sidebar"] = True
            scroll_meta = _scroll_container(meta_bid)
            if scroll_meta is not None:
                extra.setdefault("scroll_container", scroll_meta)
            return cand

        ax_nodes = await cdp.get_full_ax_tree(session_id)

        # Also check child frames in `Page.getFrameTree` in case same-origin subframes weren't merged.
        # R19 item 4: reuse this capture's single frame-tree fetch (shared
        # with the offsets path via the PageDomIndex-attached cache, or an
        # explicit caller-supplied `frame_tree`) instead of a second call.
        seen_ax_ids = {str(n.get("nodeId")) for n in ax_nodes if n.get("nodeId") is not None}
        targets_map = getattr(cdp, "targets", None) or {}
        try:
            ftree = await self._frame_tree_for_capture(
                cdp, session_id, dom_index=dom_index, frame_tree=frame_tree
            )
            child_frames = (ftree.get("frameTree") or {}).get("childFrames") or []
            stack = list(child_frames)
            while stack:
                cf = stack.pop(0)
                cf_info = cf.get("frame") or {}
                cf_id = str(cf_info.get("id") or "")
                if cf_id and cf_id in targets_map:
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
                    except Exception as exc:
                        skipped_frames += 1
                        logger.warning(
                            "Same-origin subframe AX fetch failed (frame %s, session %s): %s",
                            cf_id,
                            session_id,
                            exc,
                        )
                for grand in cf.get("childFrames") or []:
                    stack.append(grand)
        except Exception as exc:
            skipped_frames += 1
            logger.warning("FrameTree subframe scan failed on session %s: %s", session_id, exc)

        # HITL pre-scan corpus (before candidate filtering so budget-truncated
        # CAPTCHA/2FA prompts are still seen). AX names/values capped, plus DOM
        # heading/label aggregates. Appended across frames within one observe()
        # (observe() resets the corpus before extracting the main frame).
        corpus_new: list[str] = []
        for node in ax_nodes:
            if node.get("ignored"):
                continue
            for field in ("name", "value"):
                txt = sanitize_untrusted_text((node.get(field) or {}).get("value"), 160)
                if txt:
                    corpus_new.append(txt)
        existing_corpus = self._last_hitl_corpus if isinstance(getattr(self, "_last_hitl_corpus", None), list) else []
        merged_corpus = (list(existing_corpus) + corpus_new)[:4000]
        if len(merged_corpus) < 4000:
            for bid, tag in dom_node_name.items():
                if tag in ("H1", "H2", "H3", "H4", "H5", "H6", "LABEL", "LEGEND") and not _chain_hidden(bid):
                    txt = dom_index.aggregate_text(bid, max_depth=3, max_len=160)
                    if txt:
                        merged_corpus.append(txt)
                        if len(merged_corpus) >= 4000:
                            break
        self._last_hitl_corpus = merged_corpus[:4000]

        # Hidden native controls recorded from DOM (never emitted directly).
        hidden_controls: list[dict[str, Any]] = []
        hidden_control_bids: set[int] = set()
        for bid, tag in dom_node_name.items():
            if tag != "INPUT":
                continue
            attrs = dom_attrs.get(bid, {})
            ctype = str(attrs.get("type") or "text").lower()
            if ctype not in ("radio", "checkbox", "file"):
                continue
            lay = dom_layout.get(bid)
            zero_sized = lay is None or lay[2] <= 2 or lay[3] <= 2
            if zero_sized or _chain_hidden(bid):
                hidden_controls.append(
                    {
                        "bid": bid,
                        "type": ctype,
                        "id": attrs.get("id") or "",
                        "name": attrs.get("name") or "",
                        "aria_label": sanitize_untrusted_text(attrs.get("aria-label"), 140),
                        "checked": (
                            bid in dom_index.live_checked
                            if dom_info.get("has_live_state")
                            else (bool(dom_index.live_checked.get(bid)) or "checked" in attrs)
                        ),
                        "disabled": "disabled" in attrs,
                    }
                )
                hidden_control_bids.add(bid)

        # AX indexes for descendant-text aggregation and radiogroup lookup.
        ax_by_id: dict[str, dict[str, Any]] = {}
        for node in ax_nodes:
            if node.get("nodeId") is not None:
                ax_by_id[str(node["nodeId"])] = node
        ax_children: dict[str, list[str]] = {}
        ax_text_by_id: dict[str, str] = {}
        for nid_str, node in ax_by_id.items():
            ax_children[nid_str] = [str(c) for c in (node.get("childIds") or [])]
            raw_r = str((node.get("role") or {}).get("value") or "")
            if raw_r in ("StaticText", "LabelText"):
                txt = sanitize_untrusted_text((node.get("name") or {}).get("value"), 140)
                if not txt:
                    txt = sanitize_untrusted_text((node.get("value") or {}).get("value"), 140)
                if txt:
                    ax_text_by_id[nid_str] = txt
        ax_parent: dict[str, str] = {}
        for nid_str, kids in ax_children.items():
            for kid in kids:
                ax_parent.setdefault(kid, nid_str)

        def _ax_group_name(node_id_str: str) -> str:
            cur = ax_parent.get(node_id_str or "")
            seen_g: set[str] = set()
            while cur and cur not in seen_g:
                seen_g.add(cur)
                anode = ax_by_id.get(cur) or {}
                arole = str((anode.get("role") or {}).get("value") or "")
                if arole == "radiogroup":
                    txt = sanitize_untrusted_text((anode.get("name") or {}).get("value"), 80)
                    if txt:
                        return txt
                cur = ax_parent.get(cur)
            return ""

        raw_candidates: list[dict[str, Any]] = []
        for order_idx, node in enumerate(ax_nodes):
            if node.get("ignored"):
                continue
            b_id = node.get("backendDOMNodeId")
            if not isinstance(b_id, int) or b_id <= 0:
                continue
            if b_id in hidden_control_bids or _chain_hidden(b_id):
                continue

            raw_role = str((node.get("role") or {}).get("value") or "")
            if raw_role in ("none", "InlineTextBox", "RootWebArea", "WebArea", "paragraph"):
                continue
            name = sanitize_untrusted_text((node.get("name") or {}).get("value"), 140)
            if len(name) < 2:
                nid_key = str(node["nodeId"]) if node.get("nodeId") is not None else ""
                agg = _aggregate_descendant_text(
                    ax_children, ax_text_by_id, nid_key, max_depth=3, max_len=140
                )
                if agg:
                    name = agg
            if len(name) < 2:
                # AX-name-less controls (notably radios/checkboxes) inherit `<label for>` or
                # ancestor-label text instead of being emitted as blank handles.
                label_txt = dom_index.label_text_for(b_id)
                if label_txt:
                    name = label_txt
            if len(name) < 2:
                agg_dom = dom_index.aggregate_text(b_id, max_depth=4, max_len=140)
                if agg_dom:
                    name = agg_dom

            dom_inter = _dom_interactive(b_id)
            if raw_role == "generic" and len(name) < 2 and not dom_inter:
                continue
            norm_role = "region" if raw_role == "generic" else AX_ROLE_MAP.get(raw_role, raw_role.lower())
            if raw_role == "generic" and dom_inter:
                # Clickable generic container (e.g. <div onclick>): actable like a button.
                norm_role = "button"

            val_raw = (node.get("value") or {}).get("value")
            val = sanitize_untrusted_text(str(val_raw), 120) if val_raw not in (None, "") else None

            props = {
                str(p.get("name")): (p.get("value") or {}).get("value")
                for p in (node.get("properties") or [])
                if isinstance(p, dict)
            }
            if props.get("hidden") is True:
                continue

            # listitem is interactive only per-instance (focusable / DOM clickable),
            # never role-wide; option/radio/switch are role-wide interactive.
            is_interactive = norm_role in INTERACTIVE_BROWSER_ROLES or bool(props.get("focusable")) or dom_inter
            is_landmark_text = (
                norm_role in ("heading", "text_block", "dialog", "region", "group", "cell", "icon_candidate")
                and len(name) >= 2
            )
            if norm_role == "listitem" and len(name) >= 2:
                # Text-bearing list item: keep as structure (viewport/budget gated later).
                is_landmark_text = True

            if not (is_interactive or is_landmark_text):
                continue
            if norm_role == "text_block" and not name:
                continue
            if not name and not is_interactive:
                continue
            if norm_role == "option" and not name and not props.get("focusable") and not dom_inter:
                # Unnamed, non-focusable options must not flood the budget.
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
            if dom_node_name.get(b_id) == "INPUT":
                dattrs = dom_attrs.get(b_id, {})
                # Live DOM state (`inputChecked`) is authoritative over stale AX props/attrs.
                if dom_info.get("has_live_state"):
                    states = [st for st in states if st != "checked"]
                    if b_id in dom_index.live_checked:
                        states.append("checked")
                elif "checked" not in states and (
                    bool(dom_index.live_checked.get(b_id)) or "checked" in dattrs
                ):
                    states.append("checked")
                if "disabled" in dattrs and "disabled" not in states:
                    states.append("disabled")

            extra_handle: dict[str, Any] = {}
            if norm_role in ("radio", "option", "checkbox", "switch"):
                group_name = _dom_group_name(b_id) or _ax_group_name(str(node.get("nodeId") or ""))
                if group_name:
                    extra_handle["group_name"] = group_name

            section_title = dom_index.heading_before(b_id)
            if section_title:
                extra_handle["section_title"] = section_title
            if _sidebar(b_id):
                extra_handle["sidebar"] = True
            scroll_meta = _scroll_container(b_id)
            if scroll_meta is not None:
                extra_handle["scroll_container"] = scroll_meta

            _cand_doc, _cand_real = _resolve_candidate_identity(b_id)
            fid = str(
                node.get("frameId")
                or node.get("_frameId")
                or _frame_id_for_doc(_cand_doc)
            )
            raw_candidates.append(
                {
                    "backendNodeId": b_id,
                    "real_backend_node_id": _cand_real,
                    "doc_index": _cand_doc,
                    "role": norm_role,
                    "name": name,
                    "value": val,
                    "states": states,
                    "frameId": fid,
                    "is_interactive": is_interactive,
                    "order": order_idx,
                    "focusable": bool(props.get("focusable")),
                    "extra_handle": extra_handle,
                    "sidebar": bool(extra_handle.get("sidebar")),
                    "_dom_tag": "",
                }
            )
            _enrich(raw_candidates[-1], b_id)

        # Composite (doc_index, real_bid) candidate index (R8 identity):
        # AX candidates carry real bids (doc resolved via
        # `_resolve_candidate_identity`, possibly `None` when the real bid
        # collides across snapshot documents), DOM candidates carry sharded
        # internal bids. Keying by the resolved composite — never the bare
        # bid — keeps same-bid candidates from different frames/documents
        # from silently sharing the first-registered entry in the
        # hidden-proxy binding and DOM-skip lookups below. Candidates whose
        # composite is ambiguous (multiple frame candidates for one DOM bid)
        # are only returned when the frame preference (doc 0 = the call
        # session's default frame, sub-documents = non-default frames)
        # narrows the pool to a unique candidate; otherwise the lookup
        # returns no/plus candidates and callers fall back to creating the
        # DOM candidate instead of sharing a possibly-wrong one.
        candidates_by_key: dict[tuple[int | None, int], list[dict[str, Any]]] = {}

        def _candidate_identity_key(cand: dict[str, Any]) -> tuple[int | None, int]:
            backend_cand = int(cand["backendNodeId"])
            real_cand = cand.get("real_backend_node_id")
            real_int = (
                int(real_cand)
                if isinstance(real_cand, int) and not isinstance(real_cand, bool)
                else backend_cand
            )
            if cand.get("_dom_tag"):
                # DOM-derived candidate: `backendNodeId` is the sharded
                # internal id, which uniquely identifies its document.
                return (int(_node_doc_map.get(backend_cand, 0)), real_int)
            # AX candidate (`_dom_tag` empty): it carries the *real* bid.
            # When that real bid maps to several snapshot internals, the
            # stored doc from `_resolve_candidate_identity` is biased to
            # the first internal's document, so key it ambiguous (doc=None)
            # and let lookup disambiguate by frame instead.
            if len(_real_to_internals.get(real_int) or []) > 1:
                return (None, real_int)
            doc_cand = cand.get("doc_index")
            if doc_cand is None or (
                isinstance(doc_cand, int) and not isinstance(doc_cand, bool)
            ):
                return (doc_cand, real_int)
            return _resolve_candidate_identity(backend_cand)

        _candidates_for_bid_cache: dict[int, list[dict[str, Any]]] = {}
        _candidates_cache_stats: dict[str, int] = {"hits": 0, "misses": 0, "invalidated_keys": 0}
        self._last_candidates_cache_stats = _candidates_cache_stats

        def _register_candidate(cand: dict[str, Any]) -> None:
            _identity = _candidate_identity_key(cand)
            candidates_by_key.setdefault(_identity, []).append(cand)
            # Per-key invalidation (was: clear the whole memo on every
            # registration): registering changes only lookups resolving to
            # this candidate's real bid — its own backend id, the real id,
            # and every snapshot internal sharing that real id (exact or
            # ambiguous (None, real) pools). All other memoized bids stay
            # valid, so repeated lookups on a warm cache do not recompute.
            _real_for_cand = int(_identity[1])
            for _stale_key in {
                int(cand["backendNodeId"]),
                _real_for_cand,
                *_real_to_internals.get(_real_for_cand, ()),
            }:
                if _candidates_for_bid_cache.pop(_stale_key, None) is not None:
                    _candidates_cache_stats["invalidated_keys"] += 1

        def _candidates_for_dom_bid(bid_value: int) -> list[dict[str, Any]]:
            _cache_key = int(bid_value)
            _hit = _candidates_for_bid_cache.get(_cache_key)
            if _hit is not None:
                _candidates_cache_stats["hits"] += 1
                return list(_hit)
            _candidates_cache_stats["misses"] += 1
            doc_b, real_b = _resolve_candidate_identity(int(bid_value))

            def _frame_preferred(
                pool: list[dict[str, Any]],
            ) -> list[dict[str, Any]]:
                if doc_b == 0:
                    return [
                        c
                        for c in pool
                        if str(c.get("frameId") or default_frame_id) == default_frame_id
                    ]
                if doc_b is not None:
                    return [
                        c
                        for c in pool
                        if str(c.get("frameId") or default_frame_id) != default_frame_id
                    ]
                return list(pool)

            exact = list(candidates_by_key.get((doc_b, real_b)) or [])
            if exact:
                result = exact if len(exact) == 1 else _frame_preferred(exact)
                _candidates_for_bid_cache[_cache_key] = list(result)
                return result
            if doc_b is None:
                _candidates_for_bid_cache[_cache_key] = []
                return []
            ambiguous = list(candidates_by_key.get((None, real_b)) or [])
            if not ambiguous:
                _candidates_for_bid_cache[_cache_key] = []
                return []
            result = _frame_preferred(ambiguous)
            _candidates_for_bid_cache[_cache_key] = list(result)
            return result

        def _candidate_for_dom_bid(bid_value: int) -> dict[str, Any] | None:
            found = _candidates_for_dom_bid(bid_value)
            return found[0] if len(found) == 1 else None

        for cand in raw_candidates:
            _register_candidate(cand)

        # --- Hidden-control proxy binding (universal, no class selectors) ---
        _control_role = {"radio": "radio", "checkbox": "checkbox", "file": "button"}
        for meta in hidden_controls:
            control_bid = int(meta["bid"])
            ctype = str(meta["type"])
            proxy_bid: int | None = None
            cid = str(meta.get("id") or "")
            if cid:
                for lbid in labels_by_for.get(cid, []):
                    if not _chain_hidden(lbid):
                        proxy_bid = lbid
                        break
            if proxy_bid is None:
                for anc in _ancestors(control_bid):
                    if dom_node_name.get(anc) == "LABEL" and not _chain_hidden(anc):
                        proxy_bid = anc
                        break
            if proxy_bid is None:
                for anc in _ancestors(control_bid):
                    if _chain_hidden(anc) or not _dom_interactive(anc):
                        continue
                    if sum(1 for d in _descendants(anc) if d in hidden_control_bids) == 1:
                        proxy_bid = anc
                        break
            if proxy_bid is None:
                continue

            existing = _candidate_for_dom_bid(proxy_bid)
            proxy_name = meta.get("aria_label") or ""
            if not proxy_name and existing and existing.get("name"):
                proxy_name = str(existing["name"])
            if not proxy_name:
                proxy_name = dom_index.aggregate_text(proxy_bid, max_depth=4, max_len=140)
            if not proxy_name:
                proxy_name = dom_index.label_text_for(control_bid)

            c_states: list[str] = []
            if meta.get("checked"):
                c_states.append("checked")
            if meta.get("disabled"):
                c_states.append("disabled")

            extra: dict[str, Any] = {
                "hidden_backendNodeId": control_bid,
                "control_type": ctype,
            }
            group_name = str(meta.get("name") or "") or _dom_group_name(control_bid)
            if group_name:
                extra["group_name"] = sanitize_untrusted_text(group_name, 80)

            if existing is not None:
                existing["role"] = _control_role[ctype]
                existing["is_interactive"] = True
                if not existing.get("name") and proxy_name:
                    existing["name"] = proxy_name
                for st_name in c_states:
                    if st_name not in existing["states"]:
                        existing["states"].append(st_name)
                existing.setdefault("extra_handle", {}).update(extra)
                _enrich(existing, control_bid)
            else:
                _proxy_doc, _proxy_real = _resolve_candidate_identity(proxy_bid)
                raw_candidates.append(
                    {
                        "backendNodeId": proxy_bid,
                        "real_backend_node_id": _proxy_real,
                        "doc_index": _proxy_doc,
                        "role": _control_role[ctype],
                        "name": proxy_name,
                        "value": None,
                        "states": c_states,
                        "frameId": _frame_id_for_doc(_proxy_doc),
                        "is_interactive": True,
                        "order": len(ax_nodes) + dom_index.order.get(proxy_bid, 0),
                        "focusable": False,
                        "extra_handle": extra,
                        "_dom_tag": dom_node_name.get(proxy_bid, ""),
                    }
                )
                _register_candidate(_enrich(raw_candidates[-1], control_bid))

        # --- DOM-only candidates: clickable containers + visible native inputs ---
        _real_roles = {
            "button", "link", "textbox", "checkbox", "radio", "switch",
            "combobox", "menuitem", "tab", "slider", "option", "treeitem",
        }
        _input_role = {
            "radio": "radio",
            "checkbox": "checkbox",
            "file": "button",
            "submit": "button",
            "button": "button",
            "reset": "button",
            "image": "button",
            "range": "slider",
        }
        drop_bids: set[int] = set()
        # R17 item 8: SELECT/TEXTAREA live values come from the same
        # `PageDomIndex.controls()` specs the markdown path renders
        # (inputValue, then value attr, then selected-option text).
        _control_specs_by_backend: dict[int, dict[str, Any]] | None = None
        for bid, tag in dom_node_name.items():
            if _candidates_for_dom_bid(bid) or bid in hidden_control_bids:
                continue
            if tag.upper() in ("#TEXT", "SCRIPT", "STYLE", "TEMPLATE", "NOSCRIPT", "HTML", "HEAD", "BODY", "TITLE", "META", "LINK", "BR"):
                continue
            if _chain_hidden(bid):
                continue
            lay = dom_layout.get(bid)
            attrs = dom_attrs.get(bid, {})

            if tag == "INPUT":
                if not lay or lay[2] <= 2 or lay[3] <= 2:
                    continue
                ctype = str(attrs.get("type") or "text").lower()
                if ctype == "hidden":
                    continue
                role = _input_role.get(ctype, "textbox")
                name = (
                    sanitize_untrusted_text(attrs.get("aria-label"), 140)
                    or sanitize_untrusted_text(attrs.get("placeholder"), 140)
                    or dom_index.label_text_for(bid)
                    or (sanitize_untrusted_text(attrs.get("value"), 140) if ctype in ("submit", "button", "reset") else "")
                    or sanitize_untrusted_text(attrs.get("name"), 140)
                )
                c_states = []
                if dom_info.get("has_live_state"):
                    if bid in dom_index.live_checked:
                        c_states.append("checked")
                elif bool(dom_index.live_checked.get(bid)) or "checked" in attrs:
                    c_states.append("checked")
                if "disabled" in attrs:
                    c_states.append("disabled")
                live_val = dom_index.live_value.get(bid, attrs.get("value"))
                extra_i: dict[str, Any] = {}
                if role in ("radio", "checkbox"):
                    group_name = _dom_group_name(bid)
                    if group_name:
                        extra_i["group_name"] = sanitize_untrusted_text(group_name, 120)
                    else:
                        stem = dom_index.control_group_name(bid)
                        if stem:
                            extra_i["group_name"] = stem
                _input_doc, _input_real = _resolve_candidate_identity(bid)
                cand_i = {
                    "backendNodeId": bid,
                    "real_backend_node_id": _input_real,
                    "doc_index": _input_doc,
                    "role": role,
                    "name": name,
                    "value": sanitize_untrusted_text(live_val, 120) or None,
                    "states": c_states,
                    "frameId": _frame_id_for_doc(_input_doc),
                    "is_interactive": True,
                    "order": len(ax_nodes) + dom_index.order.get(bid, 0),
                    "focusable": False,
                    "extra_handle": extra_i,
                    "_dom_tag": tag,
                }
                raw_candidates.append(cand_i)
                _register_candidate(_enrich(cand_i, bid))
                continue

            if tag in ("SELECT", "TEXTAREA"):
                if not lay or lay[2] <= 2 or lay[3] <= 2:
                    continue
                name = (
                    sanitize_untrusted_text(attrs.get("aria-label"), 140)
                    or sanitize_untrusted_text(attrs.get("placeholder"), 140)
                    or dom_index.label_text_for(bid)
                )
                if _control_specs_by_backend is None:
                    _control_specs_by_backend = {
                        int(spec.get("backend_node_id") or 0): spec
                        for spec in dom_index.controls().values()
                    }
                _spec_val = (_control_specs_by_backend.get(int(bid)) or {}).get("value")
                _live_val = sanitize_untrusted_text(_spec_val, 120) or None
                if _live_val is None and tag == "TEXTAREA":
                    # No inputValue/value attr: the text content is the value.
                    _live_val = dom_index.aggregate_text(bid, max_depth=3, max_len=120) or None
                _select_doc, _select_real = _resolve_candidate_identity(bid)
                cand_s = {
                    "backendNodeId": bid,
                    "real_backend_node_id": _select_real,
                    "doc_index": _select_doc,
                    "role": "combobox" if tag == "SELECT" else "textbox",
                    "name": name,
                    "value": _live_val,
                    "states": ["disabled"] if "disabled" in attrs else [],
                    "frameId": _frame_id_for_doc(_select_doc),
                    "is_interactive": True,
                    "order": len(ax_nodes) + dom_index.order.get(bid, 0),
                    "focusable": False,
                    "extra_handle": {},
                    "_dom_tag": tag,
                }
                raw_candidates.append(cand_s)
                _register_candidate(_enrich(cand_s, bid))
                continue

            if not lay or lay[2] <= 2 or lay[3] <= 2:
                continue
            if not _dom_interactive(bid):
                continue
            agg = dom_index.aggregate_text(bid, max_depth=4, max_len=140)
            if not agg:
                continue
            if tag == "LABEL":
                for_target = dom_index.ids.get(attrs.get("for") or "")
                if for_target is not None and _candidates_for_dom_bid(for_target):
                    continue  # real bound control already represented
            # A generic container inside an already-created container would duplicate it.
            if tag not in ("A", "BUTTON") and any(
                _candidates_for_dom_bid(a) for a in _ancestors(bid)
            ):
                continue
            desc_cands: list[dict[str, Any]] = []
            for d in _descendants(bid):
                desc_cands.extend(_candidates_for_dom_bid(d))
            if any(c["role"] in _real_roles or c.get("focusable") for c in desc_cands):
                continue  # real interactive descendant wins; avoid budget duplicates
            # Only non-focusable generic/text descendants inside: keep container,
            # drop those descendant duplicates.
            for c in desc_cands:
                drop_bids.add(int(c["backendNodeId"]))
            role = "link" if tag == "A" else "button"
            _dom_cand_doc, _dom_cand_real = _resolve_candidate_identity(bid)
            cand_d = {
                "backendNodeId": bid,
                "real_backend_node_id": _dom_cand_real,
                "doc_index": _dom_cand_doc,
                "role": role,
                "name": agg,
                "value": None,
                "states": ["disabled"] if "disabled" in attrs else [],
                "frameId": _frame_id_for_doc(_dom_cand_doc),
                "is_interactive": True,
                "order": len(ax_nodes) + dom_index.order.get(bid, 0),
                "focusable": False,
                "extra_handle": {},
                "_dom_tag": tag,
            }
            raw_candidates.append(cand_d)
            _register_candidate(_enrich(cand_d, bid))

        # Post-pass: a DOM-created generic container that ended up wrapping a real
        # interactive candidate (added after it in DOM order) loses to the real one.
        for cand in list(raw_candidates):
            dtag = str(cand.get("_dom_tag") or "")
            if not dtag or dtag in ("A", "BUTTON", "INPUT", "SELECT", "TEXTAREA"):
                continue
            cbid = int(cand["backendNodeId"])
            if cbid in drop_bids:
                continue
            for desc in _descendants(cbid):
                if any(
                    int(dc["backendNodeId"]) not in drop_bids
                    and (dc["role"] in _real_roles or dc.get("focusable"))
                    for dc in _candidates_for_dom_bid(desc)
                ):
                    drop_bids.add(cbid)
                    break

        if drop_bids:
            raw_candidates = [c for c in raw_candidates if int(c["backendNodeId"]) not in drop_bids]

        vp_w = float(getattr(calibration, "css_viewport_width", 0) or 0)
        vp_h = float(getattr(calibration, "css_viewport_height", 0) or 0)

        def _layout_in_viewport(cand: dict[str, Any]) -> bool | None:
            lay_c = dom_layout.get(int(cand["backendNodeId"]))
            if not lay_c:
                return None
            if vp_h <= 0:
                return None
            fid_c = str(cand.get("frameId") or default_frame_id)
            _fx, fy_c = frame_offsets.get(fid_c, (0.0, 0.0))
            y_doc = lay_c[1] + base_offset[1] + fy_c
            return (y_doc + lay_c[3] > scroll_y) and (y_doc < scroll_y + vp_h)

        total_candidates = len(raw_candidates)
        in_viewport_candidates = sum(1 for c in raw_candidates if _layout_in_viewport(c) is True)

        def _shortlist_key(cand: dict[str, Any]) -> tuple[int, int, int]:
            lv = _layout_in_viewport(cand)
            if lv is True:
                vp_rank = 0
            elif lv is False:
                vp_rank = 2
            else:
                vp_rank = 1  # layout unknown: interactive-first fallback tier
            return (vp_rank, 0 if cand["is_interactive"] else 1, int(cand.get("order", 0)))

        raw_candidates.sort(key=_shortlist_key)
        # Sidebar budget: boilerplate candidates may consume at most 20% of the budget so a
        # fixed question index can never starve the actual form. Main-content candidates are
        # shortlisted first, then a small sidebar slice.
        side_candidates = [c for c in raw_candidates if c.get("sidebar")]
        main_candidates = [c for c in raw_candidates if not c.get("sidebar")]
        shortlist = main_candidates[: max_candidates * 2]
        shortlist.extend(side_candidates[: max(2, sidebar_cap * 2)])

        # Batch-pipeline `DOM.getBoxModel` over pipe CDP (~3-6 ms total for ~80 nodes);
        # R23 item 4: session-main-doc candidates with a snapshot layout box
        # skip the live fetch entirely (see `_snapshot_box_for`).
        # Fusion boxes are keyed by (frame session, frameId, doc_index,
        # real backend id): DOM candidates carry doc-sharded internal bids
        # (synthetic on cross-document collision) while AX candidates carry
        # real ids, so the fetch always uses the resolved real bid and the
        # dedup set below never merges two documents' same-bid elements. A
        # frameId mapping to a known target session (OOPIF) is fetched on
        # that session; anything else (main doc / same-origin subframe)
        # stays on this call's session, flagged in coverage warnings when it
        # is a sub-document/foreign frame. Coordinate convention: the caller's
        # frame_offsets calibration (same-session vs OOPIF) is applied to
        # the returned viewport box in _append_element; the DOMSnapshot
        # info.frame_offset main-doc synthesis is NOT applied here, so the
        # two paths never double-offset.
        sem = asyncio.Semaphore(24)
        _target_sessions = getattr(cdp, "target_to_session", None) or {}

        # R23 item 4: snapshot-first boxing for the shortlist. Candidates in
        # this session's main document (doc 0, default frame, call session)
        # with an unambiguous DOMSnapshot layout rect reuse that rect
        # (converted doc -> session viewport by subtracting the session
        # scroll) instead of a `DOM.getBoxModel` round-trip each — at
        # max_elements=120 the live batch was ~288 calls, while click-time
        # `prepare_element_for_action` still re-resolves the exact live box.
        # Candidates without a usable snapshot box (AX-only / no layout /
        # zero-size rect) and sub-document candidates keep the live fetch:
        # for doc>0 the snapshot rect is in the node's own document, which
        # does not compose with `_append_element`'s calibrated eff_offset
        # the way a live box does, so those stay live by design.
        _own_session_scroll_y_cache: list[float | None] = [None]
        _own_session_scroll_y_done = False

        def _own_session_scroll_y() -> float | None:
            """This (child) session's own doc-0 scrollTop, or None if unknown."""
            nonlocal _own_session_scroll_y_done
            if _own_session_scroll_y_done:
                return _own_session_scroll_y_cache[0]
            _own_session_scroll_y_done = True
            _scroll_rects = getattr(dom_index, "scroll_rects", {}) or {}
            for _rbid, _sr in _scroll_rects.items():
                if int(_node_doc_map.get(int(_rbid), 0)) != 0:
                    continue
                if str(dom_index.node_tag(int(_rbid)) or "").upper() in ("HTML", "BODY"):
                    if isinstance(_sr, (list, tuple)) and len(_sr) >= 2:
                        _own_session_scroll_y_cache[0] = float(_sr[1])
                        return _own_session_scroll_y_cache[0]
            return None

        def _snapshot_box_for(
            cand: dict[str, Any], doc_idx_c: Any, fid_c: str, box_session: str
        ) -> list[float] | None:
            """Session-viewport box from DOMSnapshot layout, or None (-> live)."""
            if doc_idx_c != 0 or fid_c != str(default_frame_id or ""):
                return None
            if box_session != session_id:
                return None
            _bid_c = int(cand["backendNodeId"])
            _internal: int | None = None
            if _bid_c in dom_layout and int(_node_doc_map.get(_bid_c, 1)) == 0:
                _internal = _bid_c
            else:
                _real_c = cand.get("real_backend_node_id")
                _real_int = int(_real_c) if isinstance(_real_c, int) and _real_c > 0 else _bid_c
                _internals = [
                    _i
                    for _i in _real_to_internals.get(_real_int, [])
                    if int(_node_doc_map.get(int(_i), 1)) == 0 and int(_i) in dom_layout
                ]
                if len(_internals) == 1:
                    _internal = int(_internals[0])
                else:
                    return None  # AX-only / ambiguous: live fetch below
            if _internal is None:
                return None
            _rect = dom_layout.get(_internal)
            if not _rect or len(_rect) < 4 or float(_rect[2]) <= 0 or float(_rect[3]) <= 0:
                return None  # no box / zero-size snapshot box: live fetch
            if float(base_offset[0]) == 0.0 and float(base_offset[1]) == 0.0:
                _sess_scroll = float(scroll_y or 0.0)
            else:
                # OOPIF child-session extract: the `scroll_y` caller param is
                # the *main* session's scroll, so derive this session's own
                # from its snapshot root scrollRect (None -> live fetch).
                _sess_scroll_opt = _own_session_scroll_y()
                if _sess_scroll_opt is None:
                    return None
                _sess_scroll = float(_sess_scroll_opt)
            return [
                float(_rect[0]),
                float(_rect[1]) - _sess_scroll,
                float(_rect[2]),
                float(_rect[3]),
            ]

        async def _fetch_box(cand: dict[str, Any]) -> tuple[dict[str, Any], list[float] | None]:
            async with sem:
                fid_c = str(cand.get("frameId") or default_frame_id)
                cand["frameId"] = fid_c
                real_bid_c = cand.get("real_backend_node_id")
                if not isinstance(real_bid_c, int) or isinstance(real_bid_c, bool) or real_bid_c <= 0:
                    _doc_c, real_bid_c = _resolve_candidate_identity(int(cand["backendNodeId"]))
                    cand["real_backend_node_id"] = real_bid_c
                    cand.setdefault("doc_index", _doc_c)
                if "doc_index" not in cand:
                    cand["doc_index"] = _resolve_candidate_identity(int(cand["backendNodeId"]))[0]
                doc_idx_c = cand.get("doc_index")
                frame_session = (
                    _target_sessions.get(fid_c) if isinstance(_target_sessions, dict) else None
                )
                box_session = str(frame_session) if frame_session else session_id
                cand["_box_session_id"] = box_session
                cand["_box_frame_session_explicit"] = bool(frame_session)
                cand["_fusion_key"] = (box_session, fid_c, doc_idx_c, int(real_bid_c))
                if not frame_session and fid_c != default_frame_id:
                    cand["_box_frame_session_unresolved"] = True
                if doc_idx_c is None:
                    cand["_box_doc_ambiguous"] = True
                _snap_box = _snapshot_box_for(cand, doc_idx_c, fid_c, box_session)
                if _snap_box is not None:
                    cand["_box_source"] = "snapshot"
                    return (cand, _snap_box)
                cand["_box_source"] = "live"
                try:
                    res = await cdp.get_box_model(box_session, backend_node_id=int(real_bid_c))
                    model = res.get("model") or {}
                    quad = model.get("border") or model.get("content") or []
                    return (cand, _quad_to_bbox(quad))
                except Exception:
                    return (cand, None)

        box_results = await asyncio.gather(*(_fetch_box(c) for c in shortlist))

        fusion_box_warnings: list[str] = []
        _unresolved_cands = [c for c in shortlist if c.get("_box_frame_session_unresolved")]
        if _unresolved_cands:
            fusion_box_warnings.append(
                f"{len(_unresolved_cands)} fusion candidate(s) had a frameId with no "
                "resolvable target session; DOM.getBoxModel used the call session "
                "(main-session fallback)"
            )
        _ambiguous_cands = [c for c in shortlist if c.get("_box_doc_ambiguous")]
        if _ambiguous_cands:
            fusion_box_warnings.append(
                f"{len(_ambiguous_cands)} fusion candidate(s) have a backend id present "
                "in multiple snapshot documents with no frame/doc resolution; the box "
                "was fetched by (session, real backend id) and may belong to another "
                "document"
            )
        _subdoc_cands = [
            c
            for c in shortlist
            if isinstance(c.get("doc_index"), int)
            and not isinstance(c.get("doc_index"), bool)
            and int(c["doc_index"]) > 0
            and not c.get("_box_frame_session_explicit")
        ]
        if _subdoc_cands:
            fusion_box_warnings.append(
                f"{len(_subdoc_cands)} fusion candidate(s) belong to a sub-document "
                "without a distinct frame session; DOM.getBoxModel used the call "
                "session with the real backend id (synthetic cross-document bid "
                "collisions may share a box; real Chrome backend ids are unique "
                "per session)"
            )
        _doc_frame_fallback_cands = [
            c
            for c in shortlist
            if isinstance(c.get("doc_index"), int)
            and not isinstance(c.get("doc_index"), bool)
            and int(c["doc_index"]) > 0
            and int(c["doc_index"]) not in _doc_frame_map
        ]
        if _doc_frame_fallback_cands:
            fusion_box_warnings.append(
                f"{len(_doc_frame_fallback_cands)} fusion candidate(s) belong to a "
                "sub-document with no doc->frame mapping; frameId fell back to "
                "the default frame and its frame offset calibration was skipped"
            )

        elements: list[UIElement] = []
        seen_backends: set[tuple[Any, ...]] = set()
        sidebar_shown = 0

        def _append_element(cand: dict[str, Any], vbox: list[float] | None) -> bool:
            nonlocal sidebar_shown
            if vbox is None:
                return False
            vx, vy, vw, vh = vbox
            # Filter 0x0 / 1x1 pixel tracking & prompt-injection bait or extreme negative off-canvas traps
            if vw <= 2.0 or vh <= 2.0 or vx < -2000.0 or vy < -2000.0:
                return False
            b_id = int(cand["backendNodeId"])
            fid = str(cand.get("frameId") or default_frame_id)
            fusion_key = cand.get("_fusion_key") or (
                str(cand.get("_box_session_id") or session_id),
                fid,
                cand.get("doc_index"),
                int(cand.get("real_backend_node_id") or b_id),
            )
            if fusion_key in seen_backends:
                return False
            is_side = bool(cand.get("sidebar"))
            if is_side and sidebar_shown >= sidebar_cap:
                return False
            if len(elements) >= max_candidates:
                return False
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
                return False
            if view == "viewport" and is_offscreen:
                return False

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
            # R24 coord provenance: describes the coordinate space of the
            # live box `prepare_element_for_action` re-queries on the handle
            # session, so prepare can decide whether the stored calibrated
            # `eff_offset` applies (see prepare). Cross-session boxes (child
            # extract base offset, or a box fetched on a resolved OOPIF
            # session) are `oopif_session`; a same-session subframe in the
            # calibrated-local branch (eff non-zero) and snapshot-sourced
            # boxes are `dom_snapshot_local`; everything else on the main
            # session is already main-document coords (`live_main_document`).
            _box_session_h = str(cand.get("_box_session_id") or session_id)
            if (
                float(base_offset[0]) != 0.0
                or float(base_offset[1]) != 0.0
                or _box_session_h != str(session_id)
            ):
                _coord_prov = "oopif_session"
            elif (
                float(eff_offset[0]) != 0.0
                or float(eff_offset[1]) != 0.0
                or cand.get("_box_source") == "snapshot"
            ):
                _coord_prov = "dom_snapshot_local"
            else:
                _coord_prov = "live_main_document"
            handle: dict[str, Any] = {
                "backendNodeId": b_id,
                "sessionId": str(cand.get("_box_session_id") or session_id),
                "frameId": fid,
                "frameOffsetCss": [round(eff_offset[0], 2), round(eff_offset[1], 2)],
                "coord_provenance": _coord_prov,
            }
            _real_bid_h = cand.get("real_backend_node_id")
            if (
                isinstance(_real_bid_h, int)
                and not isinstance(_real_bid_h, bool)
                and _real_bid_h > 0
                and _real_bid_h != b_id
            ):
                handle["realBackendNodeId"] = int(_real_bid_h)
            _doc_h = cand.get("doc_index")
            if isinstance(_doc_h, int) and not isinstance(_doc_h, bool) and _doc_h > 0:
                handle["docIndex"] = int(_doc_h)
            for hk, hv in (cand.get("extra_handle") or {}).items():
                handle.setdefault(hk, hv)
            # R12: fusion-path hidden-control proxies (visible label emitted
            # for a hidden native, `hidden_backendNodeId` in extra_handle)
            # get the same explicit proxy marking as control-spec elements.
            # `proxy_backend_node_id` is the label's real CDP bid (the
            # candidate's real id; `b_id` itself is the internal emit bid).
            if handle.get("hidden_backendNodeId") is not None:
                handle["label_proxy"] = True
                handle["emit_bid"] = int(b_id)
                handle["proxy_backend_node_id"] = int(_real_bid_h) if (
                    isinstance(_real_bid_h, int) and not isinstance(_real_bid_h, bool) and _real_bid_h > 0
                ) else int(b_id)
            seen_backends.add(fusion_key)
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
                    backend_handle=handle,
                )
            )
            if is_side:
                sidebar_shown += 1
            return True

        main_results = [(c, v) for c, v in box_results if not c.get("sidebar")]
        side_results = [(c, v) for c, v in box_results if c.get("sidebar")]
        reserved_sidebar = min(sidebar_cap, len(side_results))
        main_budget = max(1, max_candidates - reserved_sidebar)

        # Phase 1: main content first (never crowded out by a fixed sidebar).
        main_pos = 0
        while main_pos < len(main_results) and len(elements) < main_budget:
            _append_element(*main_results[main_pos])
            main_pos += 1
        # Phase 2: up to 20% sidebar budget.
        for cand, vbox in side_results:
            if sidebar_shown >= sidebar_cap or len(elements) >= max_candidates:
                break
            _append_element(cand, vbox)
        # Phase 3: top up any remaining budget with the rest of the main content.
        while main_pos < len(main_results) and len(elements) < max_candidates:
            _append_element(*main_results[main_pos])
            main_pos += 1

        elements.sort(
            key=lambda e: (
                1 if "offscreen" in e.states else 0,
                e.bbox_screen[1] // 16,
                e.bbox_screen[0],
            )
        )
        coverage: dict[str, Any] = {
            "total_candidates": total_candidates,
            "ax_nodes": len(ax_nodes),
            "in_viewport_candidates": in_viewport_candidates,
            "shown": len(elements),
            "truncated": max(0, total_candidates - len(elements)),
            "doc_height": doc_height,
            "scroll_y": float(scroll_y or 0.0),
            "viewport_w": vp_w if vp_w > 0 else None,
            "viewport_h": vp_h if vp_h > 0 else None,
            "skipped_frames": int(skipped_frames),
            "shortlisted": len(shortlist),
            "sidebar_shown": sidebar_shown,
            "sidebar_cap": sidebar_cap,
            "sidebar_candidates": len(side_candidates),
            "main_candidates": len(main_candidates),
            "scroll_containers": scroll_containers,
            "scroll_height": doc_height,
            "fusion_box_warnings": fusion_box_warnings,
            "fusion_multi_doc_candidates": len(_subdoc_cands),
            "fusion_unresolved_frame_sessions": len(_unresolved_cands),
            "fusion_doc_frame_fallbacks": len(_doc_frame_fallback_cands),
        }
        return (elements, coverage)

    # ------------------------------------------------------------------
    # Phase-2 unified observation: markdown reading, grouped browser tree & ui_find
    # ------------------------------------------------------------------

    @property
    def last_page_snapshot_id(self) -> str | None:
        """Adapter-local id of the latest `observe_page` snapshot (for `diff` baselines)."""
        return self._page_snapshot_id

    def _reset_ref_registry(self) -> str:
        self._ref_elements = []
        self._ref_by_id = {}
        self._ref_by_backend = {}
        self._ref_counter = 0
        self._ref_find_keys: dict[str, str] = {}
        self._page_snapshot_id = f"bsnap_{uuid.uuid4().hex[:10]}"
        return self._page_snapshot_id

    @staticmethod
    def _document_key_for_index(index: PageDomIndex, url: str = "") -> tuple[str, Any]:
        root_bid = getattr(index, "document_root_bid", None)
        if root_bid:
            return ("bid", int(root_bid))
        return ("url", str(url or ""))

    def _note_ref_document(self, index: PageDomIndex, url: str = "") -> None:
        self._ref_document_key = self._document_key_for_index(index, url)

    def _invalidate_refs_if_document_changed(self, index: PageDomIndex, url: str = "") -> None:
        """Drop the ref registry when the document identity changed (navigation).

        Backend ids repeat across documents, so without this a post-navigation
        `ui_find` (before any new `observe`) could resurrect stale elements
        from the previous page via `_ref_by_backend`. Same-document calls
        keep reusing the registry untouched.
        """
        key = self._document_key_for_index(index, url)
        if self._ref_document_key is not None and key != self._ref_document_key:
            self._reset_ref_registry()
        self._ref_document_key = key

    def _register_element(self, element: UIElement) -> str:
        """Register an element into the current ref registry (`@eN` == index N-1)."""
        if not element.ref:
            self._ref_counter += 1
            element.ref = f"@e{self._ref_counter}"
        else:
            match = re.match(r"^@e(\d+)$", element.ref)
            if match:
                self._ref_counter = max(self._ref_counter, int(match.group(1)))
        self._ref_elements.append(element)
        self._ref_by_id[element.ref] = element
        handle = element.backend_handle or {}
        sid = str(handle.get("sessionId") or "")
        for key in ("backendNodeId", "input_backendNodeId", "hidden_backendNodeId"):
            node_bid = handle.get(key)
            if sid and isinstance(node_bid, int) and node_bid > 0:
                self._ref_by_backend.setdefault((sid, node_bid), element.ref)
        return element.ref

    def current_ref_elements(self) -> list[UIElement]:
        """Authoritative element list of the current snapshot (daemon should store it verbatim)."""
        return list(self._ref_elements)

    def lookup_ref(self, ref: str) -> UIElement | None:
        key = str(ref or "").strip()
        if key and not key.startswith("@"):
            key = f"@{key}"
        return self._ref_by_id.get(key)

    # -- CDP plumbing -------------------------------------------------------

    async def _capture_snapshot(
        self,
        cdp: PipeCDPClient,
        session_id: str,
    ) -> tuple[dict[str, Any], tuple[str, ...]]:
        """Capture a DOMSnapshot with the rich computed-styles set (legacy clients fall back)."""
        try:
            snap = await cdp.capture_dom_snapshot(
                session_id, computed_styles=list(BROWSER_RICH_STYLE_KEYS)
            )
            return (snap, BROWSER_RICH_STYLE_KEYS)
        except TypeError:
            snap = await cdp.capture_dom_snapshot(session_id)
            return (snap, _DOM_SNAPSHOT_STYLE_KEYS)

    async def _resolve_page_session(
        self,
        cdp: PipeCDPClient,
        targets_cache: dict[str, Any] | None = None,
    ) -> tuple[str | None, str | None, dict[str, Any]]:
        try:
            tid, sid, tinfo = await self._ensure_active_page_session(cdp, targets_cache=targets_cache)
            return (str(tid), str(sid), tinfo or {})
        except Exception as exc:
            logger.debug("active page session fallback: %s", exc)
            tid = self.active_target_id
            target_to_session = getattr(cdp, "target_to_session", None) or {}
            sid = target_to_session.get(tid) if tid else None
            if sid is None and isinstance(target_to_session, dict) and target_to_session:
                tid, sid = next(iter(target_to_session.items()))
            return (tid, str(sid) if sid else None, {})

    async def _page_geometry(self, cdp: PipeCDPClient, session_id: str) -> dict[str, Any]:
        """Real document scroll offset / viewport / content height (zero-JS `Page.getLayoutMetrics`)."""
        geo: dict[str, Any] = {
            "scroll_y": 0.0,
            "scroll_height": None,
            "doc_height": None,
            "viewport_w": None,
            "viewport_h": None,
            "layout_metrics": {},
        }
        try:
            metrics = await cdp.get_layout_metrics(session_id)
        except Exception as exc:
            logger.debug("layout metrics unavailable: %s", exc)
            return geo
        if not isinstance(metrics, dict):
            return geo
        geo["layout_metrics"] = metrics
        visual = metrics.get("cssVisualViewport") or metrics.get("visualViewport") or {}
        layout = metrics.get("cssLayoutViewport") or metrics.get("layoutViewport") or {}
        content = metrics.get("cssContentSize") or metrics.get("contentSize") or {}
        # `pageY` (never `offsetY` alone) is the real main-document scroll offset; offsetY is
        # the visual-viewport pinch-zoom offset and stays 0 for normal desktop pages.
        try:
            geo["scroll_y"] = float(
                layout.get("pageY") or visual.get("pageY") or visual.get("offsetY") or 0.0
            )
        except (TypeError, ValueError):
            geo["scroll_y"] = 0.0
        try:
            vw = float(visual.get("clientWidth") or layout.get("clientWidth") or 0.0)
            vh = float(visual.get("clientHeight") or layout.get("clientHeight") or 0.0)
        except (TypeError, ValueError):
            vw = vh = 0.0
        if vw > 0:
            geo["viewport_w"] = vw
        if vh > 0:
            geo["viewport_h"] = vh
        try:
            doc_h = float(content.get("height") or 0.0)
        except (TypeError, ValueError):
            doc_h = 0.0
        if doc_h > 0:
            geo["doc_height"] = doc_h
            geo["scroll_height"] = doc_h
        return geo

    async def _safe_calibration(self, layout_metrics: dict[str, Any]) -> BrowserViewportCalibration:
        chrome_win: dict[str, Any] | None = None
        try:
            chrome_win = await self.sway.find_chrome_window(self.launcher.pid)
        except Exception:
            chrome_win = None
        return self.coords.calibrate_browser_viewport(
            chrome_window=chrome_win,
            layout_metrics=layout_metrics,
        )

    async def _cached_url_title(
        self,
        cdp: PipeCDPClient,
        tid: str | None,
        targets_cache: dict[str, Any] | None = None,
    ) -> tuple[str, str]:
        url = ""
        title = ""
        try:
            # Reuse the same observation call's Target.getTargets snapshot
            # when supplied; only fetch (once) when no cache was populated.
            infos = targets_cache.get("infos") if targets_cache is not None else None
            if infos is None:
                await self._get_page_targets(cdp, cache=targets_cache)
                infos = targets_cache.get("infos") if targets_cache is not None else None
            info: dict[str, Any] = {}
            for candidate in infos or []:
                if isinstance(candidate, dict) and candidate.get("targetId") == tid:
                    info = candidate
                    break
            if not info:
                info = (getattr(cdp, "targets", None) or {}).get(tid or "") or {}
            url = str(info.get("url") or "")
            title = sanitize_untrusted_text(info.get("title"), 140)
        except Exception:
            pass
        return (url, title)

    async def _load_page_index(self, cdp: PipeCDPClient, session_id: str) -> PageDomIndex:
        snap, style_keys = await self._capture_snapshot(cdp, session_id)
        index = PageDomIndex(_parse_dom_snapshot_info(snap, style_keys))
        self._remember_page_index(index)
        return index

    def _element_from_control_spec(
        self,
        spec: dict[str, Any],
        *,
        sid: str,
        geo: dict[str, Any],
        calibration: BrowserViewportCalibration | None,
        frame_id: str = "",
    ) -> UIElement:
        """Build a clickable `UIElement` from a `PageDomIndex` control spec (live bbox approximation)."""
        scroll_y = float(geo.get("scroll_y") or 0.0)
        rect = spec.get("bbox_doc")
        vp: list[float] = [0.0, 0.0, 0.0, 0.0]
        if rect:
            vp = [float(rect[0]), float(rect[1]) - scroll_y, float(rect[2]), float(rect[3])]
        screen: list[int] = [int(round(vp[0])), int(round(vp[1])), max(1, int(vp[2])), max(1, int(vp[3]))]
        is_offscreen = True
        if rect and calibration is not None:
            screen, is_offscreen = self.coords.cdp_viewport_to_screen(
                bbox_viewport=vp,
                frame_offset_css=(0.0, 0.0),
                calibration=calibration,
            )
        elif rect:
            vp_h = float(geo.get("viewport_h") or 0.0)
            vp_w = float(geo.get("viewport_w") or 0.0)
            cy = vp[1] + vp[3] * 0.5
            cx = vp[0] + vp[2] * 0.5
            is_offscreen = not (
                vp[2] > 0
                and vp[3] > 0
                and (vp_w <= 0 or 0 <= cx <= vp_w)
                and (vp_h <= 0 or 0 <= cy <= vp_h)
            )
        input_bid = int(spec.get("backend_node_id") or 0)
        emit_bid = int(spec.get("emit_bid") or input_bid)
        _frame_off = spec.get("frame_offset") or [0.0, 0.0]
        # R24 coord provenance (see `_append_element` / prepare): a spec on
        # a foreign (OOPIF child) session is `oopif_session`; main-session
        # specs are `live_main_document` — the stored `frameOffsetCss` here
        # is the raw `PageDomIndex` synthesis already baked into `bbox_doc`
        # (not a calibrated eff), and the R23 premise is that a main-session
        # live box is already main-document coords, so it must not be
        # re-added at prepare time.
        _main_sid_spec: str | None = None
        _cdp_spec = getattr(getattr(self, "launcher", None), "cdp", None)
        _t2s_spec = getattr(_cdp_spec, "target_to_session", None)
        _active_spec = getattr(self, "active_target_id", None)
        if isinstance(_t2s_spec, dict) and _active_spec:
            _main_sid_spec = _t2s_spec.get(str(_active_spec))
        if _main_sid_spec is not None and str(sid) != str(_main_sid_spec):
            _coord_prov_spec = "oopif_session"
        elif spec.get("geometry_unknown") and spec.get("session_id") and (
            spec.get("frame_id") or frame_id
        ):
            _coord_prov_spec = "oopif_session"
        else:
            _coord_prov_spec = "live_main_document"
        handle: dict[str, Any] = {
            "backendNodeId": emit_bid,
            "sessionId": sid,
            "frameId": frame_id,
            "frameOffsetCss": [float(_frame_off[0]), float(_frame_off[1])],
            "coord_provenance": _coord_prov_spec,
            "control_type": spec.get("role"),
            "source": "dom_snapshot",
        }
        if spec.get("real_backend_node_id") is not None:
            handle["realBackendNodeId"] = int(spec["real_backend_node_id"])
        if spec.get("doc_index"):
            handle["docIndex"] = int(spec["doc_index"])
        if input_bid and input_bid != emit_bid:
            handle["input_backendNodeId"] = input_bid
            if spec.get("hidden_native"):
                handle["hidden_backendNodeId"] = input_bid
        # R12 label-proxy contract: a hidden native promoted to a visible
        # <label> is emitted at the label, so prepare/drift/scroll must use
        # the label's real bid (`proxy_backend_node_id`), never the hidden
        # input's `realBackendNodeId` (0x0 box; kept only for checked/value
        # readback via `input_backendNodeId`/`hidden_backendNodeId`).
        _is_label_proxy = bool(spec.get("label_proxy")) or (
            bool(spec.get("hidden_native")) and emit_bid != input_bid
        )
        if _is_label_proxy:
            _emit_real = spec.get("emit_real_backend_node_id")
            handle["label_proxy"] = True
            handle["emit_bid"] = int(emit_bid)
            handle["proxy_backend_node_id"] = (
                int(_emit_real)
                if isinstance(_emit_real, int) and not isinstance(_emit_real, bool) and _emit_real > 0
                else int(emit_bid)
            )
        # P2-9: ui_find stamps `geometry_unknown` on specs whose geometry is
        # not from the main DOMSnapshot (child-session AX-only entries carry
        # `bbox_doc=None`): their bbox_screen stays the [0, 0, 1, 1]
        # placeholder from the no-rect path above and must not pose as a
        # measured coordinate (prepare/click re-resolves the live box).
        if spec.get("geometry_unknown"):
            handle["geometry_unknown"] = True
        for key in ("group_name", "section_title"):
            if spec.get(key):
                handle[key] = spec[key]
        states: list[str] = []
        if spec.get("checked") and spec.get("role") in ("checkbox", "radio", "switch"):
            states.append("checked")
        if spec.get("disabled"):
            states.append("disabled")
        if spec.get("geometry_unknown"):
            states.append("geometry_unknown")
        if is_offscreen:
            states.append("offscreen")
        return UIElement(
            ref="",
            source=ElementSource.CDP_AX.value,
            role=str(spec.get("role") or "textbox"),
            name=str(spec.get("name") or ""),
            value=spec.get("value"),
            states=states,
            bbox_screen=list(screen),
            bbox_viewport=[round(v, 2) for v in vp],
            center=[screen[0] + screen[2] // 2, screen[1] + screen[3] // 2],
            confidence=1.0,
            backend_handle=handle,
        )

    # -- snapshot history & diff -------------------------------------------

    @staticmethod
    def _element_key(element: UIElement) -> str:
        handle = element.backend_handle or {}
        bid = handle.get("backendNodeId")
        sid = str(handle.get("sessionId") or "")
        if bid is not None:
            return f"{sid}|{bid}"
        return f"{element.source}|{element.role}|{element.name[:60]}|{element.bbox_screen}"

    @staticmethod
    def _element_record(element: UIElement) -> dict[str, Any]:
        return {
            "ref": element.ref,
            "role": element.role,
            "name": element.name,
            "value": element.value,
            "states": sorted(s for s in (element.states or []) if s != "offscreen"),
        }

    def _record_page_snapshot(
        self,
        snapshot_id: str,
        *,
        url: str,
        elements: list[UIElement],
        markdown_lines: list[str] | None = None,
    ) -> None:
        records: dict[str, dict[str, Any]] = {}
        for element in elements:
            records[self._element_key(element)] = self._element_record(element)
        self._page_snapshots[snapshot_id] = {
            "created": time.time(),
            "url": url,
            "elements": records,
            "markdown_lines": list(markdown_lines or []),
        }
        while len(self._page_snapshots) > 8:
            self._page_snapshots.popitem(last=False)

    def _diff_elements(
        self,
        base_snapshot_id: str | None,
        elements: list[UIElement],
    ) -> tuple[dict[str, Any], list[UIElement]]:
        """Node-level +/~/- diff against a stored snapshot (changed = name/value/state, not bbox)."""
        base = self._page_snapshots.get(str(base_snapshot_id or ""))
        current = {self._element_key(el): el for el in elements}
        if base is None:
            payload = {
                "base_snapshot_id": base_snapshot_id,
                "error": "unknown or expired base_snapshot_id",
                "added": [self._element_record(el) for el in elements],
                "changed": [],
                "removed": [],
                "removed_lines": [],
                "counts": {"added": len(elements), "changed": 0, "removed": 0},
            }
            for el in elements:
                el.backend_handle["diff"] = "+"
            return (payload, list(elements))
        base_records: dict[str, dict[str, Any]] = base.get("elements") or {}
        added: list[dict[str, Any]] = []
        changed: list[dict[str, Any]] = []
        removed: list[dict[str, Any]] = []
        display: list[UIElement] = []
        for key, el in current.items():
            record = self._element_record(el)
            prev = base_records.get(key)
            if prev is None:
                el.backend_handle["diff"] = "+"
                added.append(record)
                display.append(el)
                continue
            delta: dict[str, Any] = {}
            if prev.get("name") != record.get("name"):
                delta["name"] = {"before": prev.get("name"), "after": record.get("name")}
            if prev.get("value") != record.get("value"):
                delta["value"] = {"before": prev.get("value"), "after": record.get("value")}
            if prev.get("role") != record.get("role"):
                delta["role"] = {"before": prev.get("role"), "after": record.get("role")}
            if prev.get("states") != record.get("states"):
                delta["states"] = {"before": prev.get("states"), "after": record.get("states")}
            if delta:
                el.backend_handle["diff"] = "~"
                changed.append({**record, "changes": delta})
                display.append(el)
        for key, prev in base_records.items():
            if key in current:
                continue
            removed.append(prev)
        removed_lines = [
            _escape_untrusted_boundary_markers(
                f'- {rec.get("ref") or ""} ({rec.get("role")}) "{rec.get("name")}"'.strip()
            )
            for rec in removed
        ]
        payload = {
            "base_snapshot_id": base_snapshot_id,
            "added": added,
            "changed": changed,
            "removed": removed,
            "removed_lines": removed_lines,
            "counts": {"added": len(added), "changed": len(changed), "removed": len(removed)},
        }
        return (payload, display)

    _diff_markdown_lines = staticmethod(_diff_markdown_lines)

    # -- markdown reading ---------------------------------------------------

    async def _observe_markdown_with(
        self,
        index: PageDomIndex,
        *,
        cdp: PipeCDPClient,
        sid: str,
        geo: dict[str, Any],
        calibration: BrowserViewportCalibration,
        url: str,
        title: str,
        scope: str,
        query: str | None,
        include_controls: bool,
        offset: int,
        max_chars: int,
        diff: bool,
        base_snapshot_id: str | None,
    ) -> dict[str, Any]:
        self._remember_page_index(index)
        snapshot_id = self._reset_ref_registry()
        self._note_ref_document(index, url)
        ref_map: dict[int, str] = {}

        def _factory(spec: dict[str, Any]) -> str:
            emit_bid = int(spec.get("emit_bid") or spec.get("backend_node_id") or 0)
            cached = ref_map.get(emit_bid)
            if cached:
                return cached
            element = self._element_from_control_spec(spec, sid=sid, geo=geo, calibration=calibration)
            ref = self._register_element(element)
            ref_map[emit_bid] = ref
            return ref

        viewport: tuple[float, float] | None = None
        vp_h = float(geo.get("viewport_h") or 0.0)
        if scope == "viewport" and vp_h > 0:
            top = float(geo.get("scroll_y") or 0.0)
            viewport = (top, top + vp_h)
        rendered = render_page_markdown(
            index,
            scope=scope,
            viewport=viewport,
            query=query,
            include_controls=include_controls,
            ref_factory=_factory,
            offset=offset,
            max_chars=max_chars,
        )
        text = str(rendered.get("text") or "")
        markdown_lines = [str(ln["text"]) for ln in rendered.get("lines") or []]
        elements = list(self._ref_elements)
        diff_payload: dict[str, Any] | None = None
        diff_page: dict[str, Any] | None = None
        hitl_text = text
        if diff:
            base = self._page_snapshots.get(str(base_snapshot_id or ""))
            if base is None:
                diff_payload = {
                    "base_snapshot_id": base_snapshot_id,
                    "error": "unknown or expired base_snapshot_id",
                    "added": markdown_lines,
                    "changed": [],
                    "removed": [],
                    "counts": {"added": len(markdown_lines), "changed": 0, "removed": 0},
                }
            else:
                diff_payload, diff_lines = self._diff_markdown_lines(
                    list(base.get("markdown_lines") or []), markdown_lines
                )
                hitl_text = "\n\n".join(diff_lines)
                # Diff output paginates on the same offset/max_chars口径 as
                # the non-diff path (`+`/`~`/`-` prefixes preserved); the
                # registry above stays full-size regardless of the page shown.
                diff_page = _paginate_text_lines(diff_lines, offset=offset, max_chars=max_chars)
                text = str(diff_page["text"])
        needs_human, reason = detect_hitl_challenge(
            url,
            title,
            elements,
            extra_texts=[hitl_text[:20000], *[e.name for e in elements[:200]]],
        )
        coverage: dict[str, Any] = {
            "mode": "markdown",
            "scope": scope,
            "blocks_total": int(rendered.get("blocks_total") or 0),
            "blocks_matched": int(rendered.get("blocks_matched") or 0),
            "lines_returned": int(rendered.get("lines_returned") or 0),
            "line_count": int(rendered.get("line_count") or 0),
            "controls": len(elements),
            "total_chars": int(rendered.get("total_chars") or 0),
            "truncated": bool(rendered.get("truncated")),
            "next_offset": rendered.get("next_offset"),
            "sidebar_candidates": len(index.sidebar_bids()),
            "scroll_y": float(geo.get("scroll_y") or 0.0),
            "scroll_height": geo.get("scroll_height"),
            "scroll_containers": index.scroll_containers(),
        }
        if diff_page is not None:
            coverage["total_chars"] = int(diff_page["total_chars"])
            coverage["truncated"] = bool(diff_page["truncated"])
            coverage["next_offset"] = diff_page["next_offset"]
            coverage["lines_returned"] = int(diff_page["lines_returned"])
            coverage["line_count"] = int(diff_page["line_count"])
        browser_state: dict[str, Any] = {
            "running": True,
            "mode": self.mode,
            "url": url,
            "title": title,
            "untrusted_content": True,
            "viewport_css": [
                int(geo.get("viewport_w") or 0),
                int(geo.get("viewport_h") or 0),
            ],
            "scroll_y": float(geo.get("scroll_y") or 0.0),
            "scroll_height": geo.get("scroll_height"),
            "scroll_containers": index.scroll_containers(),
            "coverage": coverage,
            "skipped_frames": 0,
        }
        self._record_page_snapshot(snapshot_id, url=url, elements=elements, markdown_lines=markdown_lines)
        self._last_observe_meta = coverage
        return {
            "ok": True,
            "mode": "markdown",
            "mode_used": "browser_markdown",
            "scope": scope,
            "snapshot_id": snapshot_id,
            "url": url,
            "title": title,
            "markdown": text,
            "markdown_meta": {
                "total_chars": coverage["total_chars"],
                "offset": int(diff_page["offset"]) if diff_page is not None else int(rendered.get("offset") or 0),
                "next_offset": coverage["next_offset"],
                "truncated": coverage["truncated"],
                "blocks_total": coverage["blocks_total"],
                "blocks_matched": coverage["blocks_matched"],
                "lines_returned": coverage["lines_returned"],
                "include_controls": bool(include_controls),
                "query": query,
                "diff": bool(diff),
            },
            "elements": elements,
            "registry_size": len(elements),
            "compact_table": text,
            "browser_state": browser_state,
            "coverage": coverage,
            "diff": diff_payload,
            "needs_human": needs_human,
            "needs_human_reason": reason,
            "meta": {"coverage": coverage, "source": "dom_snapshot_markdown"},
        }

    # -- grouped interactive tree -------------------------------------------

    def format_browser_table(self, elements: list[UIElement]) -> str:
        """Grouped, diff-aware text table for browser-mode observation lines.

        The `|SCROLL|` marker is emitted only on the first row belonging to
        each scroll container (its container row / group head), never repeated
        on every descendant row.
        """
        lines: list[str] = []
        section = ""
        seen_scroll_containers: set[Any] = set()
        for element in elements:
            handle = element.backend_handle or {}
            current_section = str(handle.get("section_title") or "")
            if current_section and current_section != section:
                lines.append(_escape_untrusted_boundary_markers(f"## {current_section}"))
                section = current_section
            prefix = ""
            diff_tag = str(handle.get("diff") or "")
            if diff_tag:
                prefix = f"{diff_tag} "
            indent = "  " if handle.get("sidebar") else ""
            line = element.compact_line()
            group_name = str(handle.get("group_name") or "")
            if group_name and element.role in ("radio", "checkbox", "switch"):
                line = f'{line} group="{group_name}"'
            scroll_meta = handle.get("scroll_container")
            if isinstance(scroll_meta, dict):
                scroll_key = scroll_meta.get("backendNodeId")
                if scroll_key is None:
                    scroll_key = (
                        scroll_meta.get("scroll_y"),
                        scroll_meta.get("scroll_height"),
                    )
                if scroll_key not in seen_scroll_containers:
                    seen_scroll_containers.add(scroll_key)
                    line = (
                        f"{line} |SCROLL| scroll_y={scroll_meta.get('scroll_y')}"
                        f" scroll_height={scroll_meta.get('scroll_height')}"
                    )
            lines.append(_escape_untrusted_boundary_markers(f"{prefix}{indent}{line}"))
        return "\n".join(lines)

    async def _observe_browser_with(
        self,
        index: PageDomIndex,
        *,
        cdp: PipeCDPClient,
        tid: str | None,
        sid: str,
        geo: dict[str, Any],
        calibration: BrowserViewportCalibration,
        url: str,
        title: str,
        max_elements: int,
        scope: str,
        diff: bool,
        base_snapshot_id: str | None,
    ) -> dict[str, Any]:
        self._remember_page_index(index)
        view = "viewport" if scope == "viewport" else "document"
        main_fid, main_doc_frame_ids, same_offsets, oopif_offsets = (
            await self._frame_maps_for_session(cdp, sid, index, str(tid or ""))
        )
        self._last_hitl_corpus = []
        elements, coverage = await self._extract_session_candidates(
            cdp=cdp,
            session_id=sid,
            default_frame_id=main_fid,
            frame_offsets=same_offsets,
            base_offset=(0.0, 0.0),
            calibration=calibration,
            max_candidates=max_elements,
            scroll_y=float(geo.get("scroll_y") or 0.0),
            doc_height=geo.get("doc_height"),
            view=view,
            dom_index=index,
            doc_frame_ids=main_doc_frame_ids,
        )
        iframe_urls: list[str] = []
        for sub_tid, sub_info in list((getattr(cdp, "targets", None) or {}).items()):
            if not isinstance(sub_info, dict) or sub_info.get("type") != "iframe":
                continue
            # Cross-tab guard (R16 item 5; gate wording R18): only the
            # active tab's own OOPIF descendants fuse into this observation.
            # The gate is global/evidence-based, not per-target
            # offset-presence: evidence is the active page's frame tree
            # (`oopif_offsets` keys) or an opener/parent chain reaching the
            # active target, so a child absent from a non-empty offsets
            # dict is still included at a (0, 0) offset when its chain
            # reaches the active target; a sibling tab's iframe (no such
            # evidence) is never attached.
            if not self._iframe_target_belongs(
                cdp, str(sub_tid), tid, known_descendants=set(oopif_offsets)
            ):
                continue
            sub_url = str(sub_info.get("url") or "")
            if sub_url:
                iframe_urls.append(sub_url)
            sub_sid = (getattr(cdp, "target_to_session", None) or {}).get(sub_tid)
            if not sub_sid:
                try:
                    sub_sid = await cdp.attach_to_target(sub_tid)
                except Exception as exc:
                    coverage["skipped_frames"] = int(coverage.get("skipped_frames") or 0) + 1
                    logger.warning("OOPIF attach failed (%s): %s", sub_tid, exc)
                    continue
            offset = oopif_offsets.get(sub_tid, (0.0, 0.0))
            remaining = max(8, max_elements - len(elements))
            try:
                # R18 (P2-3): capture the child session's own DOM index once
                # and pass it in (no second capture inside _extract, and no
                # `_remember_page_index` — that stays pointed at the main
                # index), then build the child session's doc->frame mapping
                # and same-session frame offsets from *its* getDocument
                # tree via the shared `_frame_maps_for_session` pipeline.
                # Nested same-origin sub-documents inside the OOPIF thus
                # keep their own frameId/offset on top of `base_offset`;
                # unmapped ones still fall back to the child target for
                # lack of better evidence, counted in coverage below.
                try:
                    _sub_snap, _sub_style_keys = await self._capture_snapshot(cdp, sub_sid)
                    sub_index: PageDomIndex | None = PageDomIndex(
                        _parse_dom_snapshot_info(_sub_snap, _sub_style_keys)
                    )
                except Exception as exc:
                    logger.warning("DOMSnapshot skipped on session %s: %s", sub_sid, exc)
                    sub_index = PageDomIndex(_parse_dom_snapshot_info({}))
                (
                    sub_default_frame_id,
                    sub_doc_frame_ids,
                    sub_same_offsets,
                    _sub_oopif_offsets,
                ) = await self._frame_maps_for_session(
                    cdp, sub_sid, sub_index, str(sub_tid)
                )
                sub_els, sub_cov = await self._extract_session_candidates(
                    cdp=cdp,
                    session_id=sub_sid,
                    default_frame_id=sub_default_frame_id,
                    frame_offsets=sub_same_offsets,
                    base_offset=offset,
                    calibration=calibration,
                    max_candidates=remaining,
                    scroll_y=float(geo.get("scroll_y") or 0.0),
                    doc_height=geo.get("doc_height"),
                    view=view,
                    dom_index=sub_index,
                    doc_frame_ids=sub_doc_frame_ids,
                )
                elements.extend(sub_els)
                for key in (
                    "total_candidates",
                    "ax_nodes",
                    "in_viewport_candidates",
                    "skipped_frames",
                    "shortlisted",
                    "sidebar_shown",
                    "sidebar_candidates",
                    "main_candidates",
                    "fusion_doc_frame_fallbacks",
                ):
                    coverage[key] = int(coverage.get(key) or 0) + int(sub_cov.get(key) or 0)
            except Exception as exc:
                coverage["skipped_frames"] = int(coverage.get("skipped_frames") or 0) + 1
                logger.warning("OOPIF perception skipped (%s): %s", sub_tid, exc)

        # P3: browser coverage carries the effective scope (parity with the
        # markdown coverage dict and this call's result.scope; the
        # session-level `_extract_session_candidates` coverage is
        # scope-agnostic and never sets it).
        coverage["scope"] = scope
        if scope == "viewport":
            elements = [e for e in elements if "offscreen" not in (e.states or [])]
        final_elements = elements[:max_elements]
        snapshot_id = self._reset_ref_registry()
        self._note_ref_document(index, url)
        for element in final_elements:
            self._register_element(element)
        diff_payload: dict[str, Any] | None = None
        display_elements = list(self._ref_elements)
        if diff:
            diff_payload, display_elements = self._diff_elements(base_snapshot_id, self._ref_elements)
        table = self.format_browser_table(display_elements)
        if diff_payload and diff_payload.get("removed_lines"):
            table = "\n".join([table, *diff_payload["removed_lines"]]).strip()
        coverage["shown"] = len(final_elements)
        coverage["truncated"] = max(
            0, int(coverage.get("total_candidates") or 0) - len(final_elements)
        )
        coverage["skipped_frames"] = int(coverage.get("skipped_frames") or 0)
        coverage["scroll_y"] = float(geo.get("scroll_y") or 0.0)
        coverage["scroll_height"] = geo.get("scroll_height")
        coverage["sidebar_shown"] = int(coverage.get("sidebar_shown") or 0)
        needs_human, reason = detect_hitl_challenge(
            url,
            title,
            final_elements,
            iframe_urls=iframe_urls,
            extra_texts=self._last_hitl_corpus,
        )
        browser_state: dict[str, Any] = {
            "running": True,
            "mode": self.mode,
            "tab_id": tid,
            "url": url,
            "title": title,
            "dpr": calibration.dpr,
            "chrome_top_offset": round(calibration.chrome_top_offset, 2),
            "viewport_css": [
                int(calibration.css_viewport_width),
                int(calibration.css_viewport_height),
            ],
            "untrusted_content": True,
            "scroll_y": float(geo.get("scroll_y") or 0.0),
            "scroll_height": geo.get("scroll_height"),
            "scroll_containers": index.scroll_containers(),
            "grouped_table": table,
            "diff": diff_payload,
            "coverage": coverage,
            "skipped_frames": coverage["skipped_frames"],
        }
        self._record_page_snapshot(snapshot_id, url=url, elements=self._ref_elements)
        self._last_observe_meta = coverage
        return {
            "ok": True,
            "mode": "browser",
            "mode_used": f"browser_{self.mode}",
            "scope": scope,
            "snapshot_id": snapshot_id,
            "url": url,
            "title": title,
            "markdown": None,
            "markdown_meta": None,
            "elements": display_elements if diff else final_elements,
            "registry_size": len(self._ref_elements),
            "compact_table": table,
            "browser_state": browser_state,
            "coverage": coverage,
            "diff": diff_payload,
            "needs_human": needs_human,
            "needs_human_reason": reason,
            "meta": {
                "coverage": coverage,
                "source": "cdp_ax_dom_snapshot",
                "grouped": True,
                "sidebar_cap": coverage.get("sidebar_cap"),
            },
        }

    @staticmethod
    def _observation_error(error: str, *, mode: str = "browser") -> dict[str, Any]:
        return {
            "ok": False,
            "error": error,
            "mode": mode,
            "mode_used": f"browser_{mode}_unavailable",
            "scope": "auto",
            "snapshot_id": None,
            "url": "",
            "title": "",
            "markdown": "",
            "markdown_meta": None,
            "elements": [],
            "registry_size": 0,
            "compact_table": "",
            "browser_state": {"running": False, "mode": "", "url": "", "title": ""},
            "coverage": {},
            "diff": None,
            "needs_human": False,
            "needs_human_reason": "",
            "meta": {},
        }

    async def observe_page(
        self,
        mode: str = "auto",
        scope: str = "auto",
        view: str = "auto",
        *,
        max_elements: int = 120,
        offset: int = 0,
        max_chars: int = 6000,
        query: str | None = None,
        include_controls: bool = True,
        diff: bool = False,
        base_snapshot_id: str | None = None,
    ) -> dict[str, Any]:
        """Unified zero-JS browser observation (Phase-2 contract).

        ``mode``: ``auto|markdown|browser|text`` (text == markdown). ``scope``: ``main|viewport|
        document`` (desktop/window scopes are native-only). ``markdown`` returns structured
        Markdown with live form state + `@eN` handles; ``browser`` returns the grouped interactive
        element tree (sidebar budgeted, real `scroll_y`, `|SCROLL|` markers, optional diff).

        The returned ``elements`` are the display subset; the authoritative snapshot registry is
        `current_ref_elements()` (index == ref number - 1). Never renumber adapter refs.
        """
        params = normalize_observe_params(mode=mode, scope=scope, view=view)
        selected_mode = params["mode"]
        selected_scope = params["scope"]
        # Explicit concrete scope (or a legacy view that pinned one) wins;
        # `auto`/invalid scopes are defaults that `normalize_observe_params`
        # resolved to "viewport" before the auto mode was chosen.
        _scope_explicit = str(scope or "").strip().lower() in ("main", "viewport", "document")
        _view_scope_explicit = str(view or "").strip().lower() in ("main", "viewport", "document")
        cdp = self.launcher.cdp
        if cdp is None or self.mode == "zero_cdp" or not getattr(cdp, "is_connected", True):
            return self._observation_error(
                "CDP not connected (zero_cdp mode or browser stopped)", mode=selected_mode
            )
        targets_cache: dict[str, Any] = {}
        tid, sid, _tinfo = await self._resolve_page_session(cdp, targets_cache=targets_cache)
        if not sid:
            return self._observation_error("Could not resolve page session", mode=selected_mode)
        geo = await self._page_geometry(cdp, sid)
        calibration = await self._safe_calibration(geo.get("layout_metrics") or {})
        url, title = await self._cached_url_title(cdp, tid, targets_cache=targets_cache)
        try:
            index = await self._load_page_index(cdp, sid)
        except Exception as exc:
            return self._observation_error(f"DOMSnapshot failed: {exc}", mode=selected_mode)
        self._invalidate_refs_if_document_changed(index, url)

        if selected_mode == "auto":
            controls = len(index.controls())
            body_text = 0
            for bid in index.name:
                if index.parent.get(bid) is None and index.node_tag(bid).upper() in (
                    "BODY",
                    "HTML",
                    "#DOCUMENT",
                ):
                    body_text += index.text_len(bid)
            selected_mode = "browser" if controls >= 3 or body_text < 300 else "markdown"
            if selected_mode == "markdown" and not _scope_explicit and not _view_scope_explicit:
                # Auto-chosen markdown defaults to main-content scope (the
                # plan convention), not the pre-selection viewport default.
                selected_scope = "main"

        if selected_mode == "markdown":
            return await self._observe_markdown_with(
                index,
                cdp=cdp,
                sid=sid,
                geo=geo,
                calibration=calibration,
                url=url,
                title=title,
                scope=selected_scope,
                query=query,
                include_controls=include_controls,
                offset=offset,
                max_chars=max_chars,
                diff=diff,
                base_snapshot_id=base_snapshot_id,
            )
        return await self._observe_browser_with(
            index,
            cdp=cdp,
            tid=tid,
            sid=sid,
            geo=geo,
            calibration=calibration,
            url=url,
            title=title,
            max_elements=max(1, int(max_elements or 120)),
            scope=selected_scope,
            diff=diff,
            base_snapshot_id=base_snapshot_id,
        )


    async def observe(
        self,
        max_elements: int = 100,
        view: str = "auto",
        *,
        diff: bool = False,
        base_snapshot_id: str | None = None,
    ) -> tuple[list[UIElement], dict[str, Any], bool, str]:
        """Collect structured browser `UIElement`s (`cdp_ax` in `stealth_cdp`, `atspi` in `zero_cdp`).

        Backward-compatible wrapper over `observe_page(mode="browser")`: grouped tree, sidebar
        budget (<=20%), real `scroll_y`, `|SCROLL|` metadata and optional `diff` vs a previous
        adapter snapshot id. ``view="viewport"`` drops offscreen candidates entirely (including
        interactive ones); ``"document"``/``"auto"`` keep offscreen interactive controls tagged.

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
            shown_els = els[:max_elements]
            bstate = {
                "running": True,
                "mode": "zero_cdp",
                "url": "",
                "title": title,
                "untrusted_content": True,
                "coverage": {
                    "total_candidates": len(els),
                    "ax_nodes": 0,
                    "in_viewport_candidates": len(shown_els),
                    "shown": len(shown_els),
                    "truncated": max(0, len(els) - len(shown_els)),
                    "doc_height": None,
                    "scroll_y": 0.0,
                    "viewport_w": None,
                    "viewport_h": None,
                    "skipped_frames": 0,
                },
                "skipped_frames": 0,
            }
            return (shown_els, bstate, needs_h, reason)

        # L0 Stealth Pipe CDP structured perception (Phase-2 grouped tree w/ sidebar budget,
        # real scroll_y + embedded |SCROLL| containers, AX label fallback and optional diff).
        legacy_scope = "viewport" if view == "viewport" else "document"
        result = await self.observe_page(
            mode="browser",
            scope=legacy_scope,
            view=view,
            max_elements=max_elements,
            diff=diff,
            base_snapshot_id=base_snapshot_id,
        )
        if not result.get("ok"):
            return (
                [],
                {
                    "running": self.is_running,
                    "mode": self.mode,
                    "url": "",
                    "title": "",
                    "error": result.get("error"),
                },
                False,
                "",
            )
        elements = result.get("elements") or []
        bstate = result.get("browser_state") or {}
        return (
            elements,
            bstate,
            bool(result.get("needs_human")),
            str(result.get("needs_human_reason") or ""),
        )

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
        # Multi-document fusion handles carry a synthetic internal
        # `backendNodeId` (local registry key only) plus the real CDP
        # backend id; CDP calls must use the real id when present.
        # R12 label proxies are the exception: `realBackendNodeId` is the
        # hidden input's (real but 0x0/invisible) bid, so box/scroll calls
        # must use the visible label's `proxy_backend_node_id` instead. The
        # hidden input id stays in the handle for checked/value readback.
        # Non-proxy elements keep the R10 real-bid-first behaviour.
        _real_bid = handle.get("realBackendNodeId")
        _proxy_bid = handle.get("proxy_backend_node_id") if handle.get("label_proxy") else None
        if not (isinstance(_proxy_bid, int) and not isinstance(_proxy_bid, bool) and _proxy_bid > 0):
            _emit_bid_h = handle.get("emit_bid") if handle.get("label_proxy") else None
            _proxy_bid = _emit_bid_h if (
                isinstance(_emit_bid_h, int) and not isinstance(_emit_bid_h, bool) and _emit_bid_h > 0
            ) else None
        cdp_bid = (
            int(_proxy_bid)
            if isinstance(_proxy_bid, int) and not isinstance(_proxy_bid, bool) and _proxy_bid > 0
            else int(_real_bid)
            if isinstance(_real_bid, int) and not isinstance(_real_bid, bool) and _real_bid > 0
            else b_id
        )

        frame_off_list = handle.get("frameOffsetCss") or [0.0, 0.0]
        frame_off = (float(frame_off_list[0]), float(frame_off_list[1]))

        # R23/R24 — coordinate provenance decides whether the stored
        # `frameOffsetCss` is added to the LIVE box exactly once:
        # (a) `live_main_document`: modern Blink `DOM.getBoxModel` on the
        #     main session (including same-origin iframe nodes) already
        #     returns main-document viewport coordinates, so the stored
        #     offset must NOT be added again (e.g. (110,210) -> (210,410)).
        # (b) `dom_snapshot_local` / `oopif_session`: the live box is in a
        #     local (own-document / own-session) space, so the stored
        #     calibrated eff offset applies exactly once. This covers the
        #     fusion calibrated-local branch on the main session (eff
        #     non-zero, session == main) that the R23 session-only rule
        #     wrongly dropped. R23's cross-session OOPIF rule is unchanged.
        # (c) No/unknown marker (handles registered before R24): fall back
        #     to the R23 session rule — foreign session adds, main adds 0.
        # (d) SNAPSHOT fallback (no live box): the element is returned
        #     unchanged below — its snapshot bbox already carries exactly
        #     one frame-offset synthesis from observe time
        #     (`PageDomIndex.doc_rect` / fusion eff_offset), so adding
        #     `frame_off` here would double-count it.
        _coord_prov = handle.get("coord_provenance")
        if _coord_prov in ("dom_snapshot_local", "oopif_session"):
            _live_frame_off = frame_off
        elif _coord_prov == "live_main_document":
            _live_frame_off = (0.0, 0.0)
        else:
            _main_sid: str | None = None
            _t2s = getattr(cdp, "target_to_session", None)
            _active_tid = getattr(self, "active_target_id", None)
            if isinstance(_t2s, dict) and _active_tid:
                _main_sid = _t2s.get(str(_active_tid))
            _live_frame_off = frame_off if (_main_sid is not None and str(sid) != str(_main_sid)) else (0.0, 0.0)

        async def _query_live() -> tuple[list[int], list[float], bool] | None:
            try:
                chrome_win = await self.sway.find_chrome_window(self.launcher.pid)
                lm = await cdp.get_layout_metrics(sid)
                cal = self.coords.calibrate_browser_viewport(chrome_window=chrome_win, layout_metrics=lm)
                bm = await cdp.get_box_model(sid, backend_node_id=cdp_bid)
                quad = (bm.get("model") or {}).get("border") or (bm.get("model") or {}).get("content") or []
                vbox = _quad_to_bbox(quad)
                if not vbox or vbox[2] <= 1.0 or vbox[3] <= 1.0:
                    return None
                sbox, offscreen = self.coords.cdp_viewport_to_screen(
                    bbox_viewport=vbox,
                    frame_offset_css=_live_frame_off,
                    calibration=cal,
                )
                return (sbox, vbox, offscreen)
            except Exception:
                return None

        live = await _query_live()
        if live is None:
            # Branch (b): snapshot fallback — bbox_screen/bbox_viewport/center
            # already include the single observe-time frame-offset synthesis;
            # never add `frame_off` a second time here.
            return element

        sbox, vbox, is_offscreen = live
        if is_offscreen or "offscreen" in (element.states or []):
            # Scroll humanly toward target first, and ensure nested scroll containers bring node into view
            if self.input_client is not None and self.coords.last_browser_calibration is not None:
                cal = self.coords.last_browser_calibration
                target_cy = vbox[1] + _live_frame_off[1] + vbox[3] * 0.5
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
                        unit="px",
                    )
                    await asyncio.sleep(0.09)

            try:
                await cdp.scroll_into_view_if_needed(sid, backend_node_id=cdp_bid)
                await asyncio.sleep(0.10)
            except Exception:
                pass

            refreshed = await _query_live()
            if refreshed is not None:
                sbox, vbox, is_offscreen = refreshed

        element.bbox_screen = sbox
        element.bbox_viewport = [
            round(vbox[0] + _live_frame_off[0], 2),
            round(vbox[1] + _live_frame_off[1], 2),
            round(vbox[2], 2),
            round(vbox[3], 2),
        ]
        element.center = [sbox[0] + sbox[2] // 2, sbox[1] + sbox[3] // 2]
        if not is_offscreen and "offscreen" in element.states:
            element.states = [s for s in element.states if s != "offscreen"]
        return element
