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
from ghostdesk.sandbox.browser.auth_state import BrowserAuthMixin
from ghostdesk.sandbox.browser.candidate_extractor import BrowserCandidateMixin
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
from ghostdesk.sandbox.browser.session_manager import (
    CDP_DOWNLOADS_MAXLEN,
    BrowserSessionMixin,
    _BoundedDownloads,
    _quad_to_bbox,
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


class BrowserAdapter(
    BrowserSessionMixin,
    BrowserCandidateMixin,
    BrowserEvalMixin,
    BrowserFinderMixin,
    BrowserAuthMixin,
):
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

    @staticmethod
    def _find_chrome_window_in_windows(
        windows: list[dict[str, Any]],
        chrome_pid: int | None = None,
    ) -> dict[str, Any] | None:
        """Select primary Chrome/Chromium window from an existing Sway window list (zero RPC)."""
        chrome_tokens = ("google-chrome", "chromium", "chrome")

        def _is_main_chrome(w: dict[str, Any]) -> bool:
            if w.get("floating") and any(
                t in str(w.get("name") or "").lower()
                for t in ("open file", "save file", "save as", "choose file", "打开文件", "保存文件", "选择文件")
            ):
                return False
            app_str = f"{w.get('app_id') or ''} {w.get('window_class') or ''}".lower()
            return bool(
                (chrome_pid and w.get("pid") == chrome_pid)
                or any(tok in app_str for tok in chrome_tokens)
            )

        for w in windows:
            if w.get("focused") and _is_main_chrome(w):
                return w
        if chrome_pid:
            for w in windows:
                if w.get("pid") == chrome_pid and w.get("visible") and _is_main_chrome(w):
                    return w
        for w in windows:
            if w.get("visible") and _is_main_chrome(w):
                return w
        return None

    async def _safe_calibration(
        self,
        layout_metrics: dict[str, Any],
        *,
        windows: list[dict[str, Any]] | None = None,
        active_win: dict[str, Any] | None = None,
    ) -> BrowserViewportCalibration:
        chrome_win: dict[str, Any] | None = None
        if windows is not None:
            chrome_win = self._find_chrome_window_in_windows(windows, self.launcher.pid)
        elif active_win is not None:
            chrome_win = self._find_chrome_window_in_windows([active_win], self.launcher.pid)
            if chrome_win is None:
                try:
                    chrome_win = await self.sway.find_chrome_window(self.launcher.pid)
                except Exception:
                    chrome_win = None
        else:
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

    async def _load_page_index(
        self, cdp: PipeCDPClient, session_id: str, *, remember: bool = True
    ) -> PageDomIndex:
        snap, style_keys = await self._capture_snapshot(cdp, session_id)
        index = PageDomIndex(_parse_dom_snapshot_info(snap, style_keys))
        if remember:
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
    _aggregate_descendant_text = staticmethod(_aggregate_descendant_text)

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
        preserve_refs: bool = False,
    ) -> dict[str, Any]:
        local_elements: list[UIElement] = []
        local_counter = 0
        if preserve_refs:
            snapshot_id = f"bsnap_{uuid.uuid4().hex[:10]}"
        else:
            self._remember_page_index(index)
            snapshot_id = self._reset_ref_registry()
            self._note_ref_document(index, url)
        ref_map: dict[int, str] = {}

        def _factory(spec: dict[str, Any]) -> str:
            nonlocal local_counter
            emit_bid = int(spec.get("emit_bid") or spec.get("backend_node_id") or 0)
            cached = ref_map.get(emit_bid)
            if cached:
                return cached
            element = self._element_from_control_spec(spec, sid=sid, geo=geo, calibration=calibration)
            if preserve_refs:
                local_counter += 1
                ref = f"@e{local_counter}"
                element.ref = ref
                local_elements.append(element)
            else:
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
        elements = local_elements if preserve_refs else list(self._ref_elements)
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
        if not preserve_refs:
            self._record_page_snapshot(snapshot_id, url=url, elements=elements, markdown_lines=markdown_lines)
            self._last_observe_meta = coverage
        registry_size = len(getattr(self, "_ref_elements", []) or []) if preserve_refs else len(elements)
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
            "registry_size": registry_size,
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
        preserve_refs: bool = False,
    ) -> dict[str, Any]:
        if not preserve_refs:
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
            # Budget already filled by the main frame; still record iframe_urls
            # for HITL detection, but skip expensive OOPIF attach/snapshot/AX.
            if len(elements) >= max_elements:
                continue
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
        diff_payload: dict[str, Any] | None = None
        if preserve_refs:
            snapshot_id = f"bsnap_{uuid.uuid4().hex[:10]}"
            for idx, element in enumerate(final_elements, start=1):
                if not element.ref:
                    element.ref = f"@e{idx}"
            display_elements = list(final_elements)
            if diff:
                diff_payload, display_elements = self._diff_elements(base_snapshot_id, final_elements)
        else:
            snapshot_id = self._reset_ref_registry()
            self._note_ref_document(index, url)
            for element in final_elements:
                self._register_element(element)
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
        if not preserve_refs:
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
            "registry_size": len(getattr(self, "_ref_elements", []) or []),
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
        preserve_refs: bool = False,
        windows: list[dict[str, Any]] | None = None,
        active_win: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Unified zero-JS browser observation (Phase-2 contract).

        ``mode``: ``auto|markdown|browser|text`` (text == markdown). ``scope``: ``main|viewport|
        document`` (desktop/window scopes are native-only). ``markdown`` returns structured
        Markdown with live form state + `@eN` handles; ``browser`` returns the grouped interactive
        element tree (sidebar budgeted, real `scroll_y`, `|SCROLL|` markers, optional diff).

        When ``preserve_refs=True`` (used by read-only callers such as ``daemon`` visual/page-text
        probes), the adapter returns local `@eN` handles without mutating `_ref_elements` /
        `_ref_by_id` / `_page_snapshot_id` / `_page_snapshots`.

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
        calibration = await self._safe_calibration(
            geo.get("layout_metrics") or {},
            windows=windows,
            active_win=active_win,
        )
        url, title = await self._cached_url_title(cdp, tid, targets_cache=targets_cache)
        try:
            index = await self._load_page_index(cdp, sid, remember=not preserve_refs)
        except Exception as exc:
            return self._observation_error(f"DOMSnapshot failed: {exc}", mode=selected_mode)
        if not preserve_refs:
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
                preserve_refs=preserve_refs,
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
            preserve_refs=preserve_refs,
        )


    async def observe(
        self,
        max_elements: int = 100,
        view: str = "auto",
        *,
        diff: bool = False,
        base_snapshot_id: str | None = None,
        preserve_refs: bool = False,
        windows: list[dict[str, Any]] | None = None,
        active_win: dict[str, Any] | None = None,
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

        # L0z Zero-CDP fallback: drive Chrome 100% natively through AT-SPI2
        cdp = self.launcher.cdp
        if self.mode == "zero_cdp" or cdp is None or not cdp.is_connected:
            sw, sh = await self.sway.get_screen_size()
            self.coords.set_screen_size(sw, sh)
            sway_wins = windows if windows is not None else await self.sway.list_windows()
            chrome_win = self._find_chrome_window_in_windows(sway_wins, self.launcher.pid)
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

        sw, sh = await self.sway.get_screen_size()
        self.coords.set_screen_size(sw, sh)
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
            preserve_refs=preserve_refs,
            windows=windows,
            active_win=active_win,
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
        if is_offscreen:
            in_subcontainer = bool(handle.get("scroll_container"))
            if in_subcontainer:
                try:
                    await cdp.scroll_into_view_if_needed(sid, backend_node_id=cdp_bid)
                    await asyncio.sleep(0.10)
                except Exception:
                    pass
                refreshed = await _query_live()
                if refreshed is not None:
                    sbox, vbox, is_offscreen = refreshed

            if is_offscreen:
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

                if not in_subcontainer:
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
