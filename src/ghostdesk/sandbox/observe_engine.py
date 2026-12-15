"""Unified desktop & browser perception engine (`observe` + `ui_find`) for GhostDeskDaemon."""

from __future__ import annotations

import asyncio
import base64
import collections
import inspect
import logging
import re
import time
import uuid
from typing import Any

from fastapi import HTTPException

from ghostdesk.models import ControlMode, ElementSource, ObservationSnapshot, UIElement
from ghostdesk.sandbox.browser.adapter import (
    HITL_CHALLENGE_PATTERNS,
    INTERACTIVE_BROWSER_ROLES,
    detect_hitl_challenge,
)
from ghostdesk.sandbox.daemon_helpers import (
    CONTAINER_ROLES,
    _DEDUP_INTERACTIVE_ROLES,
    _rect_intersects,
    cluster_ocr_paragraphs,
    diff_native_elements,
    element_is_checked,
    filter_elements_by_region,
    filter_text_by_query,
    needs_visual_blind_spot,
    normalize_observe_request,
    resolve_observe_channel,
    search_native_elements,
    select_dialog_window,
)
from ghostdesk.sandbox.desktop.atspi import INTERACTIVE_ROLES as ATSPI_INTERACTIVE_ROLES
from ghostdesk.sandbox.desktop.atspi import text_segments_from_accessible
from ghostdesk.sandbox.vision.som import compute_iou_and_containment
from ghostdesk.text_sanitize import sanitize_untrusted_text, wrap_untrusted_page_block

logger = logging.getLogger(__name__)


class ObserveEngine:
    """Orchestrates `observe` and `ui_find` across browser CDP/L0z, Sway, AT-SPI, OCR, and SoM."""

    def __init__(self, daemon: Any) -> None:
        self.daemon = daemon

    @staticmethod
    def normalize_active_window_dict(win: dict[str, Any] | None) -> dict[str, Any]:
        if not win:
            return {}
        d = dict(win)
        d.setdefault("title", str(win.get("name") or ""))
        return d

    @staticmethod
    def resolve_target_window(
        windows: list[dict[str, Any]],
        window_id: int | None = None,
        *,
        overview: bool = False,
    ) -> dict[str, Any] | None:
        if window_id is not None:
            for win in windows or []:
                if win.get("id") == window_id:
                    return win
            return None
        if overview:
            return None
        for win in windows or []:
            if win.get("focused"):
                return win
        for win in windows or []:
            if win.get("visible", True):
                return win
        return windows[0] if windows else None

    def format_native_table(self, elements: list[UIElement]) -> str:
        lines: list[str] = []
        current_group: tuple[str, ...] = ()
        for el in elements:
            handle = el.backend_handle or {}
            group_path = tuple(str(g) for g in (handle.get("group_path") or []))
            if not group_path:
                frame = str(handle.get("frame_title") or handle.get("group_title") or "")
                if frame:
                    group_path = (frame,)
            if group_path != current_group:
                if group_path:
                    lines.append(f"## {' / '.join(group_path)}")
                current_group = group_path
            indent = "  " if group_path else ""
            line = f"{indent}{self.daemon._compact_line(el)}"
            actions = [str(a) for a in (handle.get("actions") or []) if str(a)]
            if actions:
                line = f"{line} actions={','.join(actions)}"
            lines.append(line)
        return "\n".join(lines)

    def adapter_base_snapshot_id(self, base_snapshot_id: str | None) -> str | None:
        if not base_snapshot_id:
            if self.daemon.latest_snapshot is not None:
                meta = self.daemon.latest_snapshot.meta or {}
                return meta.get("adapter_snapshot_id") or None
            return None
        if str(base_snapshot_id).startswith("bsnap_"):
            return str(base_snapshot_id)
        pair = self.daemon._snapshots.get(str(base_snapshot_id))
        if pair is not None:
            _epoch, snap = pair
            return (snap.meta or {}).get("adapter_snapshot_id") or None
        if self.daemon.latest_snapshot is not None and self.daemon.latest_snapshot.snapshot_id == str(base_snapshot_id):
            return (self.daemon.latest_snapshot.meta or {}).get("adapter_snapshot_id") or None
        return None

    @staticmethod
    def dedup_merge_elements(
        primary: list[UIElement],
        secondary: list[UIElement],
        stats: dict[str, Any] | None = None,
    ) -> list[UIElement]:
        if stats is not None:
            stats.setdefault("dedup_dropped", 0)
            stats.setdefault("dedup_kept_secondary", 0)

        def _area(box: Any) -> float:
            try:
                return max(0.0, float(box[2])) * max(0.0, float(box[3]))
            except (TypeError, ValueError, IndexError):
                return 0.0

        merged = list(primary)
        for cand in secondary:
            duplicate = False
            cand_area = _area(cand.bbox_screen)
            for ex in merged:
                iou, c_in_ex = compute_iou_and_containment(cand.bbox_screen, ex.bbox_screen)
                if iou > 0.45:
                    duplicate = True
                    break
                if (
                    c_in_ex > 0.70
                    and cand.source in ("ocr", "vision")
                    and ex.role not in CONTAINER_ROLES
                    and cand_area > 0
                ):
                    ex_area = _area(ex.bbox_screen)
                    if ex_area > 0:
                        ratio = cand_area / ex_area
                        has_name_or_value = bool(str(ex.name or "").strip()) or (
                            ex.value is not None and bool(str(ex.value).strip())
                        )
                        if 0.25 <= ratio <= 3.0 and (
                            has_name_or_value or ex.role in _DEDUP_INTERACTIVE_ROLES
                        ):
                            duplicate = True
                            break
            if duplicate:
                if stats is not None:
                    stats["dedup_dropped"] = int(stats.get("dedup_dropped", 0)) + 1
            else:
                merged.append(cand)
                if stats is not None:
                    stats["dedup_kept_secondary"] = int(stats.get("dedup_kept_secondary", 0)) + 1
        return merged

    @staticmethod
    def next_ref_number(elements: list[UIElement]) -> int:
        max_ref = 0
        for el in elements:
            m = re.match(r"^@e(\d+)$", str(el.ref or ""))
            if m:
                max_ref = max(max_ref, int(m.group(1)))
        return max_ref

    @staticmethod
    def is_dialog_origin_element(el: UIElement, dialog_window_id: Any = None) -> bool:
        handle = getattr(el, "backend_handle", None)
        if not isinstance(handle, dict):
            handle = {}
        if handle.get("dialog") or handle.get("from_dialog") or handle.get("dialog_origin"):
            return True
        if str(getattr(el, "source", "") or "") == "dialog":
            return True
        if dialog_window_id is None:
            return False
        if handle.get("window_id") is not None and str(handle.get("window_id")) == str(dialog_window_id):
            return True
        return (
            str(getattr(el, "source", "") or "") == "atspi"
            and handle.get("window_id") is not None
            and str(handle.get("window_id")) == str(dialog_window_id)
        )

    def raise_if_latest_snapshot_stale(self, context: str = "ui_find") -> None:
        snap = getattr(self.daemon, "latest_snapshot", None)
        if snap is None:
            return
        snapshots = getattr(self.daemon, "_snapshots", None) or {}
        pair = snapshots.get(snap.snapshot_id) if isinstance(snapshots, dict) else None
        if pair is None:
            meta = getattr(snap, "meta", None)
            meta_epoch = meta.get("snapshot_epoch") if isinstance(meta, dict) else None
            if meta_epoch is None:
                return
            try:
                pair = (int(meta_epoch), snap)
            except (TypeError, ValueError):
                return
        current_epoch = getattr(getattr(self.daemon, "action_lock", None), "stale_snapshot_epoch", pair[0])
        if pair[0] == current_epoch:
            return
        raise HTTPException(
            status_code=409,
            detail={
                "ok": False,
                "status_code": 409,
                "error_code": "stale_snapshot_epoch",
                "error": (
                    f"Latest snapshot {snap.snapshot_id!r} is stale: stale_snapshot_epoch "
                    f"changed ({pair[0]} -> {current_epoch}) after human takeover; "
                    f"{context} did not modify it. Call observe first to mint a fresh snapshot."
                ),
                "snapshot_id": snap.snapshot_id,
                "latest_snapshot_id": snap.snapshot_id,
                "snapshot_epoch": pair[0],
                "stale_snapshot_epoch": current_epoch,
                "hint": "call observe first",
            },
        )

    @staticmethod
    def native_nearby_controls(
        matched: UIElement,
        elements: list[UIElement],
        *,
        cap: int = 5,
        max_distance_px: float = 400.0,
    ) -> list[UIElement]:
        def _handle(el: UIElement) -> dict[str, Any]:
            handle = el.backend_handle
            return handle if isinstance(handle, dict) else {}

        def _is_control(el: UIElement) -> bool:
            handle = _handle(el)
            return (
                el.role in ATSPI_INTERACTIVE_ROLES
                or bool(handle.get("actions"))
                or bool(handle.get("action_entries"))
            )

        def _parent_path(el: UIElement) -> tuple[int, ...] | None:
            raw = _handle(el).get("parent_path")
            if not isinstance(raw, (list, tuple)) or not raw:
                return None
            try:
                return tuple(int(v) for v in raw)
            except (TypeError, ValueError):
                return None

        def _sibling_index(el: UIElement) -> int | None:
            raw = _handle(el).get("sibling_index")
            if isinstance(raw, bool):
                return None
            try:
                return int(raw) if raw is not None else None
            except (TypeError, ValueError):
                return None

        parent = _parent_path(matched)
        if parent is not None:
            matched_sib = _sibling_index(matched)
            siblings: list[tuple[float, int, UIElement]] = []
            for order, el in enumerate(elements):
                if el is matched or not _is_control(el) or _parent_path(el) != parent:
                    continue
                sib = _sibling_index(el)
                dist = (
                    float(abs(sib - matched_sib))
                    if sib is not None and matched_sib is not None
                    else float("inf")
                )
                siblings.append((dist, order, el))
            siblings.sort(key=lambda item: (item[0], item[1]))
            return [el for _dist, _order, el in siblings[:cap]]

        cx, cy = float(matched.center[0]), float(matched.center[1])
        spatial: list[tuple[float, int, UIElement]] = []
        for order, el in enumerate(elements):
            if el is matched or not _is_control(el):
                continue
            dx = abs(float(el.center[0]) - cx)
            dy = abs(float(el.center[1]) - cy)
            dist = dy + 0.25 * dx
            if dist > max_distance_px:
                continue
            spatial.append((dist, order, el))
        spatial.sort(key=lambda item: (item[0], item[1]))
        return [el for _dist, _order, el in spatial[:cap]]

    async def ensure_snapshot_for_found(self, found: list[UIElement], mode_used: str) -> ObservationSnapshot:
        if self.daemon.latest_snapshot is not None:
            self.raise_if_latest_snapshot_stale(context="_ensure_snapshot_for_found")
            start = self.next_ref_number(self.daemon.latest_snapshot.elements)
            for el in found:
                if el.ref and any(existing.ref == el.ref for existing in self.daemon.latest_snapshot.elements):
                    continue
                start += 1
                el.ref = f"@e{start}"
                self.daemon.latest_snapshot.elements.append(el)
            return self.daemon.latest_snapshot
        snap_id = f"snap_{uuid.uuid4().hex[:10]}"
        for idx, el in enumerate(found, start=1):
            el.ref = f"@e{idx}"
        awin = await self.daemon.sway.get_active_window() if hasattr(self.daemon, "sway") else None
        snapshot = ObservationSnapshot(
            snapshot_id=snap_id,
            timestamp=round(time.time(), 3),
            mode_used=mode_used,
            screen_size=[self.daemon.coords.screen_w, self.daemon.coords.screen_h],
            control_mode=self.daemon.action_lock.mode,
            active_window=self.normalize_active_window_dict(awin),
            browser_state={},
            elements=list(found),
            compact_table="",
            needs_human=False,
            needs_human_reason="",
            meta={
                "source": "ui_find",
                "snapshot_epoch": int(self.daemon.action_lock.stale_snapshot_epoch),
            },
        )
        self.daemon._snapshots[snap_id] = (self.daemon.action_lock.stale_snapshot_epoch, snapshot)
        while len(self.daemon._snapshots) > 8:
            self.daemon._snapshots.popitem(last=False)
        self.daemon.latest_snapshot = snapshot
        return snapshot

    @staticmethod
    def _paginate_query_text(
        full_text: str,
        query: str | None,
        offset: int,
        max_chars: int,
    ) -> tuple[str, int, bool, int | None, bool]:
        """Filter full native text by `query` BEFORE slicing `offset..offset+max_chars`."""
        query_filtered = False
        candidate = full_text
        if query and full_text:
            filtered = filter_text_by_query(full_text, query)
            query_filtered = filtered != full_text
            candidate = filtered
        total = len(candidate)
        off = max(0, int(offset or 0))
        cap = max(0, int(max_chars or 0))
        text_slice = candidate[off : off + cap] if cap > 0 else ""
        truncated = (off + len(text_slice)) < total
        next_off = (off + len(text_slice)) if truncated else None
        return text_slice, total, truncated, next_off, query_filtered

    async def observe(
        self,
        mode: str = "auto",
        include_screenshot: bool = False,
        som: bool = False,
        max_elements: int = 120,
        view: str = "auto",
        text_offset: int = 0,
        text_max_chars: int = 6000,
        text_scope: str | None = None,
        *,
        scope: str | None = None,
        window_id: int | None = None,
        region: list[int] | None = None,
        diff: bool = False,
        base_snapshot_id: str | None = None,
        offset: int | None = None,
        max_chars: int | None = None,
        query: str | None = None,
        include_controls: bool = True,
    ) -> ObservationSnapshot:
        observe_epoch_start = int(getattr(getattr(self.daemon, "action_lock", None), "stale_snapshot_epoch", 0) or 0)
        observe_stale_gen_start = int(getattr(self.daemon, "_snapshot_stale_generation", 0) or 0)
        raw_mode_in = str(mode or "auto").strip().lower()
        eff_scope = scope
        if eff_scope is None:
            if text_scope is not None:
                if raw_mode_in in ("markdown", "text"):
                    eff_scope = text_scope
            elif raw_mode_in == "text":
                eff_scope = "document"
        norm = normalize_observe_request(mode=raw_mode_in, scope=eff_scope, view=view)
        req_mode = norm["mode"]
        resolved_scope = norm["scope"]
        scope_explicit = bool(norm.get("scope_explicit"))
        overview = bool(norm["overview"])
        eff_offset = int(offset) if offset is not None else int(text_offset or 0)
        eff_max_chars = int(max_chars) if max_chars is not None else int(text_max_chars or 6000)
        cap = max(1, min(int(max_elements or 120), 250))

        sw, sh = await self.daemon.sway.get_screen_size()
        self.daemon.coords.set_screen_size(sw, sh)

        windows = await self.daemon.sway.list_windows()
        if window_id is not None:
            try:
                window_id = int(window_id)  # type: ignore[arg-type]
            except (TypeError, ValueError) as exc:
                raise HTTPException(
                    status_code=400,
                    detail={"error_code": "invalid_window_id", "error": f"window_id must be an integer: {window_id!r}"},
                ) from exc
            if not any(w.get("id") == window_id for w in windows or []):
                raise HTTPException(
                    status_code=404,
                    detail={
                        "error_code": "window_not_found",
                        "error": f"No Sway window with id {window_id}",
                        "window_id": window_id,
                        "known_window_ids": [w.get("id") for w in windows or []],
                    },
                )
        active_win = next((w for w in windows if w.get("focused")), windows[0] if windows else None)
        active_win_norm = self.normalize_active_window_dict(active_win)
        prev_snapshot = self.daemon.latest_snapshot
        base_snap: ObservationSnapshot | None = None
        if base_snapshot_id:
            pair = self.daemon._snapshots.get(str(base_snapshot_id))
            if pair is not None:
                base_snap = pair[1]
        if base_snap is None and diff:
            base_snap = prev_snapshot

        app_label = f"{(active_win or {}).get('app_id') or ''} {(active_win or {}).get('window_class') or ''}".lower()
        chrome_focused = self.daemon.browser.is_running and (
            active_win is None
            or any(k in app_label for k in ("chrome", "chromium"))
        )
        chrome_pid_for_dialog = getattr(getattr(getattr(self.daemon, "browser", None), "launcher", None), "pid", None)
        dialog_win = select_dialog_window(windows, chrome_pid=chrome_pid_for_dialog)
        has_native_dialog_over_chrome = bool(
            active_win
            and active_win.get("floating")
            and not self.daemon._is_terminal_window(active_win)
            and not any(k in app_label for k in ("chrome", "chromium"))
        )

        elements: list[UIElement] = []
        browser_state: dict[str, Any] = await self.daemon.browser.get_browser_state()
        if browser_state.get("tab_id") and "active_tab_id" not in browser_state:
            browser_state["active_tab_id"] = browser_state["tab_id"]

        needs_human = False
        needs_human_reason = ""
        mode_used = req_mode
        screenshot_bytes: bytes | None = None
        preserve_refs = False
        preserve_all_refs = False
        table_raw: str | None = None
        text_table_raw: str | None = None
        native_grouped = False
        dialog_lines: list[str] = []

        async def _ensure_screenshot() -> bytes:
            nonlocal screenshot_bytes
            if screenshot_bytes is None:
                screenshot_bytes, (cw, ch) = await self.daemon.sway.capture_screenshot(allow_placeholder=True)
                self.daemon.last_screenshot_bytes = screenshot_bytes
                self.daemon.coords.set_screen_size(cw, ch)
            return screenshot_bytes

        def _win_roi(win: dict[str, Any] | None) -> list[int] | None:
            if region:
                return [int(region[0]), int(region[1]), int(region[2]), int(region[3])]
            if win:
                r = win.get("rect") or {}
                rw, rh = int(r.get("width", 0)), int(r.get("height", 0))
                if rw > 16 and rh > 16:
                    return [int(r.get("x", 0)), int(r.get("y", 0)), rw, rh]
            return None

        def _active_roi() -> list[int] | None:
            return _win_roi(active_win)

        meta: dict[str, Any] = {
            "sources": {},
            "view": str(view or "auto"),
            "mode": req_mode,
            "scope": resolved_scope,
            "overview": overview,
            "window_id": window_id,
            "region": list(region) if region else None,
            "diff": bool(diff),
            "base_snapshot_id": base_snapshot_id,
            "adapter_snapshot_id": None,
            "query": query,
            "include_controls": bool(include_controls),
            "offset": eff_offset,
            "max_chars": eff_max_chars,
            "visual_blind_spot": None,
            "ocr_raw_count": 0,
            "ocr_kept_count": 0,
            "dedup_dropped": 0,
            "dedup_kept_secondary": 0,
            "atspi_count": 0,
            "atspi_timed_out": False,
            "coverage": None,
            "browser_coverage": None,
            "skipped_frames": 0,
        }
        dedup_stats: dict[str, Any] = {}
        ocr_last_meta: dict[str, Any] = {}

        def _record_atspi(els: list[UIElement], atspi_meta_any: Any) -> None:
            meta["atspi_count"] = int(meta.get("atspi_count", 0)) + len(els)
            if isinstance(atspi_meta_any, dict) and "timed_out" in atspi_meta_any:
                meta["atspi_timed_out"] = bool(atspi_meta_any.get("timed_out"))
            if isinstance(atspi_meta_any, dict):
                meta["atspi"] = dict(atspi_meta_any)

        async def _recognize_ocr(roi: list[int] | None) -> list[UIElement]:
            nonlocal ocr_last_meta
            try:
                ocr_png = await _ensure_screenshot()
                ocr_els, ocr_meta_any = await self.daemon.ocr.recognize(ocr_png, roi=roi)
            except Exception as exc:
                ocr_err = f"{exc.__class__.__name__}: {exc}"[:500]
                logger.warning("OCR unavailable (observe mode=%s, roi=%s): %s", req_mode, roi, ocr_err)
                meta["ocr_unavailable"] = True
                meta["ocr_error"] = ocr_err
                meta["ocr_empty"] = True
                meta["ocr_raw_count"] = 0
                ocr_last_meta = {"unavailable": True, "error": ocr_err, "count": 0}
                meta["ocr"] = dict(ocr_last_meta)
                meta["ocr_last_meta"] = meta["ocr"]
                return []
            if isinstance(ocr_meta_any, dict):
                ocr_last_meta = ocr_meta_any
                meta["ocr"] = dict(ocr_meta_any)
                meta["ocr_last_meta"] = meta["ocr"]
            meta["ocr_raw_count"] = len(ocr_els)
            if not ocr_els:
                meta["ocr_empty"] = True
                logger.warning(
                    "OCR returned 0 elements (observe mode=%s, roi=%s); recording ocr_empty in snapshot meta",
                    req_mode,
                    roi,
                )
            return ocr_els

        def _merge_ocr(current: list[UIElement], ocr_els: list[UIElement]) -> list[UIElement]:
            merged = self.dedup_merge_elements(current, ocr_els, stats=dedup_stats)
            meta["ocr_kept_count"] = int(meta.get("ocr_kept_count", 0)) + max(0, len(merged) - len(current))
            return merged

        async def _browser_observe(cap_local: int) -> tuple[list[UIElement], dict[str, Any], bool, str]:
            try:
                return await self.daemon.browser.observe(max_elements=cap_local, view=view)
            except TypeError:
                return await self.daemon.browser.observe(max_elements=cap_local)

        target_win: dict[str, Any] | None = None
        if not overview:
            target_win = self.resolve_target_window(windows, window_id)
        target_pid = int(target_win.get("pid")) if target_win and target_win.get("pid") is not None else None
        eff_window_id = window_id if window_id is not None else (target_win.get("id") if target_win else None)

        explicit_native_target = bool(
            window_id is not None and target_win is not None and not self.daemon._is_chrome_window(target_win)
        )
        branch_mode = req_mode
        observe_channel = resolve_observe_channel(
            req_mode=req_mode,
            browser_running=bool(self.daemon.browser.is_running),
            active_win=active_win,
            target_win=target_win,
            window_id=window_id,
            chrome_pid=getattr(getattr(self.daemon.browser, "launcher", None), "pid", None),
            chrome_focused=bool(chrome_focused or self.daemon._is_chrome_window(active_win)),
            has_native_dialog_over_chrome=has_native_dialog_over_chrome,
            scope=resolved_scope if scope_explicit else None,
            overview=overview,
        )
        meta["observe_channel"] = observe_channel
        if observe_channel == "native_text":
            branch_mode = "markdown"
        elif explicit_native_target and branch_mode in ("browser", "auto"):
            branch_mode = "desktop"
        meta["branch_mode"] = branch_mode
        use_browser_channel = observe_channel == "browser" and not explicit_native_target

        if use_browser_channel:
            adapter_mode = req_mode if req_mode in ("markdown", "browser") else "auto"
            adapter_scope = resolved_scope if resolved_scope in ("main", "viewport", "document") else (
                "main" if adapter_mode == "markdown" else "viewport"
            )
            if adapter_mode == "auto" and not scope_explicit:
                adapter_scope = "auto"
            result: dict[str, Any] = {}
            try:
                obs_page_fn = self.daemon.browser.observe_page
                try:
                    obs_params = inspect.signature(obs_page_fn).parameters
                except (TypeError, ValueError):
                    obs_params = {}
                obs_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in obs_params.values())
                extra_obs_kwargs: dict[str, Any] = {}
                if "windows" in obs_params or obs_varkw:
                    extra_obs_kwargs["windows"] = windows
                if "active_win" in obs_params or obs_varkw:
                    extra_obs_kwargs["active_win"] = active_win
                result = await obs_page_fn(
                    mode=adapter_mode,
                    scope=adapter_scope,
                    view=view,
                    max_elements=cap,
                    offset=eff_offset,
                    max_chars=eff_max_chars,
                    query=query,
                    include_controls=include_controls,
                    diff=bool(diff),
                    base_snapshot_id=self.adapter_base_snapshot_id(base_snapshot_id) if diff else None,
                    **extra_obs_kwargs,
                )
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("adapter observe_page failed, legacy fallback: %s", exc)
                result = {}
            if result.get("ok"):
                registry = self.daemon.browser.current_ref_elements()
                seen_refs: set[str] = set()
                deduped_registry: list[UIElement] = []
                for reg_el in registry:
                    if reg_el.ref and reg_el.ref not in seen_refs:
                        seen_refs.add(reg_el.ref)
                        deduped_registry.append(reg_el)
                is_markdown_result = (
                    str(result.get("mode") or "") == "markdown"
                    or adapter_mode == "markdown"
                    or req_mode == "markdown"
                )
                if is_markdown_result:
                    elements = list(deduped_registry)
                    preserve_all_refs = True
                else:
                    elements = deduped_registry[:cap]
                meta["registry_total"] = len(deduped_registry)
                meta["display_cap"] = cap
                preserve_refs = True
                b_state = dict(result.get("browser_state") or {})
                if b_state.get("tab_id") and "active_tab_id" not in b_state:
                    b_state["active_tab_id"] = b_state["tab_id"]
                browser_state = b_state
                needs_human = bool(result.get("needs_human"))
                needs_human_reason = str(result.get("needs_human_reason") or "")
                mode_used = str(result.get("mode_used") or f"browser_{adapter_mode}")
                meta["adapter_snapshot_id"] = result.get("snapshot_id")
                effective_scope = adapter_scope
                if isinstance(result.get("coverage"), dict):
                    meta["coverage"] = result.get("coverage")
                    meta["browser_coverage"] = result.get("coverage")
                    cov_scope = result["coverage"].get("scope")
                    if isinstance(cov_scope, str) and cov_scope in ("main", "viewport", "document"):
                        effective_scope = cov_scope
                        meta["scope"] = cov_scope
                if effective_scope == "auto":
                    result_scope = result.get("scope")
                    if isinstance(result_scope, str) and result_scope in ("main", "viewport", "document"):
                        effective_scope = result_scope
                        meta["scope"] = result_scope
                    else:
                        effective_scope = resolved_scope
                if isinstance(result.get("diff"), dict):
                    meta["diff_payload"] = result.get("diff")
                raw_table = result.get("compact_table")
                if raw_table is None and result.get("markdown"):
                    raw_table = str(result.get("markdown"))
                table_raw = str(raw_table or "")
                if result.get("mode") == "markdown" or adapter_mode == "markdown":
                    mm = result.get("markdown_meta") or {}
                    meta["text"] = {
                        "total_chars": int(mm.get("total_chars") or 0),
                        "offset": int(mm.get("offset") or eff_offset),
                        "next_offset": mm.get("next_offset"),
                        "truncated": bool(mm.get("truncated")),
                        "scope": effective_scope,
                        "source": "browser_markdown",
                    }
                if region and adapter_mode != "markdown" and result.get("mode") != "markdown":
                    region_before = len(elements)
                    filtered = filter_elements_by_region(elements, region)
                    if len(filtered) != region_before:
                        elements = filtered
                        meta["region_filtered"] = {
                            "before": region_before,
                            "after": len(filtered),
                            "region": [int(v) for v in region],
                        }
                        try:
                            table_raw = self.daemon.browser.format_browser_table(elements)
                        except Exception as exc:  # pragma: no cover - defensive
                            logger.debug("region table re-render failed: %s", exc)
            else:
                b_els, b_state, nh, nh_reason = await _browser_observe(cap)
                if b_state.get("tab_id"):
                    b_state["active_tab_id"] = b_state["tab_id"]
                browser_state = b_state
                elements = b_els
                needs_human = nh
                needs_human_reason = nh_reason
                mode_used = f"browser_{self.daemon.browser.mode}"

            if dialog_win is not None and self.daemon.browser.is_running:
                meta["dialog_window_id"] = dialog_win.get("id")
                dialog_els, dialog_meta = await self.daemon.atspi.collect(
                    sway_windows=windows,
                    exclude_chrome=True,
                    window_id=dialog_win.get("id"),
                    screen_size=(sw, sh),
                )
                _record_atspi(dialog_els, dialog_meta)
                dialog_els = [
                    e
                    for e in dialog_els
                    if e.role in ("dialog", "window", "button", "textbox", "link", "treeitem", "listitem")
                ]
                if region:
                    dialog_els = filter_elements_by_region(dialog_els, region)
                if dialog_els:
                    if preserve_refs:
                        max_ref = max(
                            self.next_ref_number(elements),
                            int(meta.get("registry_total") or 0),
                        )
                        for d_el in dialog_els:
                            max_ref += 1
                            d_el.ref = f"@e{max_ref}"
                        dialog_lines = [self.daemon._compact_line(d_el) for d_el in dialog_els]
                        elements = [*dialog_els, *elements]
                    else:
                        elements = self.dedup_merge_elements(dialog_els, elements, stats=dedup_stats)

            interactive_cnt = sum(1 for e in elements if e.role in INTERACTIVE_BROWSER_ROLES)
            is_markdown_channel = bool(
                preserve_all_refs
                or req_mode == "markdown"
                or adapter_mode == "markdown"
                or str(result.get("mode") or "") == "markdown"
                or str(result.get("mode_used") or "").endswith("markdown")
            )
            if interactive_cnt < 3 and not is_markdown_channel:
                raw_png = await _ensure_screenshot()
                roi = _active_roi()
                ocr_els = await _recognize_ocr(roi)
                before_ocr_len = len(elements)
                elements = _merge_ocr(elements, ocr_els)
                ocr_added = elements[before_ocr_len:]
                icon_els = await asyncio.to_thread(
                    self.daemon.som.detect_icon_candidates, raw_png, existing_elements=elements, roi=roi
                )
                before_icon_len = len(elements)
                elements = self.dedup_merge_elements(elements, icon_els, stats=dedup_stats)
                icon_added = elements[before_icon_len:]
                mode_used = f"{mode_used}+ocr+vision"
                fused_added = [*ocr_added, *icon_added]
                if fused_added and preserve_refs:
                    fuse_start = max(
                        self.next_ref_number(elements),
                        int(meta.get("registry_total") or 0),
                    )
                    for fused_el in fused_added:
                        fuse_start += 1
                        fused_el.ref = f"@e{fuse_start}"
                    if table_raw is not None:
                        extra_lines = "\n".join(self.daemon._compact_line(el) for el in fused_added)
                        table_raw = f"{table_raw}\n{extra_lines}" if table_raw else extra_lines
                    meta["browser_blind_spot_fused"] = {
                        "ocr_added": len(ocr_added),
                        "icon_added": len(icon_added),
                    }
            elif is_markdown_channel:
                meta["visual_blind_spot_skipped_markdown"] = True

        elif branch_mode in ("auto", "desktop"):
            atspi_els, atspi_meta = await self.daemon.atspi.collect(
                sway_windows=windows,
                exclude_chrome=False,
                target_pid=target_pid,
                window_id=eff_window_id,
                screen_size=(sw, sh),
            )
            _record_atspi(atspi_els, atspi_meta)
            if region:
                atspi_els = [e for e in atspi_els if _rect_intersects(e.bbox_screen, region)]
            elements = atspi_els
            mode_used = "desktop_atspi"
            native_grouped = True
            roi = _win_roi(target_win)
            blind = needs_visual_blind_spot(
                elements, roi, top_exclude_px=0 if region else 80
            )
            meta["visual_blind_spot"] = blind
            if blind["trigger"] or meta.get("atspi_timed_out"):
                raw_png = await _ensure_screenshot()
                body_roi = blind.get("body_roi") or roi
                ocr_els = await _recognize_ocr(body_roi)
                elements = _merge_ocr(elements, ocr_els)
                icon_els = await asyncio.to_thread(
                    self.daemon.som.detect_icon_candidates, raw_png, existing_elements=elements, roi=body_roi
                )
                elements = self.dedup_merge_elements(elements, icon_els, stats=dedup_stats)
                mode_used = "desktop_atspi+ocr+som"

        elif branch_mode in ("markdown", "text"):
            reused_ctrl_els: list[UIElement] | None = None
            text_res: dict[str, Any] | None = None
            full_text_for_hitl = ""
            if include_controls:
                ctrl_els, ctrl_meta = await self.daemon.atspi.collect(
                    sway_windows=windows,
                    target_pid=target_pid,
                    window_id=eff_window_id,
                    screen_size=(sw, sh),
                    include_text=True,
                )
                _record_atspi(ctrl_els, ctrl_meta)
                if region:
                    ctrl_els = filter_elements_by_region(ctrl_els, region)
                reused_ctrl_els = ctrl_els
                meta_dict = ctrl_meta if isinstance(ctrl_meta, dict) else {}
                text_truncated = bool(meta_dict.get("text_truncated")) or any(
                    bool((el.backend_handle or {}).get("text_truncated")) for el in ctrl_els
                )
                traversal_truncated = bool(
                    meta_dict.get("traversal_truncated")
                    or meta_dict.get("truncated")
                    or meta_dict.get("timed_out")
                    or meta_dict.get("partial")
                )
                if query:
                    seg_full = text_segments_from_accessible(ctrl_els, offset=0, max_chars=10_000_000)
                else:
                    seg_full = text_segments_from_accessible(ctrl_els, offset=eff_offset, max_chars=eff_max_chars)
                if int(seg_full.get("segment_count") or 0) > 0 and not text_truncated and not traversal_truncated:
                    if query:
                        full_raw = str(seg_full.get("text") or "")
                        full_text_for_hitl = full_raw
                        q_slice, q_total, q_trunc, q_next, q_filtered = self._paginate_query_text(
                            full_raw, query, eff_offset, eff_max_chars
                        )
                        text_res = {
                            "text": q_slice,
                            "total_chars": q_total,
                            "offset": eff_offset,
                            "next_offset": q_next,
                            "truncated": q_trunc,
                            "query_filtered": q_filtered,
                            "source": "atspi_collect_reuse",
                            "text_truncated": False,
                        }
                    else:
                        text_res = {
                            **seg_full,
                            "source": "atspi_collect_reuse",
                            "text_truncated": False,
                        }
            if text_res is None:
                req_off = 0 if query else eff_offset
                req_max = max(eff_max_chars, 200_000) if query else eff_max_chars
                text_res = await self.daemon.atspi.extract_text(
                    sway_windows=windows,
                    target_pid=target_pid,
                    window_id=eff_window_id,
                    offset=req_off,
                    max_chars=req_max,
                    screen_size=(sw, sh),
                )
                if query:
                    full_raw = str(text_res.get("text") or "")
                    full_text_for_hitl = full_raw
                    q_slice, q_total, q_trunc, q_next, q_filtered = self._paginate_query_text(
                        full_raw, query, eff_offset, eff_max_chars
                    )
                    text_res = {
                        **text_res,
                        "text": q_slice,
                        "total_chars": q_total,
                        "offset": eff_offset,
                        "next_offset": q_next,
                        "truncated": q_trunc,
                        "query_filtered": q_filtered,
                    }
            text_slice = str(text_res.get("text") or "")
            if not full_text_for_hitl:
                full_text_for_hitl = text_slice
            total_chars = int(text_res.get("total_chars") or 0)
            truncated = bool(text_res.get("truncated"))
            if text_slice or total_chars > 0 or (query and full_text_for_hitl):
                mode_used = "desktop_text"
                meta["text"] = {
                    "total_chars": total_chars,
                    "offset": int(text_res.get("offset") or eff_offset),
                    "next_offset": text_res.get("next_offset"),
                    "truncated": truncated,
                    "scope": resolved_scope,
                    "source": str(text_res.get("source") or "atspi_text"),
                }
                if text_res.get("query_filtered"):
                    meta["text"]["query_filtered"] = True
                text_table_raw = text_slice
                elements = []
                if include_controls:
                    if reused_ctrl_els is not None:
                        elements = reused_ctrl_els
                    else:
                        ctrl_els, ctrl_meta = await self.daemon.atspi.collect(
                            sway_windows=windows,
                            target_pid=target_pid,
                            window_id=eff_window_id,
                            screen_size=(sw, sh),
                        )
                        _record_atspi(ctrl_els, ctrl_meta)
                        if region:
                            ctrl_els = filter_elements_by_region(ctrl_els, region)
                        elements = ctrl_els
            else:
                ocr_els = await _recognize_ocr(_win_roi(target_win))
                meta["ocr_kept_count"] = len(ocr_els)
                full_text = cluster_ocr_paragraphs(ocr_els)
                full_text_for_hitl = full_text
                text_slice, total_chars, truncated, next_off, q_filtered = self._paginate_query_text(
                    full_text, query, eff_offset, eff_max_chars
                )
                mode_used = "desktop_text_ocr"
                meta["text"] = {
                    "total_chars": total_chars,
                    "offset": eff_offset,
                    "next_offset": next_off,
                    "truncated": truncated,
                    "scope": resolved_scope,
                    "source": "ocr_paragraphs",
                }
                if q_filtered:
                    meta["text"]["query_filtered"] = True
                text_table_raw = text_slice
                elements = ocr_els
            if not needs_human and full_text_for_hitl:
                text_url = str(browser_state.get("url") or "")
                text_title = str(browser_state.get("title") or active_win_norm.get("title") or "")
                try:
                    nh_text, reason_text = detect_hitl_challenge(
                        text_url, text_title, [], extra_texts=[full_text_for_hitl]
                    )
                except TypeError:
                    nh_text, reason_text = False, ""
                    for pattern_obj, pattern_reason in HITL_CHALLENGE_PATTERNS:
                        if pattern_obj.search(full_text_for_hitl):
                            nh_text, reason_text = True, pattern_reason
                            break
                if nh_text:
                    needs_human = True
                    needs_human_reason = reason_text

        elif req_mode == "ocr":
            await _ensure_screenshot()
            ocr_els = await _recognize_ocr(_win_roi(target_win))
            meta["ocr_kept_count"] = len(ocr_els)
            elements = ocr_els
            mode_used = "ocr"

        elif req_mode == "visual":
            raw_png = await _ensure_screenshot()
            roi = _win_roi(target_win)
            if chrome_focused and not explicit_native_target and self.daemon.browser.is_running:
                b_els, b_state, nh, nh_reason = await _browser_observe(cap)
                if b_state.get("tab_id"):
                    b_state["active_tab_id"] = b_state["tab_id"]
                browser_state = b_state
                elements = b_els
                needs_human = nh
                needs_human_reason = nh_reason
            else:
                atspi_els, atspi_meta_vis = await self.daemon.atspi.collect(
                    sway_windows=windows,
                    target_pid=target_pid,
                    window_id=eff_window_id,
                    screen_size=(sw, sh),
                )
                _record_atspi(atspi_els, atspi_meta_vis)
                if region:
                    atspi_els = filter_elements_by_region(atspi_els, region)
                elements = atspi_els

            ocr_els = await _recognize_ocr(roi)
            elements = _merge_ocr(elements, ocr_els)
            icon_els = await asyncio.to_thread(
                self.daemon.som.detect_icon_candidates, raw_png, existing_elements=elements, roi=roi
            )
            elements = self.dedup_merge_elements(elements, icon_els, stats=dedup_stats)
            mode_used = "visual_som"

        else:
            raise HTTPException(status_code=400, detail=f"Unsupported observe mode: {req_mode!r}")

        if not preserve_all_refs and not preserve_refs:
            elements = elements[:cap]
        if preserve_refs:
            for el in elements:
                el.name = sanitize_untrusted_text(el.name, 140)
                if el.value is not None:
                    el.value = sanitize_untrusted_text(str(el.value), 120)
        else:
            for idx, el in enumerate(elements, start=1):
                el.ref = f"@e{idx}"
                el.name = sanitize_untrusted_text(el.name, 140)
                if el.value is not None:
                    el.value = sanitize_untrusted_text(str(el.value), 120)

        if not needs_human:
            nh2, reason2 = detect_hitl_challenge(
                str(browser_state.get("url") or ""),
                str(browser_state.get("title") or active_win_norm.get("title") or ""),
                elements,
            )
            if nh2:
                needs_human = True
                needs_human_reason = reason2

        cur_url = str(browser_state.get("url") or "")
        if self.daemon._human_cleared_url and cur_url and cur_url != self.daemon._human_cleared_url:
            self.daemon._human_cleared_url = ""
        if needs_human and self.daemon._human_cleared_url and cur_url == self.daemon._human_cleared_url:
            needs_human = False
            needs_human_reason = ""

        if needs_human and self.daemon.action_lock.mode == ControlMode.AI_AUTO.value:
            self.daemon.action_lock.set_mode(
                ControlMode.NEEDS_HUMAN.value,
                reason=needs_human_reason,
                origin="daemon:hitl_challenge",
            )
            await self.daemon.broadcast_event(
                "needs_human",
                {
                    "control_mode": self.daemon.action_lock.mode,
                    "reason": needs_human_reason,
                    **self.daemon.action_lock.lock_diagnostics,
                },
            )

        if text_table_raw is not None:
            raw_table = text_table_raw
            if elements and include_controls:
                ctrl_els_for_table = [
                    el
                    for el in elements
                    if not (
                        mode_used == "desktop_text_ocr"
                        and str(getattr(el, "source", "") or "") == ElementSource.OCR.value
                    )
                ]
                ctrl_lines = "\n".join(self.daemon._compact_line(el) for el in ctrl_els_for_table)
                if ctrl_lines:
                    raw_table = f"{raw_table}\n{ctrl_lines}" if raw_table else ctrl_lines
            compact_table = wrap_untrusted_page_block(raw_table)
        elif table_raw is not None:
            full_raw = table_raw
            if dialog_lines:
                full_raw = "\n".join([*dialog_lines, full_raw]) if full_raw else "\n".join(dialog_lines)
            compact_table = wrap_untrusted_page_block(full_raw)
        elif diff and not preserve_refs and branch_mode in ("auto", "desktop", "ocr", "visual"):
            base_is_chrome = self.daemon._get_scroll_engine().snapshot_channel_is_chrome(base_snap)
            if base_is_chrome is True:
                base_els: list[UIElement] = []
                meta["diff_channel_mismatch"] = True
            else:
                base_els = list(base_snap.elements) if base_snap is not None else []
            diff_lines, diff_payload = diff_native_elements(base_els, elements)
            meta["diff_payload"] = diff_payload
            compact_table = wrap_untrusted_page_block("\n".join(diff_lines))
        elif native_grouped:
            compact_table = wrap_untrusted_page_block(self.format_native_table(elements))
        else:
            raw_table = "\n".join(self.daemon._compact_line(el) for el in elements)
            compact_table = wrap_untrusted_page_block(raw_table)

        screenshot_b64: str | None = None
        if include_screenshot:
            raw_png = await _ensure_screenshot()
            if som:
                out_png, out_w, out_h = await asyncio.to_thread(
                    self.daemon.som.annotate, raw_png, elements, max_width=1280
                )
            else:
                out_png, out_w, out_h = await asyncio.to_thread(
                    self.daemon.som.resize_image, raw_png, max_width=1280
                )
            self.daemon.last_screenshot_scale_size = (out_w, out_h)
            screenshot_b64 = base64.b64encode(out_png).decode("ascii")
        elif som:
            meta["som_skipped"] = True

        meta["sources"] = dict(collections.Counter(str(el.source) for el in elements))
        meta["dedup_dropped"] = int(dedup_stats.get("dedup_dropped", 0))
        meta["dedup_kept_secondary"] = int(dedup_stats.get("dedup_kept_secondary", 0))
        coverage = browser_state.get("coverage") if isinstance(browser_state, dict) else None
        if coverage is not None and meta.get("coverage") is None:
            meta["coverage"] = coverage
            meta["browser_coverage"] = coverage
        if isinstance(meta.get("coverage"), dict) and meta["coverage"].get("skipped_frames") is not None:
            meta["skipped_frames"] = int(meta["coverage"].get("skipped_frames") or 0)
        elif isinstance(browser_state, dict) and browser_state.get("skipped_frames") is not None:
            meta["skipped_frames"] = int(browser_state.get("skipped_frames") or 0)
        if ocr_last_meta:
            meta["ocr"] = dict(ocr_last_meta)
            meta["ocr_last_meta"] = meta["ocr"]
        meta["lock"] = self.daemon.action_lock.lock_diagnostics
        meta["snapshot_epoch"] = int(observe_epoch_start)
        meta["snapshot_stale_generation"] = int(observe_stale_gen_start)

        epoch_now = int(getattr(getattr(self.daemon, "action_lock", None), "stale_snapshot_epoch", 0) or 0)
        gen_now = int(getattr(self.daemon, "_snapshot_stale_generation", 0) or 0)
        snapshot_superseded = epoch_now != observe_epoch_start or gen_now != observe_stale_gen_start
        if snapshot_superseded:
            meta["snapshot_superseded"] = True

        snap_id = f"snap_{uuid.uuid4().hex[:10]}"
        snapshot = ObservationSnapshot(
            snapshot_id=snap_id,
            timestamp=round(time.time(), 3),
            mode_used=mode_used,
            screen_size=[self.daemon.coords.screen_w, self.daemon.coords.screen_h],
            control_mode=self.daemon.action_lock.mode,
            active_window=active_win_norm,
            browser_state=browser_state,
            elements=elements,
            compact_table=compact_table,
            needs_human=needs_human or (self.daemon.action_lock.mode == ControlMode.NEEDS_HUMAN.value),
            needs_human_reason=needs_human_reason or self.daemon.action_lock.needs_human_reason,
            screenshot_b64=screenshot_b64,
            screenshot_mime="image/png",
            meta=meta,
        )

        if not snapshot_superseded:
            self.daemon._snapshots[snap_id] = (observe_epoch_start, snapshot)
            while len(self.daemon._snapshots) > 8:
                self.daemon._snapshots.popitem(last=False)
            self.daemon.latest_snapshot = snapshot
            self.daemon._snapshot_invalidated = False
            await self.daemon.broadcast_event(
                "overlay_elements",
                {
                    "snapshot_id": snap_id,
                    "mode_used": mode_used,
                    "screen_size": snapshot.screen_size,
                    "elements": [e.to_dict() for e in elements],
                },
            )
        return snapshot

    async def ui_find(
        self,
        *,
        text: str | None = None,
        pattern: str | None = None,
        role: str | None = None,
        selector: str | None = None,
        checked: Any = "any",
        near_text: str | None = None,
        in_viewport: bool = False,
        window_id: int | None = None,
        offset: int = 0,
        limit: int = 20,
    ) -> dict[str, Any]:
        ui_find_stale_gen_start = int(getattr(self.daemon, "_snapshot_stale_generation", 0) or 0)
        has_criterion = bool(text or pattern or role or selector or near_text) or (
            isinstance(checked, bool) or str(checked or "any").strip().lower() not in ("", "any", "all", "none")
        )
        if not has_criterion:
            return {
                "ok": False,
                "error": "ui_find requires at least one of text/pattern/role/selector/checked/near_text",
                "total": 0,
                "matches": [],
                "elements": [],
                "source": "none",
                "truncated": False,
            }
        if pattern:
            try:
                re.compile(str(pattern), re.IGNORECASE)
            except re.error as exc:
                return {
                    "ok": False,
                    "error_code": "invalid_pattern",
                    "error": f"Invalid ui_find pattern {pattern!r}: {exc}",
                    "total": 0,
                    "matches": [],
                    "elements": [],
                    "source": "none",
                    "truncated": False,
                }
        self.raise_if_latest_snapshot_stale(context="ui_find")
        windows = await self.daemon.sway.list_windows()
        if window_id is not None:
            try:
                window_id = int(window_id)  # type: ignore[arg-type]
            except (TypeError, ValueError):
                return {
                    "ok": False,
                    "error_code": "invalid_window_id",
                    "error": f"window_id must be an integer: {window_id!r}",
                    "total": 0,
                    "matches": [],
                    "elements": [],
                    "source": "none",
                    "truncated": False,
                }
            if not any(w.get("id") == window_id for w in windows or []):
                return {
                    "ok": False,
                    "error_code": "window_not_found",
                    "error": f"No Sway window with id {window_id}",
                    "window_id": window_id,
                    "known_window_ids": [w.get("id") for w in windows or []],
                    "total": 0,
                    "matches": [],
                    "elements": [],
                    "source": "none",
                    "truncated": False,
                }
        active_win = next((w for w in windows if w.get("focused")), windows[0] if windows else None)
        target_win = self.resolve_target_window(windows, window_id)

        browser_ok = bool(self.daemon.browser.is_running) and getattr(self.daemon.browser, "mode", "") != "zero_cdp"
        use_browser = bool(
            browser_ok
            and (
                self.daemon._is_chrome_window(target_win)
                or (window_id is None and (active_win is None or self.daemon._is_chrome_window(active_win)))
            )
        )
        if use_browser:
            try:
                result = await self.daemon.browser.ui_find(
                    text=text,
                    pattern=pattern,
                    role=role,
                    selector=selector,
                    checked=checked,
                    near_text=near_text,
                    in_viewport=bool(in_viewport),
                    offset=int(offset or 0),
                    limit=int(limit or 20),
                )
            except re.error as exc:
                return {
                    "ok": False,
                    "error_code": "invalid_pattern",
                    "error": f"Invalid ui_find pattern {pattern!r}: {exc}",
                    "total": 0,
                    "matches": [],
                    "elements": [],
                    "source": "browser",
                    "truncated": False,
                }
            result = dict(result)
            result["source"] = "browser"
            if result.get("ok"):
                self.raise_if_latest_snapshot_stale(context="ui_find")
                registry = self.daemon.browser.current_ref_elements()
                seen: set[str] = set()
                uniq: list[UIElement] = []
                for reg_el in registry:
                    if reg_el.ref and reg_el.ref not in seen:
                        seen.add(reg_el.ref)
                        uniq.append(reg_el)
                fresh_bstate = result.get("browser_state")
                if not isinstance(fresh_bstate, dict) and hasattr(self.daemon.browser, "get_browser_state"):
                    try:
                        fresh_bstate = await self.daemon.browser.get_browser_state()
                    except Exception:
                        fresh_bstate = None
                active_win_norm = self.normalize_active_window_dict(target_win or active_win)
                if self.daemon.latest_snapshot is not None:
                    dialog_window_id = (self.daemon.latest_snapshot.meta or {}).get("dialog_window_id")
                    preserved = [
                        el
                        for el in self.daemon.latest_snapshot.elements
                        if self.is_dialog_origin_element(el, dialog_window_id)
                    ]
                    merged = list(uniq)
                    if preserved:
                        adapter_refs = {el.ref for el in uniq if el.ref}
                        max_ref = self.next_ref_number(merged)
                        for el in preserved:
                            if el.ref and el.ref in adapter_refs:
                                max_ref += 1
                                el.ref = f"@e{max_ref}"
                                adapter_refs.add(el.ref)
                            merged.append(el)
                    self.daemon.latest_snapshot.elements = merged
                    self.daemon.latest_snapshot.timestamp = round(time.time(), 3)
                    if active_win_norm:
                        self.daemon.latest_snapshot.active_window = active_win_norm
                    if isinstance(fresh_bstate, dict) and fresh_bstate:
                        self.daemon.latest_snapshot.browser_state = {
                            **(self.daemon.latest_snapshot.browser_state or {}),
                            **fresh_bstate,
                        }
                    if not str(self.daemon.latest_snapshot.mode_used or "").startswith("browser"):
                        self.daemon.latest_snapshot.mode_used = str(
                            result.get("mode_used") or f"browser_{getattr(self.daemon.browser, 'mode', 'cdp')}"
                        )
                    self.daemon.latest_snapshot.meta = {
                        **(self.daemon.latest_snapshot.meta or {}),
                        "adapter_snapshot_id": result.get("snapshot_id"),
                    }
                    result["snapshot_id"] = self.daemon.latest_snapshot.snapshot_id
                else:
                    snap = await self.ensure_snapshot_for_found([], "ui_find")
                    snap.elements = uniq
                    if active_win_norm:
                        snap.active_window = active_win_norm
                    if isinstance(fresh_bstate, dict) and fresh_bstate:
                        snap.browser_state = dict(fresh_bstate)
                    snap.meta = {**(snap.meta or {}), "adapter_snapshot_id": result.get("snapshot_id")}
                    result["snapshot_id"] = snap.snapshot_id
                if int(getattr(self.daemon, "_snapshot_stale_generation", 0) or 0) == ui_find_stale_gen_start:
                    self.daemon._snapshot_invalidated = False
                result["elements"] = [e.to_dict() for e in (result.get("elements") or [])]
            return result

        target_pid = int(target_win.get("pid")) if target_win and target_win.get("pid") is not None else None
        eff_window_id = window_id if window_id is not None else (target_win.get("id") if target_win else None)
        sw, sh = await self.daemon.sway.get_screen_size()
        all_els, meta_collect = await self.daemon.atspi.collect(
            sway_windows=windows,
            target_pid=target_pid,
            window_id=eff_window_id,
            screen_size=(sw, sh),
            max_nodes=5000,
            include_text=True,
        )
        meta_dict = meta_collect if isinstance(meta_collect, dict) else {}
        scan_meta: dict[str, Any] = {
            k: meta_dict[k]
            for k in (
                "traversal_truncated",
                "text_truncated",
                "partial",
                "partial_count",
                "timed_out",
                "visited_nodes",
                "max_visited_nodes",
                "max_nodes",
                "max_depth",
                "records_capped",
                "visited_capped",
                "child_truncated",
                "child_truncated_count",
                "child_capped",
                "raw_depth_capped",
                "eff_depth_capped",
                "raw_depth_pruned_count",
                "eff_depth_pruned_count",
                "max_children_per_node",
                "frame_title_missing",
                "worker_stream_error",
                "resident_stream_error",
                "one_shot_stream_error",
                "worker_bad_line_count",
                "bad_line_count",
                "resident_bad_line_count",
                "one_shot_bad_line_count",
            )
            if k in meta_dict
        }
        try:
            child_truncated_count = int(meta_dict.get("child_truncated_count") or 0)
        except (TypeError, ValueError):
            child_truncated_count = 0
        scan_truncated = bool(
            meta_dict.get("truncated")
            or meta_dict.get("traversal_truncated")
            or meta_dict.get("text_truncated")
            or meta_dict.get("partial")
            or meta_dict.get("timed_out")
            or meta_dict.get("records_capped")
            or meta_dict.get("visited_capped")
            or meta_dict.get("child_truncated")
            or child_truncated_count > 0
            or meta_dict.get("child_capped")
            or meta_dict.get("raw_depth_capped")
            or meta_dict.get("eff_depth_capped")
        )
        warnings: list[str] = []
        if selector:
            warnings.append("selector is browser-only; ignored on the native route")
        pairs_result = search_native_elements(
            all_els,
            text=text,
            pattern=pattern,
            role=role,
            checked=checked,
            near_text=near_text,
            in_viewport=bool(in_viewport),
            screen_size=(sw, sh),
        )
        if isinstance(pairs_result, dict):
            return {
                **pairs_result,
                **scan_meta,
                "truncated": bool(pairs_result.get("truncated") or scan_truncated),
                "source": "atspi",
                "window_id": eff_window_id,
            }
        pairs = pairs_result
        source = "atspi"
        nearby_pool: list[UIElement] = all_els
        if not pairs:
            roi: list[int] | None = None
            roi_win = target_win or active_win
            if roi_win:
                r = roi_win.get("rect") or {}
                if int(r.get("width", 0)) > 16 and int(r.get("height", 0)) > 16:
                    roi = [int(r.get("x", 0)), int(r.get("y", 0)), int(r.get("width", 0)), int(r.get("height", 0))]
            try:
                ocr_png, _sz = await self.daemon.sway.capture_screenshot(allow_placeholder=True)
                ocr_els, _ocr_meta = await self.daemon.ocr.recognize(ocr_png, roi=roi)
                ocr_pairs = search_native_elements(
                    ocr_els,
                    text=text,
                    pattern=pattern,
                    role=role,
                    checked=checked,
                    near_text=near_text,
                    in_viewport=bool(in_viewport),
                    screen_size=(sw, sh),
                )
                if isinstance(ocr_pairs, dict):
                    warnings.append(str(ocr_pairs.get("error") or ocr_pairs.get("error_code") or "invalid pattern"))
                else:
                    pairs = ocr_pairs
                if pairs:
                    source = "ocr_fallback"
                    self.daemon.last_screenshot_bytes = ocr_png
                    nearby_pool = list(ocr_els)
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("ui_find OCR fallback failed: %s", exc)
                warnings.append(f"OCR fallback unavailable: {exc}")
        total = len(pairs)
        if scan_truncated:
            if source == "ocr_fallback":
                warnings.append(
                    "AT-SPI scan incomplete (truncated/partial/timed_out/capped); "
                    "matches shown via OCR fallback, but the AT-SPI scan is not a "
                    "verified whole-window total"
                )
            elif total == 0:
                warnings.append(
                    "AT-SPI scan incomplete (truncated/partial/timed_out/capped): "
                    "0 matches in the scanned portion does not prove the target is absent; "
                    "total=0 is the scanned-portion count, not a verified whole-window total"
                )
            else:
                warnings.append(
                    "AT-SPI scan incomplete (truncated/partial/timed_out/capped): "
                    f"total={total} is the match count in the scanned portion only, "
                    "not a verified whole-window total"
                )
        start = max(0, int(offset or 0))
        page_limit = max(1, int(limit or 20))
        page_pairs = pairs[start : start + page_limit]
        page_els = [el for el, _info in page_pairs]
        nearby_by_match: dict[int, list[UIElement]] = {}
        extra_els: list[UIElement] = []
        extra_ids: set[int] = set()
        for el, _info in page_pairs:
            neighbors = self.native_nearby_controls(el, nearby_pool)
            nearby_by_match[id(el)] = neighbors
            for neighbor in neighbors:
                if id(neighbor) in extra_ids:
                    continue
                extra_ids.add(id(neighbor))
                extra_els.append(neighbor)
        register_els = list(page_els) + [
            el for el in extra_els if id(el) not in {id(pe) for pe in page_els}
        ]
        snap = await self.ensure_snapshot_for_found(register_els, "ui_find_native")
        if int(getattr(self.daemon, "_snapshot_stale_generation", 0) or 0) == ui_find_stale_gen_start:
            self.daemon._snapshot_invalidated = False
        matches: list[dict[str, Any]] = []
        for el, info in page_pairs:
            ref = el.ref or ""
            m = re.match(r"^@e(\d+)$", ref)
            matches.append(
                {
                    "ref": ref,
                    "ref_index": (int(m.group(1)) - 1) if m else -1,
                    "role": info["role"],
                    "name": info["name"],
                    "value": info.get("value"),
                    "checked": info.get("checked"),
                    "context": info.get("context", ""),
                    "group_title": info.get("group_title", ""),
                    "scroll_percent": None,
                    "in_viewport": bool(info.get("in_viewport")),
                    "bbox_screen": list(el.bbox_screen),
                    "center": list(el.center),
                    "distance_px": info.get("distance_px"),
                    "actions": info.get("actions", []),
                    "nearby_controls": [
                        {
                            "ref": neighbor.ref or "",
                            "role": neighbor.role,
                            "name": neighbor.name,
                            "checked": element_is_checked(neighbor),
                        }
                        for neighbor in nearby_by_match.get(id(el), [])
                        if neighbor.ref
                    ],
                }
            )
        return {
            "ok": True,
            "total": total,
            "offset": start,
            "limit": page_limit,
            "count": len(matches),
            "matches": matches,
            "elements": [e.to_dict() for e in page_els],
            "truncated": bool((start + page_limit) < total or scan_truncated),
            **scan_meta,
            "source": source,
            "snapshot_id": snap.snapshot_id,
            "window_id": eff_window_id,
            "warnings": warnings,
            "query": {
                "text": text,
                "pattern": pattern,
                "role": role,
                "selector": selector,
                "checked": checked,
                "near_text": near_text,
                "in_viewport": bool(in_viewport),
            },
        }
