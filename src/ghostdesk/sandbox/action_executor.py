"""Target resolution, post-verify context, semantic ui_action, and batch/action execution."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import inspect
import logging
import os
import re
import time
from typing import Any

from fastapi import HTTPException

from ghostdesk.models import ControlMode, ElementSource, ObservationSnapshot, UIElement, VerifyResult
from ghostdesk.sandbox.action_lock import _SERIAL_HELD_BY_BATCH
from ghostdesk.sandbox.browser.adapter import INTERACTIVE_BROWSER_ROLES, detect_hitl_challenge
from ghostdesk.sandbox.daemon_helpers import _NATIVE_ROLE_ALIASES, normalize_verify_mode, resolve_batch_timeout_s
from ghostdesk.sandbox.desktop.atspi import INTERACTIVE_ROLES as ATSPI_INTERACTIVE_ROLES

logger = logging.getLogger(__name__)


class ActionExecutor:
    """Executes single actions, batches, `ui_action`, target resolution, and post-verify probes."""

    def __init__(self, daemon: Any) -> None:
        self.daemon = daemon

    def lookup_ref(self, ref: str, snapshot_id: str | None = None) -> UIElement:
        norm_ref = ref.strip()
        if not norm_ref.startswith("@"):
            norm_ref = f"@{norm_ref}"

        snap: ObservationSnapshot | None = None
        if snapshot_id:
            pair = self.daemon._snapshots.get(snapshot_id)
            if pair is None:
                raise HTTPException(
                    status_code=409,
                    detail=f"Unknown, expired or stale snapshot_id {snapshot_id!r}; call observe first.",
                )
            epoch, snap = pair
            if epoch != self.daemon.action_lock.stale_snapshot_epoch:
                raise HTTPException(
                    status_code=409,
                    detail=f"Snapshot {snapshot_id!r} is stale after human takeover; call observe first.",
                )
            snap_meta = getattr(snap, "meta", None)
            if isinstance(snap_meta, dict) and snap_meta.get("snapshot_superseded"):
                raise HTTPException(
                    status_code=409,
                    detail=f"Snapshot {snapshot_id!r} is stale (superseded); call observe first.",
                )
            snap_gen = snap_meta.get("snapshot_stale_generation") if isinstance(snap_meta, dict) else None
            if snap_gen is not None:
                try:
                    cur_gen = int(getattr(self.daemon, "_snapshot_stale_generation", 0) or 0)
                    snap_gen_int = int(snap_gen)
                except (TypeError, ValueError):
                    snap_gen_int = None
                    cur_gen = None
                if snap_gen_int is not None and cur_gen is not None and snap_gen_int != cur_gen:
                    raise HTTPException(
                        status_code=409,
                        detail=f"Snapshot {snapshot_id!r} is stale after a superseding action; call observe first.",
                    )
        else:
            if self.daemon.latest_snapshot is None:
                raise HTTPException(status_code=409, detail="No active observation snapshot; call observe first.")
            pair = self.daemon._snapshots.get(self.daemon.latest_snapshot.snapshot_id)
            if pair and pair[0] != self.daemon.action_lock.stale_snapshot_epoch:
                raise HTTPException(
                    status_code=409,
                    detail="Latest snapshot is stale after human takeover; call observe first.",
                )
            snap = self.daemon.latest_snapshot

        for el in snap.elements:
            if el.ref == norm_ref:
                return el

        browser = getattr(self.daemon, "browser", None)
        is_latest_snap = snap is getattr(self.daemon, "latest_snapshot", None)
        if browser is not None and is_latest_snap:
            lookup_fn = getattr(browser, "lookup_ref", None)
            if callable(lookup_fn):
                try:
                    found = lookup_fn(norm_ref)
                except Exception:
                    found = None
                if found is not None:
                    return found  # type: ignore[return-value]
            registry_fn = getattr(browser, "current_ref_elements", None)
            if callable(registry_fn):
                try:
                    for el in registry_fn() or []:
                        if getattr(el, "ref", None) == norm_ref:
                            return el  # type: ignore[return-value]
                except Exception:
                    pass
        raise HTTPException(
            status_code=404,
            detail=f"Element ref {norm_ref!r} not found in snapshot {snap.snapshot_id}",
        )

    async def resolve_target(
        self,
        ref: str | None = None,
        text: str | None = None,
        x: float | None = None,
        y: float | None = None,
        coord_space: str = "screen",
        snapshot_id: str | None = None,
        cadence: str = "normal",
        role: str | None = None,
        index: int = 0,
        near_text: str | None = None,
    ) -> tuple[list[int] | None, tuple[float, float] | None, UIElement | None]:
        matched: UIElement | None = None

        if ref:
            matched = self.lookup_ref(ref, snapshot_id=snapshot_id)
        elif text:
            search_snap = self.daemon.latest_snapshot
            if search_snap is None:
                fresh_snap = await self.daemon.observe(mode="auto")
                search_snap = self.daemon.latest_snapshot or fresh_snap
            needle = text.strip().lower()
            needle_nospace = re.sub(r"\s+", "", needle)
            exact_hits = [e for e in search_snap.elements if e.name.strip().lower() == needle]
            sub_hits = [
                e
                for e in search_snap.elements
                if needle in e.name.lower() or (e.value and needle in str(e.value).lower())
            ]
            nospace_hits = (
                [
                    e
                    for e in search_snap.elements
                    if needle_nospace in re.sub(r"\s+", "", e.name.lower())
                    or (e.value and needle_nospace in re.sub(r"\s+", "", str(e.value).lower()))
                ]
                if needle_nospace
                else []
            )
            pool = exact_hits or sub_hits or nospace_hits
            want_index = max(0, int(index or 0))
            role_filter = ""
            role_mismatch = False
            if role:
                role_filter = _NATIVE_ROLE_ALIASES.get(
                    str(role).strip().lower(), str(role).strip().lower()
                )
                role_pool = [e for e in pool if e.role == role_filter]
                if role_pool and len(role_pool) < len(pool):
                    pool = role_pool
                elif not role_pool and pool:
                    role_mismatch = True
            near_anchors_missing = False
            near_needs_fresh_find = False
            if near_text:
                near_low = str(near_text).strip().lower()
                anchors = [
                    (float(e.center[0]), float(e.center[1]))
                    for e in search_snap.elements
                    if near_low in str(e.name or "").lower()
                    or near_low in str((e.backend_handle or {}).get("group_name") or "").lower()
                    or near_low in str((e.backend_handle or {}).get("group_title") or "").lower()
                ]
                if anchors:
                    def _near_dist(el: UIElement) -> float:
                        cx, cy = float(el.center[0]), float(el.center[1])
                        return min(abs(cx - ax) + abs(cy - ay) for ax, ay in anchors)

                    in_group = [
                        e
                        for e in pool
                        if near_low in str((e.backend_handle or {}).get("group_name") or "").lower()
                        or near_low in str((e.backend_handle or {}).get("group_title") or "").lower()
                    ]
                    if in_group:
                        pool = in_group
                    elif pool:
                        pool = sorted(pool, key=_near_dist)
                        if want_index < len(pool):
                            best_dist = _near_dist(pool[want_index])
                            ambiguous_tie = (
                                want_index + 1 < len(pool)
                                and abs(_near_dist(pool[want_index + 1]) - best_dist) <= 10.0
                            )
                            if best_dist > 350.0 or ambiguous_tie:
                                near_needs_fresh_find = True
                else:
                    near_anchors_missing = True
            index_oob = bool(pool) and want_index >= len(pool)
            hard_fallback = (not pool) or role_mismatch or near_anchors_missing or index_oob

            found_matched: UIElement | None = None
            if hard_fallback or near_needs_fresh_find:
                found: dict[str, Any] = {}
                try:
                    found = await self.daemon.ui_find(
                        text=text,
                        role=role_filter or role,
                        near_text=near_text,
                        limit=max(20, want_index + 1),
                    )
                except Exception:
                    if not near_needs_fresh_find:
                        raise
                    found = {}
                found_matches = found.get("matches") or []
                found_pool: list[UIElement] = []
                if found.get("ok") and len(found_matches) > want_index:
                    found_ref = str(found_matches[want_index].get("ref") or "")
                    if found_ref and self.daemon.latest_snapshot is not None:
                        found_pool = [e for e in self.daemon.latest_snapshot.elements if e.ref == found_ref]
                        if not found_pool:
                            try:
                                found_pool = [self.lookup_ref(found_ref)]
                            except Exception:
                                found_pool = []
                if found_pool:
                    found_matched = found_pool[0]
                elif hard_fallback:
                    if role_mismatch:
                        detail = (
                            f"No UI element matching text {text!r} with role {role_filter!r} "
                            f"(near_text={near_text!r}); ui_find found none - refusing to click a wrong-role element"
                        )
                    elif near_anchors_missing:
                        detail = (
                            f"No UI element matching text {text!r} near {near_text!r} "
                            f"(anchor not in snapshot); ui_find found none - refusing to guess the first match"
                        )
                    elif index_oob:
                        detail = (
                            f"index {want_index} out of range for text {text!r} "
                            f"({len(pool)} snapshot matches); ui_find found none at that index"
                        )
                    else:
                        detail = f"No visible UI element matching text {text!r}"
                    raise HTTPException(status_code=404, detail=detail)

            if found_matched is not None:
                matched = found_matched
            else:
                pool.sort(
                    key=lambda e: (
                        0 if e.role in INTERACTIVE_BROWSER_ROLES or e.role in ATSPI_INTERACTIVE_ROLES else 1
                    )
                )
                matched = pool[want_index]

        if matched is not None:
            if matched.source == ElementSource.CDP_AX.value:
                matched = await self.daemon.browser.prepare_element_for_action(matched, cadence=cadence)
            elif matched.source == ElementSource.ATSPI.value:
                wins = await self.daemon.sway.list_windows()
                relocated = await self.daemon.atspi.relocate_element(matched.backend_handle, sway_windows=wins)
                if relocated is not None:
                    matched.bbox_screen = relocated
                    matched.center = [relocated[0] + relocated[2] // 2, relocated[1] + relocated[3] // 2]
            return (matched.bbox_screen, None, matched)

        if x is not None and y is not None:
            space = str(coord_space or "screen").strip().lower()
            if space in ("norm1000", "norm", "normalized", "permille"):
                nx, ny = self.daemon.coords.norm1000_to_screen([float(x), float(y)])
                return (None, (float(nx), float(ny)), None)
            if space in ("auto", "vlm", "screenshot") and self.daemon.last_screenshot_scale_size:
                sx, sy = self.daemon.coords.vlm_to_screen(
                    [float(x), float(y)], self.daemon.last_screenshot_scale_size
                )
                return (None, (float(sx), float(sy)), None)
            return (None, (float(x), float(y)), None)

        return (None, None, None)

    @staticmethod
    def browser_state_url_known(bstate: Any) -> bool:
        if not isinstance(bstate, dict):
            return False
        url = bstate.get("url", None)
        if url is None:
            return False
        if str(url):
            return True
        if bstate.get("running") is False:
            return False
        if str(bstate.get("mode") or "") == "zero_cdp":
            return False
        return True

    def annotate_pre_state_url(self, pre_state: Any, bstate: Any) -> Any:
        if pre_state is None:
            return None
        known = self.browser_state_url_known(bstate)
        try:
            pre_state.url_known = known
        except Exception:  # pragma: no cover - defensive
            pass
        try:
            pre_state.url = str((bstate or {}).get("url") or "") if known else None
        except Exception:  # pragma: no cover - defensive
            pass
        try:
            if not known and not getattr(pre_state, "title", None):
                pre_state.title = None
        except Exception:  # pragma: no cover - defensive
            pass
        return pre_state

    async def post_verify_context(
        self,
        pre_state: Any = None,
        mode: str = "light",
    ) -> tuple[dict[str, Any], list[UIElement] | None, bool, str]:
        bstate = await self.daemon.browser.get_browser_state()
        wins = await self.daemon.sway.list_windows()
        active_after = next((w for w in wins if w.get("focused")), None)
        post_url_known = self.browser_state_url_known(bstate)
        if not post_url_known and isinstance(bstate, dict):
            bstate = {**bstate, "url": None}
            if not bstate.get("title"):
                bstate = {**bstate, "title": None}
        changed = False
        if pre_state is not None:
            pre_url_raw = getattr(pre_state, "url", None)
            url_known_attr = getattr(pre_state, "url_known", None)
            url_known = bool(url_known_attr) if url_known_attr is not None else pre_url_raw is not None
            pre_url = str(pre_url_raw or "") if url_known else None
            pre_title = str(getattr(pre_state, "title", "") or "")
            pre_wid = getattr(pre_state, "active_window_id", None)
            if url_known and post_url_known and str(bstate.get("url") or "") != pre_url:
                changed = True
            if post_url_known and pre_title and str(bstate.get("title") or "") != pre_title:
                changed = True
            if pre_wid is not None and active_after is not None and active_after.get("id") != pre_wid:
                changed = True
        if str(mode or "light").strip().lower() != "full" or not changed:
            nh, nh_reason = detect_hitl_challenge(
                str(bstate.get("url") or ""), str(bstate.get("title") or ""), []
            )
            return (bstate, None, nh, nh_reason)

        chrome_focused = active_after is not None and self.daemon._is_chrome_window(active_after)
        if chrome_focused and self.daemon.browser.is_running and self.daemon.browser.mode == "stealth_cdp":
            obs_fn = self.daemon.browser.observe
            try:
                params = inspect.signature(obs_fn).parameters
            except (TypeError, ValueError):
                params = {}
            accepts_preserve = (
                "preserve_refs" in params
                or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
            )
            if accepts_preserve:
                els, bstate2, nh, nh_reason = await obs_fn(max_elements=80, preserve_refs=True)
            else:
                saved_refs: dict[str, Any] = {}
                for attr in ("_ref_registry", "_ref_elements", "_ref_map", "_ref_snapshot_id"):
                    if hasattr(self.daemon.browser, attr):
                        val = getattr(self.daemon.browser, attr)
                        saved_refs[attr] = dict(val) if isinstance(val, dict) else (list(val) if isinstance(val, list) else val)
                try:
                    els, bstate2, nh, nh_reason = await obs_fn(max_elements=80)
                finally:
                    for attr, val in saved_refs.items():
                        setattr(self.daemon.browser, attr, val)
            if isinstance(bstate2, dict) and not self.browser_state_url_known(bstate2):
                bstate2 = {**bstate2, "url": None}
                if not bstate2.get("title"):
                    bstate2 = {**bstate2, "title": None}
            return (bstate2, els, nh, nh_reason)

        target_pid = int(active_after.get("pid")) if active_after and active_after.get("pid") is not None else None
        els, _ = await self.daemon.atspi.collect(
            sway_windows=wins,
            target_pid=target_pid,
            window_id=active_after.get("id") if active_after else None,
            screen_size=(self.daemon.coords.screen_w, self.daemon.coords.screen_h),
        )
        nh, nh_reason = detect_hitl_challenge(str(bstate.get("url") or ""), str(bstate.get("title") or ""), els)
        return (bstate, els, nh, nh_reason)

    async def ui_action(
        self,
        *,
        action: str = "invoke",
        ref: str | None = None,
        text: str | None = None,
        index: int = 0,
        role: str | None = None,
        near_text: str | None = None,
        window_id: int | None = None,
        snapshot_id: str | None = None,
        action_name: str | None = None,
        value: Any = None,
        verify: str | None = "light",
    ) -> dict[str, Any]:
        lock = getattr(self.daemon, "action_lock", None)
        if lock is not None and getattr(lock, "blocks_ai_actions", False):
            return self.daemon._desktop_locked_result()
        serial = getattr(lock, "serial_lock", None) if lock is not None else None
        kwargs = {
            "action": action,
            "ref": ref,
            "text": text,
            "index": index,
            "role": role,
            "near_text": near_text,
            "window_id": window_id,
            "snapshot_id": snapshot_id,
            "action_name": action_name,
            "value": value,
            "verify": verify,
        }
        if serial is not None:
            async with serial:
                return await self.ui_action_locked(**kwargs)
        return await self.ui_action_locked(**kwargs)

    async def ui_action_locked(
        self,
        *,
        action: str = "invoke",
        ref: str | None = None,
        text: str | None = None,
        index: int = 0,
        role: str | None = None,
        near_text: str | None = None,
        window_id: int | None = None,
        snapshot_id: str | None = None,
        action_name: str | None = None,
        value: Any = None,
        verify: str | None = "light",
    ) -> dict[str, Any]:
        lock_now = getattr(self.daemon, "action_lock", None)
        if lock_now is not None and getattr(lock_now, "blocks_ai_actions", False):
            return self.daemon._desktop_locked_result()
        kind = str(action or "invoke").strip().lower()
        verify_mode = str(verify or "light").strip().lower()
        if verify_mode not in ("full", "light", "none"):
            verify_mode = "light"

        def _fail(
            error_code: str,
            error: str,
            *,
            target: dict[str, Any] | None = None,
            result: dict[str, Any] | None = None,
        ) -> dict[str, Any]:
            return {
                "ok": False,
                "status": "error",
                "error_code": error_code,
                "error": error,
                "action": kind,
                "target": target or {},
                "role": (target or {}).get("role", ""),
                "actions": list((target or {}).get("actions") or []),
                "result": result,
                "action_result": result,
                "verify": VerifyResult(
                    settled=True,
                    changed=False,
                    warnings=[f"verify skipped: {error_code}"],
                    url_before=None,
                    url_after=None,
                ).to_dict(),
            }

        if kind not in ("invoke", "set_value"):
            return _fail(
                "unsupported_action",
                f"Unsupported ui_action action {kind!r}; expected 'invoke' or 'set_value'",
                target={"ref": ref, "actions": []},
            )
        if kind == "set_value" and value is None:
            return _fail(
                "value_required",
                "ui_action(action='set_value') requires a 'value' argument",
                target={"ref": ref, "actions": []},
            )

        el: UIElement | None = None
        resolution = ""
        target_search_meta: dict[str, Any] = {}
        if ref:
            try:
                el = self.lookup_ref(str(ref), snapshot_id=snapshot_id)
                resolution = "ref"
            except Exception as exc:
                detail = getattr(exc, "detail", None) or str(exc)
                return _fail("ref_not_found", str(detail), target={"ref": str(ref), "actions": []})
        elif text:
            try:
                windows = await self.daemon.sway.list_windows()
            except Exception:
                windows = []
            if window_id is not None and not any(w.get("id") == window_id for w in windows or []):
                return _fail(
                    "window_not_found",
                    f"No Sway window with id {window_id}",
                    target={"text": text, "window_id": window_id, "actions": []},
                )
            target_win = self.daemon._resolve_target_window(windows, window_id)
            target_pid = int(target_win.get("pid")) if target_win and target_win.get("pid") is not None else None
            eff_window_id = window_id if window_id is not None else (target_win.get("id") if target_win else None)
            try:
                sw, sh = await self.daemon.sway.get_screen_size()
            except Exception:
                sw = int(getattr(self.daemon.coords, "screen_w", 1920) or 1920)
                sh = int(getattr(self.daemon.coords, "screen_h", 1080) or 1080)
            try:
                all_els, meta_collect = await self.daemon.atspi.collect(
                    sway_windows=windows,
                    target_pid=target_pid,
                    window_id=eff_window_id,
                    screen_size=(sw, sh),
                    max_nodes=5000,
                    include_text=True,
                )
            except Exception as exc:
                return _fail(
                    "target_search_failed",
                    f"AT-SPI full-tree search failed: {exc}",
                    target={"text": text, "actions": []},
                )
            search_meta_dict = meta_collect if isinstance(meta_collect, dict) else {}
            target_search_meta = {
                k: search_meta_dict[k]
                for k in ("truncated", "partial")
                if k in search_meta_dict
            }
            from ghostdesk.sandbox.daemon_helpers import search_native_elements

            pairs_result = search_native_elements(
                all_els,
                text=text,
                role=role,
                near_text=near_text,
                screen_size=(sw, sh),
            )
            if isinstance(pairs_result, dict):
                search_fail = _fail(
                    str(pairs_result.get("error_code") or "invalid_pattern"),
                    str(pairs_result.get("error") or "Invalid pattern"),
                    target={"text": text, "role": role, "actions": [], **target_search_meta},
                )
                search_fail.update(target_search_meta)
                return search_fail
            pairs = pairs_result
            want = max(0, int(index or 0))
            if want >= len(pairs):
                not_found = _fail(
                    "target_not_found",
                    f"No AT-SPI element matching text {text!r} (index {want}, total {len(pairs)})",
                    target={"text": text, "role": role, "total": len(pairs), "actions": [], **target_search_meta},
                )
                not_found.update(target_search_meta)
                return not_found
            el = pairs[want][0]
            resolution = "text_full_tree"
            try:
                await self.daemon._ensure_snapshot_for_found([el], "ui_action")
            except Exception:
                pass
        else:
            return _fail(
                "target_required",
                "ui_action requires a target: pass 'ref' (preferred) or 'text'",
                target={"actions": []},
            )

        handle = dict(el.backend_handle or {}) if isinstance(getattr(el, "backend_handle", None), dict) else {}
        handle_actions = [str(a) for a in (handle.get("actions") or []) if str(a)]
        target_info: dict[str, Any] = {
            "ref": el.ref or ref,
            "role": el.role,
            "name": el.name,
            "source": el.source,
            "bbox_screen": list(el.bbox_screen),
            "atspi_path": handle.get("atspi_path"),
            "actions": handle_actions,
            "resolution": resolution,
            **target_search_meta,
        }
        if el.source and str(el.source) != ElementSource.ATSPI.value:
            unsupported = _fail(
                "unsupported_source",
                f"ui_action is a native AT-SPI action; element source is {el.source!r}",
                target=target_info,
            )
            unsupported.update(target_search_meta)
            return unsupported
        atspi_path = handle.get("atspi_path")
        if not atspi_path:
            missing_path = _fail(
                "missing_atspi_path",
                "Element has no AT-SPI path (backend_handle.atspi_path missing); cannot perform native action",
                target=target_info,
            )
            missing_path.update(target_search_meta)
            return missing_path

        verify_engine = getattr(self.daemon, "verify_engine", None)
        pre_state = None
        if verify_mode != "none" and verify_engine is not None:
            try:
                bstate_pre = await self.daemon.browser.get_browser_state()
            except Exception:
                bstate_pre = {}
            try:
                awin_pre = await self.daemon.sway.get_active_window()
            except Exception:
                awin_pre = None
            try:
                pre_state = await verify_engine.capture_pre_state(
                    browser_state=bstate_pre,
                    active_window=awin_pre,
                    elements=[el],
                )
                pre_state = self.annotate_pre_state_url(pre_state, bstate_pre)
            except Exception:
                pre_state = None

        atspi_obj = getattr(self.daemon, "atspi", None)
        perform_result: dict[str, Any] | None = None
        expected_meta = {
            "app_pid": handle.get("app_pid") or handle.get("pid"),
            "role": el.role,
            "name": el.name,
        }
        try:
            if atspi_obj is not None and hasattr(atspi_obj, "perform_action"):
                perf_fn = atspi_obj.perform_action
                try:
                    perf_params = inspect.signature(perf_fn).parameters
                except (TypeError, ValueError):
                    perf_params = {}
                accepts_expected = (
                    "expected_meta" in perf_params
                    or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in perf_params.values())
                )
                if accepts_expected:
                    perform_result = await perf_fn(
                        atspi_path,
                        action=kind,
                        action_name=action_name,
                        value=value,
                        expected_meta=expected_meta,
                    )
                else:
                    perform_result = await perf_fn(
                        atspi_path,
                        action=kind,
                        action_name=action_name,
                        value=value,
                    )
            elif atspi_obj is not None and kind == "invoke" and hasattr(atspi_obj, "invoke_action"):
                perform_result = await atspi_obj.invoke_action(atspi_path, action_name=action_name)
            elif atspi_obj is not None and kind == "set_value" and hasattr(atspi_obj, "set_value_action"):
                perform_result = await atspi_obj.set_value_action(atspi_path, value=value)
            else:
                perform_result = {
                    "ok": False,
                    "error_code": "atspi_performer_unavailable",
                    "error": "AT-SPI collector does not expose perform_action/invoke_action/set_value_action",
                    "actions": handle_actions,
                }
        except Exception as exc:
            perform_result = {
                "ok": False,
                "error_code": "atspi_perform_failed",
                "error": f"AT-SPI perform failed: {exc}",
                "actions": handle_actions,
            }
        if not isinstance(perform_result, dict):
            perform_result = {
                "ok": False,
                "error_code": "atspi_perform_failed",
                "error": "AT-SPI perform returned a non-dict result",
                "actions": handle_actions,
            }

        fresh_actions = [str(a) for a in (perform_result.get("actions") or []) if str(a)]
        if fresh_actions:
            target_info["actions"] = fresh_actions
        if perform_result.get("role"):
            target_info["role"] = str(perform_result["role"])

        pre_url = getattr(pre_state, "url", None)

        if not perform_result.get("ok"):
            error_code = str(perform_result.get("error_code") or "ui_action_failed")
            error_text = str(perform_result.get("error") or "AT-SPI action failed")
            failed = _fail(error_code, error_text, target=target_info, result=perform_result)
            failed.update(target_search_meta)
            failed["verify"] = VerifyResult(
                settled=True,
                changed=False,
                warnings=["verify skipped: ui_action did not succeed"],
                url_before=pre_url,
                url_after=pre_url,
            ).to_dict()
            return failed

        after_png: bytes | None = None
        if verify_mode == "none":
            verify_dict = VerifyResult(
                settled=True,
                changed=False,
                warnings=["verify=none: post-action verification skipped"],
                url_before=pre_url,
                url_after=pre_url,
            ).to_dict()
        elif pre_state is not None and verify_engine is not None:
            try:
                verify_res, after_png = await verify_engine.verify_post_action(
                    pre_state,
                    post_context_fn=lambda vm=verify_mode: self.daemon._post_verify_context(pre_state, mode=vm),
                    expect_change=True,
                )
                if after_png:
                    self.daemon.last_screenshot_bytes = after_png
                verify_dict = verify_res.to_dict() if hasattr(verify_res, "to_dict") else dict(verify_res)  # type: ignore[arg-type]
            except Exception as exc:
                verify_dict = VerifyResult(
                    settled=True,
                    changed=True,
                    warnings=[f"{verify_mode} verify failed: {exc}"],
                    url_before=pre_url,
                    url_after=None,
                ).to_dict()
        else:
            verify_dict = VerifyResult(
                settled=True,
                changed=True,
                warnings=["light verify: verify engine unavailable; trusting AT-SPI action result"],
                url_before=pre_url,
                url_after=pre_url,
            ).to_dict()

        self.daemon._mark_snapshot_stale("ui_action")
        cleared_url = str(getattr(self.daemon, "_human_cleared_url", "") or "")
        if verify_dict.get("needs_human") and cleared_url and str(verify_dict.get("url_after") or "") == cleared_url:
            verify_dict = {**verify_dict, "needs_human": False, "needs_human_reason": ""}
        trace_entry: dict[str, Any] | None = None
        traces_obj = getattr(self.daemon, "traces", None)
        if traces_obj is not None and hasattr(traces_obj, "record_step"):
            try:
                trace_entry = await asyncio.to_thread(
                    traces_obj.record_step,
                    op="ui_action",
                    args={
                        "action": kind,
                        "ref": el.ref or ref,
                        "text": text,
                        "action_name": action_name,
                        "has_value": value is not None,
                    },
                    resolved_target=dict(target_info),
                    latency_ms=0.0,
                    verify_dict=dict(verify_dict),
                    before_png=pre_state.raw_png if pre_state is not None else None,
                    after_png=after_png,
                    status="needs_human" if verify_dict.get("needs_human") else "ok",
                    recording_name=None,
                )
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("ui_action trace record failed: %s", exc)
                trace_entry = None
        if hasattr(self.daemon, "_ws_subscribers"):
            try:
                await self.daemon.broadcast_event("action_verified", {"op": "ui_action", "verify": verify_dict})
                if isinstance(trace_entry, dict):
                    await self.daemon.broadcast_event(
                        "trace_added",
                        {k: v for k, v in trace_entry.items() if not k.startswith("thumb_")},
                    )
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("ui_action broadcast failed: %s", exc)
        lock_obj = getattr(self.daemon, "action_lock", None)
        if (
            verify_dict.get("needs_human")
            and lock_obj is not None
            and getattr(lock_obj, "mode", None) == ControlMode.AI_AUTO.value
        ):
            try:
                lock_obj.set_mode(
                    ControlMode.NEEDS_HUMAN.value,
                    reason=str(verify_dict.get("needs_human_reason") or "ui_action verify flagged needs_human"),
                    origin="daemon:ui_action_verify_hitl",
                )
                if hasattr(self.daemon, "_ws_subscribers"):
                    await self.daemon.broadcast_event(
                        "needs_human",
                        {
                            "control_mode": lock_obj.mode,
                            "reason": lock_obj.needs_human_reason,
                            **lock_obj.lock_diagnostics,
                        },
                    )
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("ui_action needs_human lock failed: %s", exc)

        out: dict[str, Any] = {
            "ok": True,
            "status": "needs_human" if verify_dict.get("needs_human") else "ok",
            "action": kind,
            "target": target_info,
            "ref": el.ref or ref,
            "role": target_info.get("role", el.role),
            "actions": list(target_info.get("actions") or []),
            "result": perform_result,
            "action_result": perform_result,
            "verify": verify_dict,
        }
        out.update(target_search_meta)
        if perform_result.get("action_name"):
            out["action_name"] = perform_result["action_name"]
        if "via" in perform_result:
            out["via"] = perform_result["via"]
        if "value" in perform_result:
            out["value"] = perform_result["value"]
        out["snapshot_stale"] = True
        if isinstance(trace_entry, dict):
            out["trace"] = {k: v for k, v in trace_entry.items() if not k.startswith("thumb_")}
        return out

    async def execute_action(
        self,
        op_name: str,
        args: dict[str, Any],
        allow_during_human_takeover: bool = False,
        verify_override: str | None = None,
        *,
        _serial_held: bool = False,
    ) -> dict[str, Any]:
        if self.daemon.action_lock.blocks_ai_actions and not allow_during_human_takeover:
            return self.daemon._desktop_locked_result()

        held_by_batch = _serial_held or _SERIAL_HELD_BY_BATCH.get()
        async with contextlib.nullcontext() if held_by_batch else self.daemon.action_lock.serial_lock:
            if self.daemon.action_lock.blocks_ai_actions and not allow_during_human_takeover:
                return self.daemon._desktop_locked_result()

            t0 = time.perf_counter()
            cadence = str(args.get("cadence") or "normal")
            verify_mode = normalize_verify_mode(
                op_name, verify_override if verify_override is not None else args.get("verify")
            )
            pre_state = None
            if verify_mode != "none":
                bstate_pre = await self.daemon.browser.get_browser_state()
                awin_pre = await self.daemon.sway.get_active_window()
                pre_els = self.daemon.latest_snapshot.elements if self.daemon.latest_snapshot else None
                pre_state = await self.daemon.verify_engine.capture_pre_state(
                    browser_state=bstate_pre,
                    active_window=awin_pre,
                    elements=pre_els,
                )
                pre_state = self.annotate_pre_state_url(pre_state, bstate_pre)

            await self.daemon.broadcast_event("action_started", {"op": op_name, "args": args})

            resolved_meta: dict[str, Any] = {}
            act_detail: dict[str, Any] = {}

            try:
                if op_name == "click":
                    bbox, xy, el = await self.daemon._resolve_target(
                        ref=args.get("ref"),
                        text=args.get("text"),
                        x=args.get("x"),
                        y=args.get("y"),
                        coord_space=str(args.get("coord_space") or "screen"),
                        snapshot_id=args.get("snapshot_id"),
                        cadence=cadence,
                        role=args.get("role"),
                        index=int(args.get("index") or 0),
                        near_text=args.get("near_text"),
                    )
                    if bbox is None and xy is None:
                        raise HTTPException(status_code=400, detail="click requires ref, text, or (x, y)")
                    resolved_meta = {
                        "ref": el.ref if el else args.get("ref"),
                        "name": el.name if el else args.get("text"),
                        "bbox_screen": bbox,
                        "xy": list(xy) if xy else None,
                    }

                    backend = str(args.get("input_backend") or "compositor").lower()
                    if (
                        backend == "cdp"
                        and self.daemon.chrome_launcher.cdp is not None
                        and self.daemon.chrome_launcher.cdp.is_connected
                        and el is not None
                        and el.bbox_viewport is not None
                    ):
                        _, sid, _ = await self.daemon.browser._ensure_active_page_session(
                            self.daemon.chrome_launcher.cdp
                        )
                        vx = el.bbox_viewport[0] + el.bbox_viewport[2] * 0.5
                        vy = el.bbox_viewport[1] + el.bbox_viewport[3] * 0.5
                        btn = str(args.get("button") or "left")
                        for etype, extra in (
                            ("mouseMoved", {}),
                            ("mousePressed", {"button": btn, "clickCount": 1}),
                            ("mouseReleased", {"button": btn, "clickCount": 1}),
                        ):
                            await self.daemon.chrome_launcher.cdp.send(
                                "Input.dispatchMouseEvent",
                                {"type": etype, "x": vx, "y": vy, **extra},
                                session_id=sid,
                            )
                        act_detail = {"input_backend": "cdp", "viewport_xy": [round(vx, 2), round(vy, 2)]}
                    else:
                        act_detail = await self.daemon.input_client.click(
                            bbox_screen=bbox,
                            x=xy[0] if xy else None,
                            y=xy[1] if xy else None,
                            button=str(args.get("button") or "left"),
                            clicks=int(args.get("clicks") or 1),
                            modifiers=list(args.get("modifiers") or []),
                            exact=bool(args.get("exact", False)),
                            cadence=cadence,
                        )

                elif op_name == "hover":
                    bbox, xy, el = await self.daemon._resolve_target(
                        ref=args.get("ref"),
                        text=args.get("text"),
                        x=args.get("x"),
                        y=args.get("y"),
                        coord_space=str(args.get("coord_space") or "screen"),
                        snapshot_id=args.get("snapshot_id"),
                        cadence=cadence,
                        role=args.get("role"),
                        index=int(args.get("index") or 0),
                        near_text=args.get("near_text"),
                    )
                    if bbox is None and xy is None:
                        raise HTTPException(status_code=400, detail="hover requires ref, text, or (x, y)")
                    resolved_meta = {
                        "ref": el.ref if el else None,
                        "bbox_screen": bbox,
                        "xy": list(xy) if xy else None,
                    }
                    act_detail = await self.daemon.input_client.hover(
                        bbox_screen=bbox,
                        x=xy[0] if xy else None,
                        y=xy[1] if xy else None,
                        exact=bool(args.get("exact", False)),
                        cadence=cadence,
                    )

                elif op_name == "type":
                    if args.get("ref") or (args.get("x") is not None and args.get("y") is not None):
                        bbox, xy, el = await self.daemon._resolve_target(
                            ref=args.get("ref"),
                            x=args.get("x"),
                            y=args.get("y"),
                            coord_space=str(args.get("coord_space") or "screen"),
                            snapshot_id=args.get("snapshot_id"),
                            cadence=cadence,
                        )
                        resolved_meta = {"ref": el.ref if el else args.get("ref"), "bbox_screen": bbox}
                        await self.daemon.input_client.click(
                            bbox_screen=bbox,
                            x=xy[0] if xy else None,
                            y=xy[1] if xy else None,
                            cadence=cadence,
                        )
                        await asyncio.sleep(0.05)

                    raw_type_text = str(args.get("text") or "")
                    if raw_type_text.startswith("/workspace/") and not os.path.exists("/workspace"):
                        mapped_cand = (self.daemon.workspace_dir / raw_type_text[len("/workspace/") :]).resolve()
                        if (
                            str(mapped_cand).startswith(str(self.daemon.workspace_dir.resolve()))
                            and mapped_cand.exists()
                        ):
                            raw_type_text = str(mapped_cand)
                    act_detail = await self.daemon.input_client.type_text(
                        text=raw_type_text,
                        strategy=str(args.get("strategy") or "auto"),
                        cadence=cadence,
                        clear_first=bool(args.get("clear_first", False)),
                        submit=bool(args.get("submit", False)),
                        preserve_clipboard=bool(args.get("preserve_clipboard", True)),
                    )

                elif op_name == "press":
                    keys = str(args.get("keys") or "")
                    if not keys:
                        raise HTTPException(status_code=400, detail="press requires non-empty 'keys'")
                    key_state = str(args.get("state") or "tap").strip().lower()
                    resolved_meta = {"keys": keys, "state": key_state}
                    if key_state == "tap":
                        act_detail = await self.daemon.input_client.press(
                            keys=keys,
                            hold_ms=args.get("hold_ms"),
                            cadence=cadence,
                        )
                    elif key_state == "down":
                        act_detail = await self.daemon.input_client.key_down(keys=keys, cadence=cadence)
                    elif key_state == "up":
                        act_detail = await self.daemon.input_client.key_up(keys=keys, cadence=cadence)
                    else:
                        raise HTTPException(
                            status_code=400,
                            detail=f"press state must be 'tap', 'down', or 'up', got {key_state!r}",
                        )

                elif op_name in ("key_down", "key_up"):
                    keys = str(args.get("keys") or "")
                    if not keys:
                        raise HTTPException(status_code=400, detail=f"{op_name} requires non-empty 'keys'")
                    resolved_meta = {"keys": keys, "state": "down" if op_name == "key_down" else "up"}
                    if op_name == "key_down":
                        act_detail = await self.daemon.input_client.key_down(keys=keys, cadence=cadence)
                    else:
                        act_detail = await self.daemon.input_client.key_up(keys=keys, cadence=cadence)

                elif op_name == "scroll":
                    act_detail, resolved_meta = await self.daemon._get_scroll_engine().execute_scroll(
                        args,
                        cadence,
                        resolve_target_fn=self.daemon._resolve_target,
                    )

                elif op_name == "scroll_to":
                    act_detail = await self.daemon._execute_scroll_to(args, cadence)
                    resolved_meta = {
                        "ref": act_detail.get("ref"),
                        "name": act_detail.get("name"),
                        "percent": act_detail.get("percent"),
                        "bbox_screen": act_detail.get("bbox_screen"),
                    }

                elif op_name == "drag":
                    drag_space = str(args.get("coord_space") or "screen")
                    fbbox, fxy, fel = await self.daemon._resolve_target(
                        ref=args.get("from_ref"),
                        x=args.get("from_x"),
                        y=args.get("from_y"),
                        coord_space=drag_space,
                        snapshot_id=args.get("snapshot_id"),
                        cadence=cadence,
                    )
                    tbbox, txy, tel = await self.daemon._resolve_target(
                        ref=args.get("to_ref"),
                        x=args.get("to_x"),
                        y=args.get("to_y"),
                        coord_space=drag_space,
                        snapshot_id=args.get("snapshot_id"),
                        cadence=cadence,
                    )
                    if (fbbox is None and fxy is None) or (tbbox is None and txy is None):
                        raise HTTPException(
                            status_code=400,
                            detail="drag requires (from_ref or from_x/from_y) and (to_ref or to_x/to_y)",
                        )
                    resolved_meta = {
                        "from_ref": fel.ref if fel else args.get("from_ref"),
                        "to_ref": tel.ref if tel else args.get("to_ref"),
                    }
                    act_detail = await self.daemon.input_client.drag(
                        from_bbox=fbbox,
                        from_x=fxy[0] if fxy else None,
                        from_y=fxy[1] if fxy else None,
                        to_bbox=tbbox,
                        to_x=txy[0] if txy else None,
                        to_y=txy[1] if txy else None,
                        button=str(args.get("button") or "left"),
                        hold_ms=int(args.get("hold_ms") or 80),
                        cadence=cadence,
                    )

                elif op_name == "mouse_down":
                    btn = str(args.get("button") or "left").strip().lower()
                    if btn not in ("left", "right", "middle"):
                        raise HTTPException(status_code=400, detail=f"mouse_down invalid button {btn!r}")
                    bbox, xy, el = await self.daemon._resolve_target(
                        ref=args.get("ref"),
                        text=args.get("text"),
                        x=args.get("x"),
                        y=args.get("y"),
                        coord_space=str(args.get("coord_space") or "screen"),
                        snapshot_id=args.get("snapshot_id"),
                        cadence=cadence,
                        role=args.get("role"),
                        index=int(args.get("index") or 0),
                        near_text=args.get("near_text"),
                    )
                    resolved_meta = {
                        "ref": el.ref if el else args.get("ref"),
                        "bbox_screen": bbox,
                        "xy": list(xy) if xy else None,
                        "button": btn,
                    }
                    act_detail = await self.daemon.input_client.mouse_down(
                        bbox_screen=bbox,
                        x=xy[0] if xy else None,
                        y=xy[1] if xy else None,
                        button=btn,
                        modifiers=list(args.get("modifiers") or []),
                        exact=bool(args.get("exact", False)),
                        cadence=cadence,
                    )

                elif op_name == "mouse_up":
                    btn = str(args.get("button") or "left").strip().lower()
                    if btn not in ("left", "right", "middle", "all"):
                        raise HTTPException(status_code=400, detail=f"mouse_up invalid button {btn!r}")
                    space = str(args.get("coord_space") or "screen").strip().lower()
                    bbox, xy, el = await self.daemon._resolve_target(
                        ref=args.get("ref"),
                        text=args.get("text"),
                        x=args.get("x"),
                        y=args.get("y"),
                        coord_space=space,
                        snapshot_id=args.get("snapshot_id"),
                        cadence=cadence,
                        role=args.get("role"),
                        index=int(args.get("index") or 0),
                        near_text=args.get("near_text"),
                    )
                    dx_val = args.get("dx")
                    dy_val = args.get("dy")
                    if bbox is None and xy is None and (dx_val is not None or dy_val is not None):
                        dx_f = float(dx_val or 0.0)
                        dy_f = float(dy_val or 0.0)
                        if space in ("norm1000", "norm", "normalized", "permille"):
                            dx_f = dx_f / 1000.0 * float(self.daemon.coords.screen_w)
                            dy_f = dy_f / 1000.0 * float(self.daemon.coords.screen_h)
                        elif space in ("auto", "vlm", "screenshot") and self.daemon.last_screenshot_scale_size:
                            sw_s, sh_s = self.daemon.last_screenshot_scale_size
                            if sw_s > 0 and sh_s > 0:
                                dx_f = dx_f * (float(self.daemon.coords.screen_w) / float(sw_s))
                                dy_f = dy_f * (float(self.daemon.coords.screen_h) / float(sh_s))
                    else:
                        dx_f = float(dx_val) if dx_val is not None else None
                        dy_f = float(dy_val) if dy_val is not None else None
                    resolved_meta = {
                        "ref": el.ref if el else args.get("ref"),
                        "bbox_screen": bbox,
                        "xy": list(xy) if xy else None,
                        "dx": dx_f,
                        "dy": dy_f,
                        "button": btn,
                    }
                    act_detail = await self.daemon.input_client.mouse_up(
                        bbox_screen=bbox,
                        x=xy[0] if xy else None,
                        y=xy[1] if xy else None,
                        dx=dx_f,
                        dy=dy_f,
                        button=btn,
                        exact=args.get("exact"),
                        cadence=cadence,
                    )

                elif op_name == "mouse_move":
                    space = str(args.get("coord_space") or "screen").strip().lower()
                    bbox, xy, el = await self.daemon._resolve_target(
                        ref=args.get("ref"),
                        text=args.get("text"),
                        x=args.get("x"),
                        y=args.get("y"),
                        coord_space=space,
                        snapshot_id=args.get("snapshot_id"),
                        cadence=cadence,
                        role=args.get("role"),
                        index=int(args.get("index") or 0),
                        near_text=args.get("near_text"),
                    )
                    dx_val = args.get("dx")
                    dy_val = args.get("dy")
                    dx_f: float | None = None
                    dy_f: float | None = None
                    if bbox is None and xy is None:
                        if dx_val is None and dy_val is None:
                            raise HTTPException(
                                status_code=400,
                                detail="mouse_move requires ref, text, (x, y), or (dx, dy)",
                            )
                        dx_f = float(dx_val or 0.0)
                        dy_f = float(dy_val or 0.0)
                        if space in ("norm1000", "norm", "normalized", "permille"):
                            dx_f = dx_f / 1000.0 * float(self.daemon.coords.screen_w)
                            dy_f = dy_f / 1000.0 * float(self.daemon.coords.screen_h)
                        elif space in ("auto", "vlm", "screenshot") and self.daemon.last_screenshot_scale_size:
                            sw_s, sh_s = self.daemon.last_screenshot_scale_size
                            if sw_s > 0 and sh_s > 0:
                                dx_f = dx_f * (float(self.daemon.coords.screen_w) / float(sw_s))
                                dy_f = dy_f * (float(self.daemon.coords.screen_h) / float(sh_s))
                    resolved_meta = {
                        "ref": el.ref if el else args.get("ref"),
                        "bbox_screen": bbox,
                        "xy": list(xy) if xy else None,
                        "dx": dx_f,
                        "dy": dy_f,
                    }
                    act_detail = await self.daemon.input_client.mouse_move(
                        bbox_screen=bbox,
                        x=xy[0] if xy else None,
                        y=xy[1] if xy else None,
                        dx=dx_f,
                        dy=dy_f,
                        exact=args.get("exact"),
                        cadence=cadence,
                    )
                else:
                    raise HTTPException(status_code=400, detail=f"Unknown action op {op_name!r}")

            except Exception as exc:
                latency_ms = (time.perf_counter() - t0) * 1000.0
                rec_name = await self.daemon.traces.seal_failure_recording(prefix=f"failure_{op_name}")
                err_msg = exc.detail if isinstance(exc, HTTPException) else str(exc)
                trace_entry = await asyncio.to_thread(
                    self.daemon.traces.record_step,
                    op=op_name,
                    args=args,
                    resolved_target=resolved_meta,
                    latency_ms=latency_ms,
                    before_png=pre_state.raw_png if pre_state is not None else None,
                    status="error",
                    error=str(err_msg),
                    recording_name=rec_name,
                )
                await self.daemon.broadcast_event(
                    "trace_added",
                    {k: v for k, v in trace_entry.items() if not k.startswith("thumb_")},
                )
                raise

            held_after = bool(getattr(self.daemon.input_client, "held_buttons", None))
            marked_stale = op_name in (
                "click",
                "type",
                "press",
                "drag",
                "scroll",
                "scroll_to",
                "mouse_down",
                "mouse_up",
                "key_down",
                "key_up",
            ) or (op_name == "mouse_move" and held_after)
            if marked_stale:
                self.daemon._mark_snapshot_stale(op_name)

            if verify_mode == "none":
                none_url = getattr(pre_state, "url", None)
                none_title_raw = getattr(pre_state, "title", None)
                none_title = None if none_title_raw is None else str(none_title_raw)
                verify_res = VerifyResult(
                    settled=True,
                    changed=False,
                    warnings=["verify=none: post-action verification skipped"],
                    url_before=none_url,
                    url_after=none_url,
                    title_before=none_title,
                    title_after=none_title,
                    active_window_before=str(getattr(pre_state, "active_window", "") or ""),
                    active_window_after=str(getattr(pre_state, "active_window", "") or ""),
                    focused_before=str(getattr(pre_state, "focused", "") or ""),
                    focused_after=str(getattr(pre_state, "focused", "") or ""),
                )
                after_png = pre_state.raw_png if pre_state is not None else None
            else:
                expect_chg = op_name != "hover" and not (op_name == "mouse_move" and not held_after)
                verify_res, after_png = await self.daemon.verify_engine.verify_post_action(
                    pre_state,
                    post_context_fn=lambda vm=verify_mode: self.daemon._post_verify_context(pre_state, mode=vm),
                    expect_change=expect_chg,
                )
            if after_png:
                self.daemon.last_screenshot_bytes = after_png

            if (
                verify_res.needs_human
                and self.daemon._human_cleared_url
                and verify_res.url_after == self.daemon._human_cleared_url
            ):
                verify_res.needs_human = False
                verify_res.needs_human_reason = ""

            if verify_res.needs_human and self.daemon.action_lock.mode == ControlMode.AI_AUTO.value:
                self.daemon.action_lock.set_mode(
                    ControlMode.NEEDS_HUMAN.value,
                    reason=verify_res.needs_human_reason,
                    origin="daemon:verify_hitl",
                )
                await self.daemon.broadcast_event(
                    "needs_human",
                    {
                        "control_mode": self.daemon.action_lock.mode,
                        "reason": verify_res.needs_human_reason,
                        **self.daemon.action_lock.lock_diagnostics,
                    },
                )

            rec_name = None
            if (
                verify_mode != "none"
                and not verify_res.changed
                and op_name == "click"
                and bool(args.get("seal_on_unchanged", False))
            ):
                rec_name = await self.daemon.traces.seal_failure_recording(prefix="unchanged_click")

            latency_ms = (time.perf_counter() - t0) * 1000.0
            verify_dict = verify_res.to_dict()
            trace_entry = await asyncio.to_thread(
                self.daemon.traces.record_step,
                op=op_name,
                args=args,
                resolved_target=resolved_meta,
                latency_ms=latency_ms,
                verify_dict=verify_dict,
                before_png=pre_state.raw_png if pre_state is not None else None,
                after_png=after_png,
                status="needs_human" if verify_res.needs_human else "ok",
                recording_name=rec_name,
            )

            await self.daemon.broadcast_event("action_verified", {"op": op_name, "verify": verify_dict})
            await self.daemon.broadcast_event(
                "trace_added",
                {k: v for k, v in trace_entry.items() if not k.startswith("thumb_")},
            )

            return {
                "ok": True,
                "status": "needs_human" if verify_res.needs_human else "ok",
                "op": op_name,
                "control_mode": self.daemon.action_lock.mode,
                "action": act_detail,
                "target": resolved_meta,
                "verify": verify_dict,
                "recording": rec_name,
                "snapshot_stale": bool(marked_stale),
            }

    async def execute_batch(
        self,
        steps: list[Any],
        *,
        verify: str = "end",
        cadence_default: str = "fast",
        stop_on_error: bool = True,
        include_screenshot: bool = False,
        max_width: int = 1280,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        if not isinstance(steps, list) or not steps:
            raise HTTPException(status_code=400, detail="'steps' must be a non-empty list of actions")
        if len(steps) > 80:
            raise HTTPException(status_code=400, detail="'steps' exceeds max batch size (80)")
        async with self.daemon.action_lock.serial_lock:
            token = _SERIAL_HELD_BY_BATCH.set(True)
            try:
                return await self.execute_batch_locked(
                    steps,
                    verify=verify,
                    cadence_default=cadence_default,
                    stop_on_error=stop_on_error,
                    include_screenshot=include_screenshot,
                    max_width=max_width,
                    timeout_s=timeout_s,
                )
            finally:
                _SERIAL_HELD_BY_BATCH.reset(token)

    async def execute_batch_locked(
        self,
        steps: list[Any],
        *,
        verify: str = "end",
        cadence_default: str = "fast",
        stop_on_error: bool = True,
        include_screenshot: bool = False,
        max_width: int = 1280,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        batch_verify = str(verify or "end").strip().lower()
        if batch_verify not in ("end", "each", "none"):
            batch_verify = "end"
        batch_timeout_budget_s = resolve_batch_timeout_s(timeout_s, len(steps))
        batch_deadline = time.monotonic() + batch_timeout_budget_s
        batch_timed_out = False

        if self.daemon.action_lock.blocks_ai_actions:
            locked_out = self.daemon._desktop_locked_result()
            locked_out.update({"executed": 0, "verify_mode": batch_verify, "results": []})
            return locked_out

        supported = (
            "click", "type", "press", "scroll", "scroll_to", "drag", "hover",
            "mouse_down", "mouse_up", "mouse_move", "key_down", "key_up",
        )
        pre_batch_state = None
        batch_verify_capture_failed = False
        batch_verify_capture_error = ""
        if batch_verify == "end":
            try:
                batch_bstate = await self.daemon.browser.get_browser_state()
                batch_awin = await self.daemon.sway.get_active_window()
                pre_batch_state = await self.daemon.verify_engine.capture_pre_state(
                    browser_state=batch_bstate,
                    active_window=batch_awin,
                    elements=list(self.daemon.latest_snapshot.elements) if self.daemon.latest_snapshot else None,
                )
                pre_batch_state = self.annotate_pre_state_url(pre_batch_state, batch_bstate)
            except Exception as exc:
                pre_batch_state = None
                batch_verify_capture_failed = True
                batch_verify_capture_error = str(exc) or exc.__class__.__name__

        results: list[dict[str, Any]] = []
        batch_lock_aborted = False
        batch_step_needs_human = False

        for idx, raw_step in enumerate(steps):
            if time.monotonic() >= batch_deadline:
                batch_timed_out = True
                break
            if not isinstance(raw_step, dict):
                results.append({"step": idx, "action": "", "ok": False, "error": "step must be an object"})
                if stop_on_error:
                    break
                continue
            op = str(raw_step.get("action") or raw_step.get("op") or "").strip().lower()
            if op == "wait":
                try:
                    raw_ms = raw_step.get("ms") if raw_step.get("ms") is not None else raw_step.get("wait_ms")
                    wait_ms = max(0, min(15000, int(raw_ms if raw_ms is not None else 200)))
                except (TypeError, ValueError) as exc:
                    results.append(
                        {
                            "step": idx,
                            "action": "wait",
                            "ok": False,
                            "error_code": "invalid_wait_ms",
                            "error": f"wait ms must be a number: {exc}",
                        }
                    )
                    if stop_on_error:
                        break
                    continue

                if bool(getattr(self.daemon.action_lock, "blocks_ai_actions", False)):
                    batch_lock_aborted = True
                    results.append(
                        {
                            "step": idx,
                            "action": "wait",
                            "wait_ms": wait_ms,
                            "waited_ms": 0,
                            **self.daemon._desktop_locked_result(),
                        }
                    )
                    break

                waited_s = 0.0
                remaining_s = wait_ms / 1000.0
                locked_now = False
                wait_timed_out = False
                while remaining_s > 1e-9:
                    chunk_s = min(0.2, remaining_s)
                    await asyncio.sleep(chunk_s)
                    waited_s += chunk_s
                    remaining_s -= chunk_s
                    locked_now = bool(getattr(self.daemon.action_lock, "blocks_ai_actions", False))
                    if locked_now:
                        break
                    if remaining_s > 1e-9 and time.monotonic() >= batch_deadline:
                        wait_timed_out = True
                        break
                if wait_timed_out:
                    batch_timed_out = True
                    results.append(
                        {
                            "step": idx,
                            "action": "wait",
                            "ok": False,
                            "error_code": "batch_timeout",
                            "error": (
                                f"batch timeout {batch_timeout_budget_s:.3g}s exceeded during wait; "
                                "remaining steps aborted"
                            ),
                            "wait_ms": wait_ms,
                            "waited_ms": int(round(waited_s * 1000)),
                        }
                    )
                    break
                if locked_now:
                    batch_lock_aborted = True
                    results.append(
                        {
                            "step": idx,
                            "action": "wait",
                            "wait_ms": wait_ms,
                            "waited_ms": int(round(waited_s * 1000)),
                            **self.daemon._desktop_locked_result(),
                        }
                    )
                    break
                results.append({"step": idx, "action": "wait", "ok": True, "wait_ms": wait_ms})
                continue

            step_hints = {str(raw_step.get(k) or "").strip().lower() for k in ("action", "op", "tool", "name")}
            sub_op = str(raw_step.get("action") or raw_step.get("op") or "").strip().lower()
            if "ui_action" in step_hints or sub_op in ("invoke", "set_value"):
                nested = raw_step.get("ui_action") if isinstance(raw_step.get("ui_action"), dict) else {}
                params: dict[str, Any] = {**raw_step, **nested}
                if sub_op in ("invoke", "set_value"):
                    semantic = sub_op
                elif str(nested.get("action") or "").strip().lower() in ("invoke", "set_value"):
                    semantic = str(nested.get("action")).strip().lower()
                elif str(params.get("kind") or "").strip().lower() in ("invoke", "set_value"):
                    semantic = str(params.get("kind")).strip().lower()
                else:
                    semantic = "invoke"
                step_verify = (
                    "none"
                    if batch_verify in ("end", "none")
                    else (str(params.get("verify") or "light").strip().lower() or "light")
                )
                raw_wid = params.get("window_id")
                try:
                    wid = int(raw_wid) if raw_wid is not None else None  # type: ignore[arg-type]
                except (TypeError, ValueError):
                    wid = raw_wid  # type: ignore[assignment]
                try:
                    ui_res = await self.daemon._ui_action_locked(
                        action=semantic,
                        ref=str(params["ref"]) if params.get("ref") else None,
                        text=str(params["text"]) if params.get("text") else None,
                        index=int(params.get("index") or 0),
                        role=str(params["role"]) if params.get("role") else None,
                        near_text=str(params["near_text"]) if params.get("near_text") else None,
                        window_id=wid,
                        snapshot_id=str(params["snapshot_id"]) if params.get("snapshot_id") else None,
                        action_name=str(params["action_name"]) if params.get("action_name") else None,
                        value=params.get("value"),
                        verify=step_verify,
                    )
                except HTTPException as exc:
                    results.append({"step": idx, "action": "ui_action", "ok": False, "error": str(exc.detail)})
                    if stop_on_error:
                        break
                    continue
                except Exception as exc:
                    results.append(
                        {
                            "step": idx,
                            "action": "ui_action",
                            "ok": False,
                            "error_code": "ui_action_step_failed",
                            "error": f"ui_action step failed: {exc}",
                        }
                    )
                    if stop_on_error:
                        break
                    continue
                results.append({"step": idx, **_build_ui_step(ui_res, semantic)})
                if ui_res.get("ok"):
                    self.daemon._mark_snapshot_stale("ui_action")
                if ui_res.get("status") == "needs_human" or ui_res.get("needs_human"):
                    batch_step_needs_human = True
                    break
                if ui_res.get("ok") is False and stop_on_error:
                    break
                continue

            if op not in supported:
                results.append({"step": idx, "action": op, "ok": False, "error": f"Unsupported batch action: {op!r}"})
                if stop_on_error:
                    break
                continue

            step_payload = dict(raw_step)
            step_payload.setdefault("cadence", cadence_default)
            try:
                if batch_verify in ("end", "none"):
                    res = await self.daemon.execute_action(op, step_payload, verify_override="none")
                else:
                    res = await self.daemon.execute_action(op, step_payload)
                results.append({"step": idx, "action": op, **res})
                if res.get("ok") and op in (
                    "click", "type", "press", "drag", "scroll", "scroll_to",
                    "mouse_down", "mouse_up", "mouse_move", "key_down", "key_up",
                ):
                    self.daemon._mark_snapshot_stale(op)
                if res.get("status") == "needs_human" or res.get("needs_human"):
                    batch_step_needs_human = True
                    break
                if res.get("ok") is False and stop_on_error:
                    break
            except HTTPException as exc:
                results.append({"step": idx, "action": op, "ok": False, "error": str(exc.detail)})
                if stop_on_error:
                    break
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                results.append(
                    {
                        "step": idx,
                        "action": op,
                        "ok": False,
                        "error_code": "batch_step_failed",
                        "error": str(exc) or exc.__class__.__name__,
                    }
                )
                if stop_on_error:
                    break

        out: dict[str, Any] = {
            "ok": all(r.get("ok", True) and r.get("status") != "needs_human" for r in results),
            "executed": len(results),
            "verify_mode": batch_verify,
            "results": results,
            "snapshot_stale": bool(getattr(self.daemon, "_snapshot_invalidated", False)),
        }
        if batch_verify_capture_failed:
            capture_meta = {
                "verify_skipped_capture_failed": True,
                "verify_skipped_capture_error": batch_verify_capture_error,
                "verify_skipped": True,
                "reason": batch_verify_capture_error,
            }
            out["verify_skipped_capture_failed"] = True
            out["verify_skipped_capture_error"] = batch_verify_capture_error
            out["meta"] = capture_meta
        if batch_lock_aborted:
            out["ok"] = False
            out["status"] = "needs_human"
            out["needs_human"] = True
            abort_diag = getattr(self.daemon.action_lock, "lock_diagnostics", None)
            if isinstance(abort_diag, dict):
                for dk, dv in abort_diag.items():
                    out.setdefault(dk, dv)
        if batch_step_needs_human and not batch_lock_aborted:
            locked_out = self.daemon._desktop_locked_result()
            out["ok"] = False
            out["status"] = "needs_human"
            out["needs_human"] = True
            for dk in ("error_code", "error", "reason", "control_mode"):
                if locked_out.get(dk) is not None:
                    out.setdefault(dk, locked_out.get(dk))
            for dk, dv in locked_out.items():
                if dk in (
                    "desktop_locked_by_previous_event",
                    "lock_origin",
                    "locked_since",
                    "unlock_hint",
                ):
                    out.setdefault(dk, dv)
        if batch_timed_out:
            out["ok"] = False
            out["status"] = "timeout"
            out["error_code"] = "batch_timeout"
            out["batch_timeout"] = True
            out["timeout_s"] = round(float(batch_timeout_budget_s), 3)
            out["error"] = (
                f"batch timeout {batch_timeout_budget_s:.3g}s exceeded; "
                f"{len(results)} step(s) completed, remaining steps aborted"
            )
        if batch_verify == "end" and not batch_timed_out and (batch_lock_aborted or batch_step_needs_human):
            skip_reason = "batch_lock_aborted" if batch_lock_aborted else "batch_step_needs_human"
            out["verify_skipped_lock_aborted"] = True
            existing_meta = out.get("meta") if isinstance(out.get("meta"), dict) else {}
            out["meta"] = {
                **existing_meta,
                "verify_skipped_lock_aborted": True,
                "verify_skipped": True,
                "verify_skip_reason": skip_reason,
                "reason": existing_meta.get("reason") or skip_reason,
            }

        batch_after_png: bytes | None = None
        if (
            batch_verify == "end"
            and pre_batch_state is not None
            and results
            and not batch_timed_out
            and not batch_lock_aborted
            and not batch_step_needs_human
        ):
            verify_res, after_png = await self.daemon.verify_engine.verify_post_action(
                pre_batch_state,
                post_context_fn=lambda: self.daemon._post_verify_context(pre_batch_state, mode="full"),
                expect_change=True,
            )
            if after_png:
                batch_after_png = after_png
                self.daemon.last_screenshot_bytes = after_png
            if (
                verify_res.needs_human
                and self.daemon._human_cleared_url
                and verify_res.url_after == self.daemon._human_cleared_url
            ):
                verify_res.needs_human = False
                verify_res.needs_human_reason = ""
            out["verify"] = verify_res.to_dict()
            if verify_res.needs_human:
                out["ok"] = False
                out["status"] = "needs_human"
                out["needs_human"] = True
                out.setdefault("reason", verify_res.needs_human_reason)
                out.setdefault("needs_human_reason", verify_res.needs_human_reason)
                if self.daemon.action_lock.mode == ControlMode.AI_AUTO.value:
                    self.daemon.action_lock.set_mode(
                        ControlMode.NEEDS_HUMAN.value,
                        reason=verify_res.needs_human_reason,
                        origin="daemon:batch_verify_hitl",
                    )
                    await self.daemon.broadcast_event(
                        "needs_human",
                        {
                            "control_mode": self.daemon.action_lock.mode,
                            "reason": verify_res.needs_human_reason,
                            **self.daemon.action_lock.lock_diagnostics,
                        },
                    )
                batch_diag = getattr(self.daemon.action_lock, "lock_diagnostics", None)
                if isinstance(batch_diag, dict):
                    for dk, dv in batch_diag.items():
                        out.setdefault(dk, dv)
                out.setdefault("control_mode", getattr(self.daemon.action_lock, "mode", None))

        if include_screenshot and not batch_timed_out:
            max_w = int(max_width if max_width is not None else 1280)
            if batch_after_png:
                png_bytes = batch_after_png
            else:
                png_bytes, _ = await self.daemon.sway.capture_screenshot(allow_placeholder=True)
            self.daemon.last_screenshot_bytes = png_bytes
            resized_png, out_w, out_h = await asyncio.to_thread(
                self.daemon.som.resize_image, png_bytes, max_width=max_w
            )
            self.daemon.last_screenshot_scale_size = (out_w, out_h)
            out["image_b64"] = base64.b64encode(resized_png).decode("ascii")
            out["mime"] = "image/png"
            out["width"] = out_w
            out["height"] = out_h
        return out


def _build_ui_step(ui_res: dict[str, Any], semantic: str) -> dict[str, Any]:
    return {**ui_res, "action": "ui_action", "kind": semantic, "ui_action": ui_res}
