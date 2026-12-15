"""Whole-page zero-JS `ui_find` search for the browser adapter.

`BrowserFinderMixin` carries the `ui_find` implementation formerly
defined on `BrowserAdapter`. Its methods reach adapter state (CDP
session, page index, ref registry) through `self` at runtime — the
adapter attributes/methods they use are duck-typed here so this module
never imports `adapter` (no import cycle; `adapter` imports this mixin).
"""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Any

from ghostdesk.models import UIElement
from ghostdesk.sandbox.browser.cdp import PipeCDPClient
from ghostdesk.sandbox.browser.dom_index import (
    AX_ROLE_MAP,
    HEADING_TAGS,
    INTERACTIVE_BROWSER_ROLES,
    PageDomIndex,
)
from ghostdesk.sandbox.browser.eval import sanitize_untrusted_text
from ghostdesk.sandbox.coords import BrowserViewportCalibration

logger = logging.getLogger(__name__)


class BrowserFinderMixin:
    """`ui_find` search methods mixed into `BrowserAdapter` (state via `self`)."""

    # -- ui_find: whole-page zero-JS search ---------------------------------

    @staticmethod
    def _normalize_role_filter(role: str | None) -> str:
        key = str(role or "").strip().lower()
        synonyms = {
            "text field": "textbox",
            "text input": "textbox",
            "input": "textbox",
            "select": "combobox",
            "dropdown": "combobox",
            "check box": "checkbox",
            "radio button": "radio",
            "switch": "switch",
            "a": "link",
            "statictext": "text",
            "static text": "text",
            "h1": "heading",
            "h2": "heading",
            "h3": "heading",
            "h4": "heading",
            "h5": "heading",
            "h6": "heading",
        }
        return synonyms.get(key, key)

    @staticmethod
    def _parse_checked_filter(checked: Any) -> bool | None:
        if checked is None:
            return None
        if isinstance(checked, bool):
            return checked
        val = str(checked).strip().lower()
        if val in ("", "any", "all", "none"):
            return None
        if val in ("true", "1", "yes", "checked", "on"):
            return True
        if val in ("false", "0", "no", "unchecked", "off"):
            return False
        return None

    @staticmethod
    def _css_compound_match(index: PageDomIndex, bid: int, token: str) -> bool:
        tag = index.node_tag(bid)
        attrs = index.attrs.get(bid) or {}
        rest = token.strip()
        head = re.match(r"^([A-Za-z][\w-]*|\*)", rest)
        if head:
            tag_part = head.group(1)
            rest = rest[head.end() :]
            if tag_part != "*" and tag.upper() != tag_part.upper():
                return False
        while rest:
            kind = rest[0]
            if kind in (".", "#"):
                simple = re.match(r"[.#]([\w-]+)", rest)
                if not simple:
                    return False
                name = simple.group(1)
                if kind == ".":
                    if name not in str(attrs.get("class") or "").split():
                        return False
                elif str(attrs.get("id") or "") != name:
                    return False
                rest = rest[simple.end() :]
            elif kind == "[":
                attr_match = re.match(
                    r"\[([\w:.-]+)(?:([~^$*|]?=)\"?([^\"\]]*)\"?)?\]", rest
                )
                if not attr_match:
                    return False
                attr_name = attr_match.group(1).lower()
                operator = attr_match.group(2)
                expected = attr_match.group(3)
                if attr_name not in attrs:
                    return False
                actual = str(attrs.get(attr_name) or "").lower()
                if expected is not None:
                    want = expected.lower()
                    if operator in (None, "="):
                        if actual != want:
                            return False
                    elif operator == "~=":
                        if want not in actual.split():
                            return False
                    elif operator == "^=":
                        if not actual.startswith(want):
                            return False
                    elif operator == "$=":
                        if not actual.endswith(want):
                            return False
                    elif operator == "*=":
                        if want not in actual:
                            return False
                rest = rest[attr_match.end() :]
            else:
                return False
        return True

    @classmethod
    def _css_match_bids(cls, index: PageDomIndex, selector: str) -> set[int]:
        """Tiny CSS selector fallback (tag/#id/.class/[attr], descendant/child combinators)."""
        if "," in selector:
            out: set[int] = set()
            for piece in selector.split(","):
                if piece.strip():
                    out |= cls._css_match_bids(index, piece)
            return out
        parts = [p for p in re.split(r"\s+", selector.strip().replace(">", " > ")) if p]
        if not parts:
            return set()
        compounds: list[str] = []
        combinators: list[str] = []  # combinators[i] joins compounds[i] -> compounds[i+1]
        pending_child = False
        for part in parts:
            if part == ">":
                pending_child = True
            else:
                if compounds:
                    combinators.append(">" if pending_child else " ")
                compounds.append(part)
                pending_child = False
        if not compounds:
            return set()
        out: set[int] = set()
        for bid in index.name:
            if index.is_hidden(bid):
                continue
            idx = len(compounds) - 1
            if not cls._css_compound_match(index, bid, compounds[idx]):
                continue
            cur = bid
            ok = True
            while idx > 0:
                idx -= 1
                comb = combinators[idx] if idx < len(combinators) else " "
                if comb == ">":
                    parent = index.parent.get(cur)
                    if parent is None or not cls._css_compound_match(index, parent, compounds[idx]):
                        ok = False
                        break
                    cur = parent
                else:
                    found = None
                    for anc in index.ancestors(cur, limit=64):
                        if cls._css_compound_match(index, anc, compounds[idx]):
                            found = anc
                            break
                    if found is None:
                        ok = False
                        break
                    cur = found
            if ok:
                out.add(bid)
        return out

    async def _selector_hits(
        self,
        cdp: PipeCDPClient,
        session_id: str,
        selector: str,
        index: PageDomIndex,
    ) -> dict[str, Any]:
        """Resolve a CSS selector to backend ids without a describeNode fan-out.

        Returns ``{backend_ids, node_ids, backend_to_node_id, via_cdp,
        total_hits}``. CDP hits are mapped nodeId->backendNodeId from the
        same full `DOM.getDocument` tree used for `DOM.querySelectorAll`
        (one call, no per-hit describe); `DOM.describeNode` is deferred to
        `ui_find`'s page slice (`_describe_selector_attrs`). A successful
        CDP zero-hit reply stays authoritative (no builtin fallback); any
        CDP error falls back to the builtin DOMSnapshot matcher. `total`
        accounting in `ui_find` never depends on describe results.

        R17 item 5: CDP runs first when available; the full-DOM Python CSS
        scan is computed lazily only on a CDP error/unusable reply (or when
        CDP is unavailable at all), never unconditionally up front.
        """
        def _builtin_fallback() -> dict[str, Any]:
            builtin_bids = self._css_match_bids(index, selector)
            return {
                "backend_ids": set(builtin_bids),
                "node_ids": [],
                "backend_to_node_id": {},
                "via_cdp": False,
                "total_hits": len(builtin_bids),
            }

        if cdp is None or not getattr(cdp, "get_document", None):
            return _builtin_fallback()
        try:
            doc = await cdp.get_document(session_id, depth=-1, pierce=True)
            root = doc.get("root") or {}
            root_id = int(root.get("nodeId") or 0)
            if root_id <= 0:
                return _builtin_fallback()
            node_to_backend: dict[int, int] = {}
            stack: list[Any] = [root]
            while stack:
                node = stack.pop()
                if not isinstance(node, dict):
                    continue
                try:
                    nid = int(node.get("nodeId") or 0)
                    bid = int(node.get("backendNodeId") or 0)
                except (TypeError, ValueError):
                    nid, bid = 0, 0
                if nid > 0 and bid > 0:
                    node_to_backend[nid] = bid
                for child_key in ("children", "shadowRoots"):
                    for child in node.get(child_key) or []:
                        stack.append(child)
                content_doc = node.get("contentDocument")
                if isinstance(content_doc, dict):
                    stack.append(content_doc)
            res = await cdp.send(
                "DOM.querySelectorAll",
                {"nodeId": root_id, "selector": selector},
                session_id=session_id,
            )
            node_ids: list[int] = []
            for raw_nid in res.get("nodeIds") or []:
                try:
                    nid_int = int(raw_nid)
                except (TypeError, ValueError):
                    continue
                if nid_int > 0:
                    node_ids.append(nid_int)
            if not node_ids:
                # CDP answered successfully with zero hits: authoritative.
                # Falling back to the builtin matcher would manufacture
                # false positives the page engine already ruled out.
                return {
                    "backend_ids": set(),
                    "node_ids": [],
                    "backend_to_node_id": {},
                    "via_cdp": True,
                    "total_hits": 0,
                }
            backend_ids = {
                node_to_backend[nid] for nid in node_ids if node_to_backend.get(nid, 0) > 0
            }
            if not backend_ids:
                # Tree walk missed every hit (unusual document shapes):
                # keep CDP hit accounting, filter via the builtin matcher
                # (computed only now, on this fallback branch).
                return {
                    "backend_ids": set(self._css_match_bids(index, selector)),
                    "node_ids": node_ids,
                    "backend_to_node_id": {},
                    "via_cdp": True,
                    "total_hits": len(node_ids),
                }
            return {
                "backend_ids": backend_ids,
                "node_ids": node_ids,
                "backend_to_node_id": {
                    bid: nid for nid, bid in node_to_backend.items() if bid in backend_ids
                },
                "via_cdp": True,
                "total_hits": len(node_ids),
            }
        except Exception as exc:
            logger.debug("querySelectorAll fallback to DOMSnapshot matcher: %s", exc)
            return _builtin_fallback()

    async def _describe_selector_attrs(
        self,
        cdp: PipeCDPClient,
        session_id: str,
        backend_to_node_id: dict[int, int],
        bids: list[int],
    ) -> dict[int, dict[str, str]]:
        """`DOM.describeNode` only for the returned page slice (<= limit calls)."""
        targets = [
            (int(bid), int(backend_to_node_id[int(bid)]))
            for bid in bids
            if int(bid) in backend_to_node_id
        ]
        if not targets:
            return {}
        sem = asyncio.Semaphore(8)

        async def _describe_one(bid: int, node_id: int) -> tuple[int, dict[str, str]]:
            async with sem:
                try:
                    described = await cdp.send(
                        "DOM.describeNode",
                        {"nodeId": node_id},
                        session_id=session_id,
                    )
                except Exception:
                    return (bid, {})
                flat = (described.get("node") or {}).get("attributes") or []
                attrs: dict[str, str] = {}
                if isinstance(flat, list):
                    for j in range(0, len(flat) - 1, 2):
                        a_name = str(flat[j] or "").lower().strip()
                        if a_name:
                            attrs[a_name] = str(flat[j + 1] or "")
                return (bid, attrs)

        pairs = await asyncio.gather(*(_describe_one(bid, nid) for bid, nid in targets))
        return {bid: attrs for bid, attrs in pairs if attrs}

    async def _selector_backend_ids(
        self,
        cdp: PipeCDPClient,
        session_id: str,
        selector: str,
        index: PageDomIndex,
    ) -> set[int]:
        hits = await self._selector_hits(cdp, session_id, selector, index)
        return set(hits.get("backend_ids") or set())

    def _ref_for_spec(
        self,
        spec: dict[str, Any],
        *,
        sid: str,
        geo: dict[str, Any],
        calibration: BrowserViewportCalibration,
        group_name: str = "",
        cache_key: str | None = None,
        frame_id: str = "",
    ) -> tuple[str, UIElement | None]:
        """Return `(ref, newly_registered_element|None)` for a control spec, dedupe by (session, emit bid)."""
        emit_bid = int(spec.get("emit_bid") or spec.get("backend_node_id") or 0)
        key = cache_key or f"spec|{sid}|{emit_bid}"
        ref = self._ref_find_keys.get(key)
        if ref and ref in self._ref_by_id:
            return (ref, None)
        # Reuse a handle already registered by observe(markdown/browser): never duplicate refs.
        for candidate_bid in (emit_bid, int(spec.get("backend_node_id") or 0)):
            reused = self._ref_by_backend.get((sid, candidate_bid))
            if reused and reused in self._ref_by_id:
                self._ref_find_keys[key] = reused
                return (reused, None)
        element = self._element_from_control_spec(
            spec,
            sid=sid,
            geo=geo,
            calibration=calibration,
            frame_id=frame_id or str(spec.get("frame_id") or ""),
        )
        if group_name and "group_name" not in (element.backend_handle or {}):
            element.backend_handle["group_name"] = group_name
        ref = self._register_element(element)
        self._ref_find_keys[key] = ref
        return (ref, element)

    @staticmethod
    def _find_context(index: PageDomIndex, bid: int, needle: str | None) -> str:
        for anc in [bid, *index.ancestors(bid, limit=6)]:
            text = index.aggregate_text(anc, max_depth=5, max_len=400)
            if len(text) < 12:
                continue
            if needle:
                low = text.lower()
                pos = low.find(needle.lower())
                if pos < 0:
                    continue  # this ancestor does not contain the needle: keep climbing
                start = max(0, pos - 60)
                end = min(len(text), pos + len(needle) + 60)
                return f"…{text[start:end]}…"
            return text[:220]
        return index.aggregate_text(bid, max_depth=3, max_len=220)

    async def ui_find(
        self,
        text: str | None = None,
        pattern: str | None = None,
        role: str | None = None,
        selector: str | None = None,
        checked: Any = "any",
        near_text: str | None = None,
        in_viewport: bool = False,
        offset: int = 0,
        limit: int = 20,
    ) -> dict[str, Any]:
        """Whole-page zero-JS search (`text` / regex / role / CSS / checked / near_text).

        Never scrolls and is not bound by the `observe` display budget. Returns `total` (all
        matches before offset/limit) plus a page slice with context snippets, scroll progress,
        live `checked`/`value`, nearby control `@eN` handles registered in the current snapshot.
        """
        cdp = self.launcher.cdp
        if cdp is None or self.mode == "zero_cdp" or not getattr(cdp, "is_connected", True):
            return {
                "ok": False,
                "error": "CDP not connected (zero_cdp mode or browser stopped)",
                "total": 0,
                "matches": [],
                "elements": [],
            }
        role_filter = self._normalize_role_filter(role)
        checked_filter = self._parse_checked_filter(checked)
        needle = sanitize_untrusted_text(text, 400).lower() if text else ""
        compiled: re.Pattern[str] | None = None
        if pattern:
            try:
                compiled = re.compile(pattern, re.IGNORECASE)
            except re.error as exc:
                return {
                    "ok": False,
                    "error": f"invalid regex pattern: {exc}",
                    "total": 0,
                    "matches": [],
                    "elements": [],
                }
        if not any([needle, compiled, role_filter, selector, checked_filter is not None, near_text]):
            return {
                "ok": False,
                "error": "ui_find requires at least one of text/pattern/role/selector/checked/near_text",
                "total": 0,
                "matches": [],
                "elements": [],
            }

        _tid, sid, _tinfo = await self._resolve_page_session(cdp)
        if not sid:
            return {"ok": False, "error": "Could not resolve page session", "total": 0, "matches": [], "elements": []}
        geo = await self._page_geometry(cdp, sid)
        calibration = await self._safe_calibration(geo.get("layout_metrics") or {})
        try:
            index = await self._load_page_index(cdp, sid)
            # Cross-navigation guard: a changed document root bid invalidates
            # the previous page's ref registry *before* any `_ref_for_spec`
            # reuse below can resurrect stale elements sharing a backend id.
            self._invalidate_refs_if_document_changed(index, str((_tinfo or {}).get("url") or ""))
        except Exception as exc:
            return {
                "ok": False,
                "error": f"DOMSnapshot failed: {exc}",
                "total": 0,
                "matches": [],
                "elements": [],
            }
        selector_hits: dict[str, Any] | None = (
            await self._selector_hits(cdp, sid, selector, index) if selector else None
        )
        selector_bids = (
            set(selector_hits.get("backend_ids") or set()) if selector_hits is not None else None
        )
        # R20 item 6: selector intersection by (session, real_bid) composite
        # keys (R8/R12口径). Selector hits may carry real CDP backend ids
        # while multi-document entries carry synthetic internal ids (their
        # `real_backend_node_id` differs); a bare internal-id intersection
        # misses those. Entry candidate keys therefore include both the
        # internal bid and its real bid (plus spec real/emit-real ids), and
        # synthetic entries participate via their real bid.
        _real_to_internal: dict[int, list[int]] = {}
        for _internal_bid, _real_bid in (getattr(index, "node_real_bid", {}) or {}).items():
            _real_to_internal.setdefault(int(_real_bid), []).append(int(_internal_bid))
        # R23 item 3 (residual-path hardening): expand the *selector* side
        # symmetrically — each hit bid contributes its internal equivalents
        # (`_real_to_internal`) and its real equivalent (`node_real_bid`), so
        # a builtin-fallback hit carrying a synthetic internal id also
        # intersects entries keyed only by the real bid (and vice versa).
        # Candidate keys (`_bid_composite_keys` below) already include the
        # spec's `real_backend_node_id` / `emit_real_backend_node_id`.
        selector_keys: set[tuple[str, int]] | None = None
        if selector_bids is not None:
            _node_real_map = getattr(index, "node_real_bid", {}) or {}
            selector_keys = set()
            for _b in selector_bids:
                _bi = int(_b)
                selector_keys.add((sid, _bi))
                selector_keys.add((sid, int(_node_real_map.get(_bi, _bi))))
                for _internal in _real_to_internal.get(_bi, []):
                    selector_keys.add((sid, int(_internal)))

        def _bid_composite_keys(
            internal_bids: Any,
            sess: str,
            spec: dict[str, Any] | None = None,
        ) -> set[tuple[str, int]]:
            keys: set[tuple[str, int]] = set()
            real_map = getattr(index, "node_real_bid", {}) or {}
            for _b in internal_bids or ():
                try:
                    _bi = int(_b)
                except (TypeError, ValueError):
                    continue
                if _bi <= 0:
                    continue
                keys.add((sess, _bi))
                keys.add((sess, int(real_map.get(_bi, _bi))))
            if spec:
                for _field in ("real_backend_node_id", "emit_real_backend_node_id"):
                    _v = spec.get(_field)
                    if _v:
                        try:
                            keys.add((sess, int(_v)))
                        except (TypeError, ValueError):
                            pass
            return keys

        # AX tree is loaded lazily: DOM-only candidates are tried first and
        # the full AX tree is pulled only when a heading/text role
        # supplement, an empty-name fill on a matched entry, a zero-match
        # DOM pass, or known OOPIF child sessions could benefit from it
        # (see phase logic below). Pure-CSS queries never pull AX (R10).
        ax_info: dict[tuple[str, int], dict[str, Any]] = {}
        ax_extra: list[dict[str, Any]] = []
        _ax_loaded = False

        def _known_child_target_ids() -> list[str]:
            """OOPIF child target ids belonging to the active tab.

            Cross-tab guard (R16 item 5): only iframe targets whose
            opener/parent chain reaches the active target are enumerated
            (sibling tabs stay reachable via `list_tabs`/`switch_tab`).
            When no target carries parent info at all, fall back to the
            legacy enumerate-all behavior (single-tab assumption) so
            AX-only child controls remain findable.
            """
            targets_map = getattr(cdp, "targets", None) or {}
            if not isinstance(targets_map, dict):
                return []
            out: list[str] = []
            for sub_tid, sub_info in list(targets_map.items()):
                if str(sub_tid) == str(_tid):
                    continue
                if isinstance(sub_info, dict) and sub_info.get("type") == "iframe":
                    if self._iframe_target_belongs(cdp, str(sub_tid), _tid):
                        out.append(str(sub_tid))
            return out

        async def _ensure_ax_tree() -> None:
            nonlocal ax_info, ax_extra, _ax_loaded
            if _ax_loaded:
                return
            _ax_loaded = True
            # Main session first, then each known OOPIF child session.
            # Enumeration note (R16 item 5): ui_find enumerates the active
            # tab's descendant iframe targets (`_known_child_target_ids`)
            # to cover AX-only controls (geometry_unknown, no fabricated
            # coordinates); sibling tabs' iframes are excluded. The
            # observe fusion path in `_observe_browser_with` uses the same
            # evidence gate globally rather than per-target offset presence
            # (a chain-linked child absent from the offsets dict still
            # fuses at a (0, 0) offset; see `_iframe_target_belongs`).
            # Attach only when the `target_to_session` mapping is missing.
            # Same-origin subframes have no separate
            # session: they stay covered by the main DOMSnapshot/DOM path
            # and the main-session AX pull. Frame ownership is the
            # (session, frameId, backend id) composite (R8口径), never a
            # bare backend id, so same-bid nodes in different sessions
            # never merge.
            sessions: list[tuple[str, str]] = [(sid, "")]
            target_sessions = getattr(cdp, "target_to_session", None) or {}
            for sub_tid in _known_child_target_ids():
                sub_sid = (
                    target_sessions.get(sub_tid)
                    if isinstance(target_sessions, dict)
                    else None
                )
                if not sub_sid:
                    try:
                        sub_sid = await cdp.attach_to_target(sub_tid)
                    except Exception:
                        continue
                if sub_sid and str(sub_sid) != sid:
                    sessions.append((str(sub_sid), sub_tid))
            for sess_id, sess_frame in sessions:
                try:
                    ax_nodes = await cdp.get_full_ax_tree(sess_id)
                except Exception as exc:
                    logger.debug("ui_find AXTree unavailable (session %s): %s", sess_id, exc)
                    continue
                for node in ax_nodes or []:
                    if node.get("ignored"):
                        continue
                    backend_bid = node.get("backendDOMNodeId")
                    if not isinstance(backend_bid, int) or backend_bid <= 0:
                        continue
                    raw_role = str((node.get("role") or {}).get("value") or "")
                    if raw_role in ("none", "InlineTextBox", "RootWebArea", "WebArea", "paragraph", "StaticText", "LabelText"):
                        continue
                    norm_role = AX_ROLE_MAP.get(raw_role, raw_role.lower())
                    name = sanitize_untrusted_text((node.get("name") or {}).get("value"), 200)
                    value = sanitize_untrusted_text((node.get("value") or {}).get("value"), 200)
                    props = {
                        str(p.get("name")): (p.get("value") or {}).get("value")
                        for p in (node.get("properties") or [])
                        if isinstance(p, dict)
                    }
                    checked_state = (
                        props.get("checked") in (True, "true", "mixed")
                        if props.get("checked") is not None
                        else None
                    )
                    frame_id = str(node.get("frameId") or sess_frame or "")
                    info = {
                        "role": norm_role,
                        "name": name,
                        "value": value or None,
                        "checked": checked_state,
                        "disabled": props.get("disabled") is True,
                        "session_id": sess_id,
                        "frame_id": frame_id,
                    }
                    ax_info.setdefault((sess_id, backend_bid), info)
                    if norm_role in INTERACTIVE_BROWSER_ROLES:
                        ax_extra.append({**info, "backend_node_id": backend_bid})


        def _build_entries() -> list[dict[str, Any]]:
            entries: list[dict[str, Any]] = []
            seen_keys: set[str] = set()

            def _add_entry(
                bid: int,
                role_name: str,
                name: str,
                *,
                value: str | None = None,
                checked_state: bool | None = None,
                spec: dict[str, Any] | None = None,
                group_name: str = "",
                alias_bids: tuple[int, ...] = (),
                tag: str = "",
                session_id: str | None = None,
                frame_id: str = "",
            ) -> None:
                sess = str(session_id or sid)
                is_main = sess == sid
                key = f"{sess}|{role_name}|{bid}"
                if key in seen_keys:
                    return
                seen_keys.add(key)
                # Geometry/group/tag lookups are main-DOMSnapshot lookups;
                # a foreign-session bid must never resolve against them
                # (a same-number bid in the main index would be a collision).
                rect = index.doc_rect(bid) if is_main else None
                # P2-9: a foreign-session bid must never resolve geometry
                # against the main snapshot (same-number collision), so
                # child-session AX-only entries (and any main entry with no
                # doc rect) are geometry_unknown: rect stays None, the spec
                # is stamped, and in_viewport filtering/sorting below treat
                # them as possibly-in-viewport instead of dropping/fabricating.
                geometry_unknown = rect is None
                if spec is not None and geometry_unknown:
                    spec["geometry_unknown"] = True
                entries.append(
                    {
                        "key": key,
                        "backend_node_id": int(bid),
                        "role": role_name,
                        "name": sanitize_untrusted_text(name, 200),
                        "value": value,
                        "checked": checked_state,
                        "spec": spec,
                        "geometry_unknown": bool(geometry_unknown),
                        "group_name": sanitize_untrusted_text(group_name, 160),
                        "rect": list(rect) if rect else None,
                        "alias_bids": alias_bids,
                        "tag": tag or (index.node_tag(bid) if is_main else ""),
                        "session_id": sess,
                        "frame_id": frame_id,
                    }
                )

            for _emit_bid, spec in index.controls().items():
                _add_entry(
                    int(spec.get("backend_node_id") or 0),
                    str(spec.get("role") or ""),
                    str(spec.get("name") or ""),
                    value=str(spec["value"]) if spec.get("value") is not None else None,
                    checked_state=(
                        bool(spec.get("checked"))
                        if spec.get("role") in ("radio", "checkbox", "switch", "option")
                        else None
                    ),
                    spec=spec,
                    group_name=str(spec.get("group_name") or ""),
                    alias_bids=(int(spec.get("emit_bid") or 0),),
                )
            for bid in index.name:
                if index.node_tag(bid) != "A" or index.is_hidden(bid):
                    continue
                href = str((index.attrs.get(bid) or {}).get("href") or "")
                if not href:
                    continue
                _add_entry(
                    bid,
                    "link",
                    index.own_text(bid, max_len=200) or index.aggregate_text(bid, max_depth=3, max_len=200),
                    value=href[:200],
                )

            # Fill blank DOM control names from the AX tree (custom ARIA widgets, icon buttons).
            known_keys = {
                (str(e.get("session_id") or sid), int(e["backend_node_id"])) for e in entries
            }
            for entry in entries:
                entry_sess = str(entry.get("session_id") or sid)
                ax_meta = ax_info.get((entry_sess, int(entry["backend_node_id"])))
                if not ax_meta and entry_sess == sid:
                    aliases = [b for b in entry["alias_bids"] if b]
                    ax_meta = next(
                        (ax_info[(sid, b)] for b in aliases if (sid, b) in ax_info), None
                    )
                if ax_meta:
                    if not entry["name"] or entry["name"] == "(unnamed)":
                        entry["name"] = ax_meta["name"] or entry["name"]
                    if entry.get("checked") is None and ax_meta.get("checked") is not None:
                        entry["checked"] = bool(ax_meta["checked"])

            # AX-only interactive nodes (no DOM native counterpart found above).
            for ax_node in ax_extra:
                backend_bid = int(ax_node["backend_node_id"])
                ax_sess = str(ax_node.get("session_id") or sid)
                ax_frame = str(ax_node.get("frame_id") or "")
                if (ax_sess, backend_bid) in known_keys:
                    continue
                is_main_ax = ax_sess == sid
                if is_main_ax and index.is_hidden(backend_bid) and not index.visible_rect(backend_bid):
                    continue
                spec = {
                    "backend_node_id": backend_bid,
                    "emit_bid": backend_bid,
                    "role": ax_node["role"],
                    "name": ax_node["name"] or "(unnamed)",
                    "value": ax_node.get("value"),
                    "checked": bool(ax_node.get("checked")),
                    "disabled": bool(ax_node.get("disabled")),
                    "group_name": index.control_group_name(backend_bid) if is_main_ax else "",
                    "section_title": index.heading_before(backend_bid) if is_main_ax else "",
                    "bbox_doc": (
                        list(index.layout[backend_bid])
                        if is_main_ax and backend_bid in index.layout
                        else None
                    ),
                    "source_tag": index.node_tag(backend_bid) if is_main_ax else "",
                    "input_type": "",
                    "hidden_native": False,
                    # Child-session AX-only entries have no main-snapshot
                    # geometry (bbox_doc=None above); `_add_entry` stamps
                    # the same flag from its rect check for main entries.
                    "geometry_unknown": not is_main_ax,
                    "session_id": ax_sess,
                    "frame_id": ax_frame,
                }
                _add_entry(
                    backend_bid,
                    ax_node["role"],
                    ax_node["name"],
                    value=ax_node.get("value"),
                    checked_state=(
                        bool(ax_node["checked"])
                        if ax_node["role"] in ("radio", "checkbox", "switch", "option")
                        else None
                    ),
                    spec=spec,
                    group_name=str(spec.get("group_name") or ""),
                    tag=index.node_tag(backend_bid) if is_main_ax else "",
                    session_id=ax_sess,
                    frame_id=ax_frame,
                )
                known_keys.add((ax_sess, backend_bid))

            # Text-block entries (for reading search) — skipped when the text is just a control label.
            control_label_texts = {e["name"].lower() for e in entries if e["name"]}
            control_emit_bids = {
                int((e["spec"] or {}).get("emit_bid") or 0)
                for e in entries
                if e["spec"] and str(e.get("session_id") or sid) == sid
            }
            control_input_bids = {
                e["backend_node_id"]
                for e in entries
                if e["spec"] and str(e.get("session_id") or sid) == sid
            }
            # Role-only queries (`role="heading"` / `role="text"` without
            # text/pattern) must still materialize their entries: headings come
            # from DOM h1-h6 (below, as text entries tagged by their element) and
            # text queries from these leaf text blocks (one entry per text
            # segment). With text/pattern present the same entries participate
            # in the existing AND-combined filters unchanged.
            if needle or compiled or role_filter in ("text", "text_block", "heading"):
                for bid in sorted(index.name.keys(), key=lambda b: index.order.get(b, 0)):
                    tag = index.node_tag(bid)
                    if tag not in (*HEADING_TAGS, "P", "LI", "TD", "DD", "DT", "SPAN", "DIV", "LABEL", "PRE"):
                        continue
                    if index.is_hidden(bid) or not index.visible_rect(bid):
                        continue
                    if bid in control_emit_bids or bid in control_input_bids:
                        continue
                    if index.stats(bid)["controls"] > 0:
                        continue
                    # Leaf text blocks only: containers holding block-level text are covered by their
                    # children (prevents the same paragraph matching twice).
                    if any(
                        index.is_blockish(child)
                        and index.node_tag(child) not in ("SPAN", "LABEL", "A", "STRONG", "EM", "B", "I", "CODE")
                        and index.text_len(child) >= 2
                        for child in index.children_of(bid)
                    ):
                        continue
                    own = index.own_text(bid, max_len=400) or index.aggregate_text(
                        bid, max_depth=3, max_len=300
                    )
                    if not own or len(own) < 2:
                        continue
                    if any(anc in control_emit_bids for anc in index.ancestors(bid, limit=6)):
                        continue
                    if own.lower() in control_label_texts:
                        continue
                    _add_entry(bid, "text", own, value=None)

            # AX heading supplement (heading role-only queries): DOM h1-h6 are
            # already present above as text entries; an AX `heading` node whose
            # DOM element is an ARIA heading (e.g. <div role=heading>) upgrades
            # that entry's role, and an AX-only heading (no DOM entry) is added
            # directly. Deduped by (session, backend id) either way.
            if role_filter == "heading":
                _known_heading_keys = {
                    (str(e.get("session_id") or sid), int(e["backend_node_id"])) for e in entries
                }
                for (_ax_sess, _ax_bid), _ax_meta in ax_info.items():
                    if _ax_meta.get("role") != "heading":
                        continue
                    if (_ax_sess, _ax_bid) in _known_heading_keys:
                        for _entry in entries:
                            if (
                                str(_entry.get("session_id") or sid) == _ax_sess
                                and int(_entry["backend_node_id"]) == _ax_bid
                            ):
                                _entry["role"] = "heading"
                                break
                        continue
                    _is_main_heading = _ax_sess == sid
                    _ax_name = str(_ax_meta.get("name") or "")
                    if not _ax_name and _is_main_heading and _ax_bid in index.name:
                        _ax_name = index.aggregate_text(_ax_bid, max_depth=3, max_len=200)
                    if not _ax_name or len(_ax_name) < 2:
                        continue
                    if _is_main_heading and _ax_bid in index.name and index.is_hidden(_ax_bid):
                        continue
                    _add_entry(
                        _ax_bid,
                        "heading",
                        _ax_name,
                        value=_ax_meta.get("value"),
                        session_id=_ax_sess,
                        frame_id=str(_ax_meta.get("frame_id") or ""),
                    )
                    _known_heading_keys.add((_ax_sess, _ax_bid))

            if selector_bids is not None:
                # Known by composite (session, internal/real bid) keys so a
                # selector hit carrying the real bid of a synthetic-internal
                # entry does not spawn a duplicate supplement entry.
                known_composite: set[tuple[str, int]] = set()
                for e in entries:
                    known_composite.update(
                        _bid_composite_keys(
                            [int(e["backend_node_id"]), *[a for a in e["alias_bids"] if a]],
                            str(e.get("session_id") or sid),
                            e.get("spec"),
                        )
                    )
                for bid in selector_bids:
                    _sel_keys = {(sid, int(bid))} | {
                        (sid, _internal) for _internal in _real_to_internal.get(int(bid), [])
                    }
                    if _sel_keys & known_composite:
                        continue
                    # Resolve a real selector bid to its synthetic internal
                    # bid when the real id itself is not a snapshot node.
                    if int(bid) not in index.name and _real_to_internal.get(int(bid)):
                        bid = _real_to_internal[int(bid)][0]
                    tag = index.node_tag(bid)
                    if tag == "A":
                        role_name = "link"
                    elif tag == "BUTTON":
                        role_name = "button"
                    elif tag in (*HEADING_TAGS, "P", "DIV", "SPAN"):
                        role_name = "text"
                    else:
                        role_name = tag.lower()
                    _add_entry(bid, role_name, index.aggregate_text(bid, max_depth=4, max_len=300))

            return entries

        def _run_match_filters(_entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
            # Lazy context, two passes with results identical to eagerly
            # computing `_find_context` for every candidate:
            # - Controls/links never match on whole-page context, so they are
            #   decided on name/value(/group) alone (controls) in pass 1.
            # - Text entries are first decided on name/value alone; entries
            #   that context could still rescue are deferred to pass 2, after
            #   the actionable-control purge below. Entries the purge would
            #   drop anyway never pay for `_find_context`, and page-entry
            #   contexts are filled after pagination (see below).
            _matched_by_idx: dict[int, dict[str, Any]] = {}
            _pending_context: list[tuple[int, dict[str, Any]]] = []
            for _entry_idx, entry in enumerate(_entries):
                role_name = entry["role"]
                if role_filter:
                    if role_filter in ("text", "text_block"):
                        if role_name != "text":
                            continue
                    elif role_filter == "heading":
                        if role_name != "heading" and not (
                            role_name == "text" and entry.get("tag") in HEADING_TAGS
                        ):
                            continue
                    elif role_name != role_filter:
                        continue
                if checked_filter is not None:
                    if entry["checked"] is None or bool(entry["checked"]) != checked_filter:
                        continue
                if selector_keys is not None:
                    # Selector bids are resolved on the main session only;
                    # a foreign-session entry can never satisfy them.
                    # Intersection is by (session, real_bid) composite keys:
                    # synthetic internal ids participate via their real bid.
                    if str(entry.get("session_id") or sid) != sid:
                        continue
                    candidate_keys = _bid_composite_keys(
                        [entry["backend_node_id"], *[b for b in entry["alias_bids"] if b]],
                        sid,
                        entry.get("spec"),
                    )
                    if not (candidate_keys & selector_keys):
                        continue
                context: str | None = None
                if entry.get("spec") is not None:
                    # Controls match on their own label/value/group title (never whole-page context).
                    haystacks = [
                        entry["name"],
                        str(entry.get("value") or ""),
                        str(entry.get("group_name") or ""),
                    ]
                elif entry["role"] == "link":
                    haystacks = [entry["name"], str(entry.get("value") or "")]
                else:
                    _base_haystacks = [entry["name"], str(entry.get("value") or "")]
                    _needle_ok = not needle or any(needle in hay.lower() for hay in _base_haystacks)
                    _compiled_ok = compiled is None or any(compiled.search(hay) for hay in _base_haystacks)
                    if _needle_ok and _compiled_ok:
                        haystacks = _base_haystacks
                    else:
                        _pending_context.append((_entry_idx, entry))
                        continue
                if needle and not any(needle in hay.lower() for hay in haystacks):
                    continue
                if compiled is not None and not any(compiled.search(hay) for hay in haystacks):
                    continue
                _matched_by_idx[_entry_idx] = {**entry, "context": context}

            # Prefer actionable controls: drop descriptive text blocks that describe the same group
            # as an already matched control (their option labels / question stems are redundant).
            control_ancestors: set[int] = set()
            for entry in _matched_by_idx.values():
                if entry.get("spec") is None:
                    continue
                if str(entry.get("session_id") or sid) != sid:
                    continue
                control_ancestors.update(index.ancestors(entry["backend_node_id"], limit=6))
                control_ancestors.add(entry["backend_node_id"])
            if control_ancestors:
                _matched_by_idx = {
                    _idx: entry
                    for _idx, entry in _matched_by_idx.items()
                    if entry.get("spec") is not None
                    or str(entry.get("session_id") or sid) != sid
                    or not any(
                        anc in control_ancestors
                        for anc in index.ancestors(entry["backend_node_id"], limit=6)
                    )
                }

            # Pass 2: context rescue only for entries that survived the purge
            # (a rescued entry under a matched control would be purged, as in
            # the eager semantics, so it never needs its context computed).
            # Foreign-session entries have no main-index context: name/value
            # alone decide them (context stays empty).
            for _entry_idx, entry in _pending_context:
                _is_foreign = str(entry.get("session_id") or sid) != sid
                if not _is_foreign and control_ancestors and any(
                    anc in control_ancestors
                    for anc in index.ancestors(entry["backend_node_id"], limit=6)
                ):
                    continue
                context = (
                    ""
                    if _is_foreign
                    else self._find_context(index, entry["backend_node_id"], needle or None)
                )
                haystacks = [entry["name"], str(entry.get("value") or ""), context]
                if needle and not any(needle in hay.lower() for hay in haystacks):
                    continue
                if compiled is not None and not any(compiled.search(hay) for hay in haystacks):
                    continue
                _matched_by_idx[_entry_idx] = {**entry, "context": context}

            return [_matched_by_idx[_idx] for _idx in sorted(_matched_by_idx)]

        entries = _build_entries()
        matched = _run_match_filters(entries)
        if not _ax_loaded:
            # Pure-CSS queries never pull AX (R10 lazy contract): selector
            # bids come from the main DOM path and AX entries cannot match
            # them. Any other query pulls AX for heading/text roles, empty
            # or unnamed DOM results, or whenever known OOPIF child
            # sessions may hold AX-only controls the main DOM pass missed.
            _pure_css_query = (
                bool(selector)
                and not needle
                and compiled is None
                and not role_filter
                and checked_filter is None
                and not near_text
            )
            _need_ax = not _pure_css_query and (
                role_filter in ("heading", "text", "text_block")
                or not matched
                or any(not e["name"] or e["name"] == "(unnamed)" for e in matched)
                or bool(_known_child_target_ids())
            )
            if _need_ax:
                await _ensure_ax_tree()
                entries = _build_entries()
                matched = _run_match_filters(entries)

        # `near_text` disambiguation: rank by distance to the nearest anchor text node.
        warnings: list[str] = []
        if near_text:
            anchor_needle = " ".join(near_text.lower().split())
            anchors: list[list[float]] = []
            # Block-level aggregation: an anchor phrase is often split across
            # inline elements (<strong>Question</strong> 17), so match against
            # the concatenated descendant text of the nearest block ancestor
            # instead of requiring one single text node to contain it.
            _block_tags = {
                *HEADING_TAGS,
                "P", "LI", "DT", "DD", "TD", "TH", "DIV", "SECTION", "ARTICLE",
                "MAIN", "BLOCKQUOTE", "PRE", "FIGCAPTION", "HEADER", "FOOTER",
                "FORM", "FIELDSET", "ADDRESS", "DETAILS", "SUMMARY", "BUTTON",
                "LABEL", "BODY",
            }
            block_parts: dict[int, list[str]] = {}
            text_bids: list[int] = []
            for bid in sorted(index.name.keys(), key=lambda b: index.order.get(b, 0)):
                if index.node_type.get(bid) != 3 and index.node_tag(bid).upper() != "#TEXT":
                    continue
                if index.is_hidden(bid):
                    continue
                text_bids.append(bid)
                block_bid: int | None = None
                for anc in index.ancestors(bid, limit=32):
                    if index.node_tag(anc).upper() in _block_tags:
                        block_bid = anc
                        break
                if block_bid is None:
                    block_bid = next(
                        (a for a in index.ancestors(bid, limit=32) if index.is_blockish(a)),
                        index.parent.get(bid),
                    )
                if block_bid is None:
                    continue
                value = index.node_value.get(bid, "")
                if value:
                    block_parts.setdefault(block_bid, []).append(value)
            for block_bid, parts in block_parts.items():
                aggregated = " ".join(" ".join(parts).lower().split())
                if anchor_needle not in aggregated:
                    continue
                rect = index.doc_rect(block_bid)
                if rect:
                    anchors.append(rect)
            if not anchors:
                # Fallback: legacy single-text-node anchors (phrase contained
                # verbatim in one text node but split across block boundaries).
                for bid in text_bids:
                    value = index.node_value.get(bid, "")
                    if anchor_needle not in " ".join(value.lower().split()):
                        continue
                    rect = index.doc_rect(bid)
                    if rect:
                        anchors.append(rect)
            if anchors:
                for entry in matched:
                    rect = entry.get("rect")
                    if not rect:
                        entry["distance_px"] = None
                        continue
                    cy = rect[1] + rect[3] * 0.5
                    cx = rect[0] + rect[2] * 0.5
                    entry["distance_px"] = round(
                        min(
                            abs(cy - (a[1] + a[3] * 0.5)) + 0.25 * abs(cx - (a[0] + a[2] * 0.5))
                            for a in anchors
                        ),
                        2,
                    )
                # Unknown-geometry entries have no rect and keep
                # `distance_px=None`: they sort after ranked known entries
                # and the stable sort preserves matched (document/AX)
                # order among equals/unknowns — doc-order fallback, never
                # a fabricated distance (P2-9).
                matched.sort(
                    key=lambda e: (
                        e.get("distance_px") is None,
                        float(e.get("distance_px") or 0.0),
                    )
                )
            else:
                warnings.append(f"near_text {near_text!r} not found in visible text; results unranked")

        doc_height = float(geo.get("doc_height") or 0.0)
        if doc_height <= 0:
            doc_height = max(
                (float(r[1] + r[3]) for r in index.layout.values() if r and r[3] > 0), default=1.0
            )
        scroll_y = float(geo.get("scroll_y") or 0.0)
        vp_h = float(geo.get("viewport_h") or 0.0)

        def _in_viewport(rect: list[float] | None) -> bool:
            if not rect:
                return False
            if vp_h <= 0:
                return True
            return (float(rect[1]) + float(rect[3]) > scroll_y) and (float(rect[1]) < scroll_y + vp_h)

        def _entry_geometry_unknown(entry: dict[str, Any]) -> bool:
            # P2-9: unknown geometry = no rect resolvable from the main
            # snapshot (child-session AX-only entries always land here).
            return bool(entry.get("geometry_unknown")) or entry.get("rect") is None

        if in_viewport:
            # Unknown-geometry entries are possibly in-viewport: never
            # excluded by this filter (their match still carries
            # geometry_unknown=True). Known-geometry main entries keep
            # the exact _in_viewport(rect)口径 above.
            matched = [
                entry
                for entry in matched
                if _entry_geometry_unknown(entry) or _in_viewport(entry.get("rect"))
            ]
        total = len(matched)
        start = max(0, int(offset or 0))
        page_limit = max(1, int(limit or 20))
        page_entries = matched[start : start + page_limit]
        # Deferred context: only entries actually returned on this page pay
        # the _find_context cost (controls/links skipped it during matching).
        for _page_entry in page_entries:
            if _page_entry.get("context") is None:
                _page_entry["context"] = (
                    ""
                    if str(_page_entry.get("session_id") or sid) != sid
                    else self._find_context(
                        index, _page_entry["backend_node_id"], needle or None
                    )
                )

        # Selector describeNode budget (R16 item 7): only the returned page
        # slice pays describeNode (to refresh attrs); `total` above already
        # comes from the matched hit entries and never depends on these
        # calls. Failures leave the DOMSnapshot attrs in place.
        _described_attrs: dict[int, dict[str, str]] = {}
        if selector_hits and selector_hits.get("via_cdp") and selector_hits.get("node_ids"):
            _page_bids = [
                int(e["backend_node_id"])
                for e in page_entries
                if str(e.get("session_id") or sid) == sid
            ]
            _described_attrs = await self._describe_selector_attrs(
                cdp,
                sid,
                dict(selector_hits.get("backend_to_node_id") or {}),
                _page_bids,
            )
            for _bid, _attrs in _described_attrs.items():
                index.attrs.setdefault(_bid, {}).update(_attrs)

        if selector_bids is not None and not selector_bids:
            warnings.append(f"selector {selector!r} matched no visible node")

        out_matches: list[dict[str, Any]] = []
        new_elements: list[UIElement] = []
        if self._page_snapshot_id is None:
            self._reset_ref_registry()

        # Nearby controls for a match: controls sharing the match's smallest
        # control-bearing container (question group / fieldset / form), ranked
        # by spatial proximity to the match. Applies to *every* match kind —
        # a pure-text hit (e.g. the question stem "Question 17", whose entry
        # has no control `spec`) gets the same nearby `@eN` list as a control
        # hit, instead of an always-empty list. Falls back to a whole-page
        # spatial ranking when the match has no control-bearing ancestor
        # (e.g. an AX-only backend id absent from the DOM tree).
        _spec_by_input: dict[int, dict[str, Any]] = {
            int(sp.get("backend_node_id") or 0): sp
            for sp in index.controls().values()
            if int(sp.get("backend_node_id") or 0) > 0
        }

        def _nearby_controls(entry: dict[str, Any]) -> list[dict[str, Any]]:
            # Main-index neighbours are meaningless for a foreign-session
            # (geometry_unknown) match: its DOM is not in the main snapshot,
            # so report none instead of ranking unrelated main controls by
            # fabricated coordinates. Main-session unknown-rect matches fall
            # through to `_dist_key`'s doc-order fallback below.
            if str(entry.get("session_id") or sid) != sid:
                return []
            entry_bid = int(entry["backend_node_id"])
            ancestors = index.ancestors(entry_bid, limit=10)
            container_bid = next(
                (anc for anc in ancestors if index.stats(anc)["controls"] >= 2),
                None,
            )
            if container_bid is None:
                container_bid = next(
                    (anc for anc in ancestors if index.stats(anc)["controls"] >= 1),
                    None,
                )
            if container_bid is not None:
                cand_bids = [
                    d
                    for d in index.descendants(container_bid, limit=4000)
                    if d in _spec_by_input
                ]
            else:
                cand_bids = list(_spec_by_input.keys())
            rect = entry.get("rect")

            def _dist_key(bid: int) -> tuple[float, int]:
                order = index.order.get(bid, 0)
                if not rect:
                    # Unknown match geometry: doc-order fallback (P2-9),
                    # never a fabricated spatial distance.
                    return (0.0, order)
                r = index.doc_rect(bid) or index.layout.get(bid)
                if not r:
                    return (float("inf"), order)
                dy = abs((float(r[1]) + float(r[3]) * 0.5) - (float(rect[1]) + float(rect[3]) * 0.5))
                dx = abs((float(r[0]) + float(r[2]) * 0.5) - (float(rect[0]) + float(rect[2]) * 0.5))
                return (dy + 0.25 * dx, order)

            cand_bids.sort(key=_dist_key)
            nearby: list[dict[str, Any]] = []
            for neighbor_bid in cand_bids:
                if len(nearby) >= 5:
                    break
                neighbor_spec = _spec_by_input[neighbor_bid]
                neighbor_ref, created_neighbor = self._ref_for_spec(
                    neighbor_spec, sid=sid, geo=geo, calibration=calibration
                )
                if created_neighbor is not None:
                    new_elements.append(created_neighbor)
                nearby.append(
                    {
                        "ref": neighbor_ref,
                        "role": neighbor_spec.get("role"),
                        "name": neighbor_spec.get("name"),
                        "checked": bool(neighbor_spec.get("checked")),
                    }
                )
            return nearby

        for entry in page_entries:
            entry_sid = str(entry.get("session_id") or sid)
            entry_frame = str(entry.get("frame_id") or "")
            is_main_entry = entry_sid == sid
            spec = entry.get("spec")
            if spec is None:
                rect = entry.get("rect")
                spec = {
                    "backend_node_id": entry["backend_node_id"],
                    "emit_bid": entry["backend_node_id"],
                    "role": entry["role"] if entry["role"] != "text" else "text_block",
                    "name": entry["name"],
                    "value": entry.get("value"),
                    "checked": bool(entry.get("checked")),
                    "disabled": False,
                    "group_name": entry.get("group_name") or "",
                    "section_title": (
                        index.heading_before(entry["backend_node_id"]) if is_main_entry else ""
                    ),
                    "bbox_doc": rect,
                    "source_tag": (
                        index.node_tag(entry["backend_node_id"])
                        if is_main_entry
                        else str(entry.get("tag") or "")
                    ),
                    "input_type": "",
                    "hidden_native": False,
                    "geometry_unknown": _entry_geometry_unknown(entry),
                    "session_id": entry_sid,
                    "frame_id": entry_frame,
                }
            cache_key = entry["key"] if entry.get("spec") is None else None
            ref, created = self._ref_for_spec(
                spec,
                sid=entry_sid,
                geo=geo,
                calibration=calibration,
                group_name=str(entry.get("group_name") or ""),
                cache_key=cache_key,
                frame_id=entry_frame,
            )
            if created is not None:
                new_elements.append(created)
            element = self._ref_by_id[ref]
            rect = entry.get("rect") or [0.0, 0.0, 0.0, 0.0]
            center_y = float(rect[1]) + float(rect[3]) * 0.5
            _geom_unknown = _entry_geometry_unknown(entry)
            # Treated as possibly in-viewport (see filter above); the
            # geometry_unknown flag on the match below keeps the
            # uncertainty explicit instead of posing as a measured hit.
            in_vp = True if _geom_unknown else _in_viewport(entry.get("rect"))
            nearby = _nearby_controls(entry)
            _match_payload: dict[str, Any] = {
                "ref": ref,
                "ref_index": int(ref[2:]) - 1,
                "role": entry["role"],
                "name": entry["name"],
                "value": entry.get("value"),
                "checked": entry.get("checked"),
                "group_name": entry.get("group_name") or str(
                    (element.backend_handle or {}).get("group_name") or ""
                ),
                "context": entry.get("context", ""),
                "scroll_percent": round(
                    max(0.0, min(1.0, center_y / max(1.0, doc_height))), 4
                ),
                "in_viewport": in_vp,
                "geometry_unknown": bool(_geom_unknown),
                "geometry_detail": (
                    "unknown geometry (no rect in the main snapshot): "
                    "bbox_screen/bbox_doc may be placeholders, not real "
                    "coordinates; prepare/click resolves the live box on "
                    "the entry's own session"
                    if _geom_unknown
                    else None
                ),
                "bbox_doc": [round(float(v), 2) for v in rect],
                "bbox_screen": list(element.bbox_screen),
                "backend_node_id": entry["backend_node_id"],
                "session_id": str(entry.get("session_id") or sid),
                "frame_id": str(entry.get("frame_id") or ""),
                "distance_px": entry.get("distance_px"),
                "states": list(element.states),
                "nearby_controls": nearby,
            }
            if selector_bids is not None:
                _match_payload["attrs"] = dict(
                    _described_attrs.get(int(entry["backend_node_id"]))
                    or (index.attrs.get(int(entry["backend_node_id"])) or {})
                )
            out_matches.append(_match_payload)
        return {
            "ok": True,
            "total": total,
            "offset": start,
            "limit": page_limit,
            "count": len(out_matches),
            "matches": out_matches,
            "elements": new_elements,
            "truncated": start + page_limit < total,
            "scroll": {
                "scroll_y": scroll_y,
                "doc_height": doc_height,
                "viewport_h": vp_h or None,
                "page_percent": round(min(1.0, scroll_y / max(1.0, doc_height)), 4),
            },
            "query": {
                "text": text,
                "pattern": pattern,
                "role": role_filter or None,
                "selector": selector,
                "checked": checked_filter,
                "near_text": near_text,
                "in_viewport": bool(in_viewport),
            },
            "snapshot_id": self._page_snapshot_id,
            "registry_size": len(self._ref_elements),
            "warnings": warnings,
            "untrusted_content": True,
        }
