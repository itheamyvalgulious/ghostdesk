"""AXTree + DOMSnapshot candidate extraction, fusion, and boxing (`BrowserCandidateMixin`).

Decomposes `BrowserAdapter._extract_session_candidates` into single-purpose
helpers (AX/DOM fusion, hidden-control proxy binding, viewport-first
shortlisting + snapshot-first/pipelined `DOM.getBoxModel`, and 20%-capped
sidebar assembly). Never imports `adapter`.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import logging
from typing import Any

from ghostdesk.models import ElementSource, UIElement
from ghostdesk.sandbox.browser.cdp import PipeCDPClient
from ghostdesk.sandbox.browser.dom_index import (
    AX_ROLE_MAP,
    INTERACTIVE_BROWSER_ROLES,
    PageDomIndex,
    _aggregate_descendant_text,
    _parse_dom_snapshot_info,
)
from ghostdesk.sandbox.browser.session_manager import _quad_to_bbox
from ghostdesk.sandbox.coords import BrowserViewportCalibration
from ghostdesk.text_sanitize import sanitize_untrusted_text

logger = logging.getLogger(__name__)

_REAL_INTERACTIVE_ROLES = frozenset(
    {
        "button",
        "link",
        "textbox",
        "checkbox",
        "radio",
        "switch",
        "combobox",
        "menuitem",
        "tab",
        "slider",
        "option",
        "treeitem",
    }
)
_DOM_INPUT_ROLES = {
    "radio": "radio",
    "checkbox": "checkbox",
    "file": "button",
    "submit": "button",
    "button": "button",
    "reset": "button",
    "image": "button",
    "range": "slider",
}
_CONTROL_PROXY_ROLES = {"radio": "radio", "checkbox": "checkbox", "file": "button"}


@dataclass
class _ExtractionContext:
    """Per-session extraction state shared across fusion helpers."""

    dom_index: PageDomIndex
    cdp: PipeCDPClient
    session_id: str
    default_frame_id: str
    frame_offsets: dict[str, tuple[float, float]]
    base_offset: tuple[float, float]
    scroll_y: float
    doc_frame_map: dict[int, str]
    labels_by_for: dict[str, list[int]]
    fieldset_legend_cache: dict[int, str] = field(default_factory=dict)
    candidates_by_key: dict[tuple[int | None, int], list[dict[str, Any]]] = field(default_factory=dict)
    candidates_for_bid_cache: dict[int, list[dict[str, Any]]] = field(default_factory=dict)
    cache_stats: dict[str, int] = field(
        default_factory=lambda: {"hits": 0, "misses": 0, "invalidated_keys": 0}
    )

    @property
    def dom_info(self) -> dict[str, Any]:
        return self.dom_index.info

    @property
    def real_to_internals(self) -> dict[int, list[int]]:
        return self.dom_index.real_to_internals

    def resolve_identity(self, bid_value: int) -> tuple[int | None, int]:
        return self.dom_index.resolve_candidate_identity(bid_value)

    def frame_id_for_doc(self, doc_idx: int | None) -> str:
        if doc_idx is None:
            return self.default_frame_id
        return self.doc_frame_map.get(int(doc_idx)) or self.default_frame_id

    def dom_interactive(self, bid: int) -> bool:
        if self.dom_index.is_hidden(bid):
            return False
        st = self.dom_index.styles.get(bid) or {}
        if st.get("cursor") == "pointer" and st.get("pointer-events") != "none":
            return True
        if bid in self.dom_info.get("clickable", ()):
            lay = self.dom_index.layout.get(bid)
            if lay and lay[2] > 2 and lay[3] > 2:
                return True
        return False

    def fieldset_legend_text(self, anc: int) -> str:
        cached = self.fieldset_legend_cache.get(anc)
        if cached is not None:
            return cached
        txt = ""
        for desc in self.dom_index.descendants(anc):
            if self.dom_index.node_tag(desc) == "LEGEND":
                txt = self.dom_index.aggregate_text(desc, max_depth=3, max_len=140)
                break
        self.fieldset_legend_cache[anc] = txt
        return txt

    def dom_group_name(self, bid: int) -> str:
        attrs = self.dom_index.attrs.get(bid, {})
        for anc in self.dom_index.ancestors(bid, limit=10000):
            if self.dom_index.node_tag(anc) == "FIELDSET":
                txt = self.fieldset_legend_text(anc)
                if txt:
                    return txt
                break
        if self.dom_index.node_tag(bid) == "INPUT" and str(attrs.get("type") or "").lower() in (
            "radio",
            "checkbox",
        ):
            stem = self.dom_index.control_group_name(bid)
            if stem:
                return stem
        if self.dom_index.node_tag(bid) == "INPUT" and attrs.get("name"):
            return sanitize_untrusted_text(attrs["name"], 80)
        return ""

    def enrich(self, cand: dict[str, Any], bid_for_meta: int | None = None) -> dict[str, Any]:
        meta_bid = int(bid_for_meta if bid_for_meta is not None else cand["backendNodeId"])
        extra = cand.setdefault("extra_handle", {})
        if "section_title" not in extra:
            section_title = self.dom_index.heading_before(meta_bid)
            if section_title:
                extra["section_title"] = section_title
        if self.dom_index.is_sidebar(meta_bid):
            extra["sidebar"] = True
            cand["sidebar"] = True
        scroll_meta = self.dom_index.nearest_scroll_container(meta_bid)
        if scroll_meta is not None:
            extra.setdefault("scroll_container", scroll_meta)
        return cand

    def candidate_identity_key(self, cand: dict[str, Any]) -> tuple[int | None, int]:
        backend_cand = int(cand["backendNodeId"])
        real_cand = cand.get("real_backend_node_id")
        real_int = (
            int(real_cand)
            if isinstance(real_cand, int) and not isinstance(real_cand, bool)
            else backend_cand
        )
        if cand.get("_dom_tag"):
            return (int(self.dom_index.node_doc.get(backend_cand, 0)), real_int)
        if len(self.real_to_internals.get(real_int) or []) > 1:
            return (None, real_int)
        doc_cand = cand.get("doc_index")
        if doc_cand is None or (isinstance(doc_cand, int) and not isinstance(doc_cand, bool)):
            return (doc_cand, real_int)
        return self.resolve_identity(backend_cand)

    def register_candidate(self, cand: dict[str, Any]) -> None:
        identity = self.candidate_identity_key(cand)
        self.candidates_by_key.setdefault(identity, []).append(cand)
        real_for_cand = int(identity[1])
        for stale_key in {
            int(cand["backendNodeId"]),
            real_for_cand,
            *self.real_to_internals.get(real_for_cand, ()),
        }:
            if self.candidates_for_bid_cache.pop(stale_key, None) is not None:
                self.cache_stats["invalidated_keys"] += 1

    def candidates_for_dom_bid(self, bid_value: int) -> list[dict[str, Any]]:
        cache_key = int(bid_value)
        hit = self.candidates_for_bid_cache.get(cache_key)
        if hit is not None:
            self.cache_stats["hits"] += 1
            return list(hit)
        self.cache_stats["misses"] += 1
        doc_b, real_b = self.resolve_identity(cache_key)

        def _frame_preferred(pool: list[dict[str, Any]]) -> list[dict[str, Any]]:
            if doc_b == 0:
                return [
                    c
                    for c in pool
                    if str(c.get("frameId") or self.default_frame_id) == self.default_frame_id
                ]
            if doc_b is not None:
                return [
                    c
                    for c in pool
                    if str(c.get("frameId") or self.default_frame_id) != self.default_frame_id
                ]
            return list(pool)

        exact = list(self.candidates_by_key.get((doc_b, real_b)) or [])
        if exact:
            result = exact if len(exact) == 1 else _frame_preferred(exact)
            self.candidates_for_bid_cache[cache_key] = list(result)
            return result
        if doc_b is None:
            self.candidates_for_bid_cache[cache_key] = []
            return []
        ambiguous = list(self.candidates_by_key.get((None, real_b)) or [])
        if not ambiguous:
            self.candidates_for_bid_cache[cache_key] = []
            return []
        result = _frame_preferred(ambiguous)
        self.candidates_for_bid_cache[cache_key] = list(result)
        return result

    def candidate_for_dom_bid(self, bid_value: int) -> dict[str, Any] | None:
        found = self.candidates_for_dom_bid(bid_value)
        return found[0] if len(found) == 1 else None


class BrowserCandidateMixin:
    """AXTree + DOMSnapshot extraction and fusion helpers mixed into `BrowserAdapter`."""

    async def _fetch_session_ax_nodes(
        self,
        cdp: PipeCDPClient,
        session_id: str,
        dom_index: PageDomIndex,
        *,
        frame_tree: dict[str, Any] | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        """Fetch main + same-origin subframe AX nodes and update `_last_hitl_corpus`."""
        skipped_frames = 0
        ax_nodes = await cdp.get_full_ax_tree(session_id)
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

        corpus_new: list[str] = []
        for node in ax_nodes:
            if node.get("ignored"):
                continue
            for field_name in ("name", "value"):
                txt = sanitize_untrusted_text((node.get(field_name) or {}).get("value"), 160)
                if txt:
                    corpus_new.append(txt)
        existing_corpus = (
            self._last_hitl_corpus if isinstance(getattr(self, "_last_hitl_corpus", None), list) else []
        )
        merged_corpus = (list(existing_corpus) + corpus_new)[:4000]
        if len(merged_corpus) < 4000:
            for bid, tag in dom_index.name.items():
                if tag in ("H1", "H2", "H3", "H4", "H5", "H6", "LABEL", "LEGEND") and not dom_index.is_hidden(bid):
                    txt = dom_index.aggregate_text(bid, max_depth=3, max_len=160)
                    if txt:
                        merged_corpus.append(txt)
                        if len(merged_corpus) >= 4000:
                            break
        self._last_hitl_corpus = merged_corpus[:4000]
        return (ax_nodes, skipped_frames)

    @staticmethod
    def _collect_hidden_native_controls(
        dom_index: PageDomIndex,
    ) -> tuple[list[dict[str, Any]], set[int]]:
        hidden_controls: list[dict[str, Any]] = []
        hidden_control_bids: set[int] = set()
        has_live_state = bool(dom_index.info.get("has_live_state"))
        for bid, tag in dom_index.name.items():
            if tag != "INPUT":
                continue
            attrs = dom_index.attrs.get(bid, {})
            ctype = str(attrs.get("type") or "text").lower()
            if ctype not in ("radio", "checkbox", "file"):
                continue
            lay = dom_index.layout.get(bid)
            zero_sized = lay is None or lay[2] <= 2 or lay[3] <= 2
            if zero_sized or dom_index.is_hidden(bid):
                hidden_controls.append(
                    {
                        "bid": bid,
                        "type": ctype,
                        "id": attrs.get("id") or "",
                        "name": attrs.get("name") or "",
                        "aria_label": sanitize_untrusted_text(attrs.get("aria-label"), 140),
                        "checked": (
                            bid in dom_index.live_checked
                            if has_live_state
                            else (bool(dom_index.live_checked.get(bid)) or "checked" in attrs)
                        ),
                        "disabled": "disabled" in attrs,
                    }
                )
                hidden_control_bids.add(bid)
        return (hidden_controls, hidden_control_bids)

    @staticmethod
    def _collect_ax_candidates(
        ctx: _ExtractionContext,
        ax_nodes: list[dict[str, Any]],
        hidden_control_bids: set[int],
    ) -> list[dict[str, Any]]:
        dom_index = ctx.dom_index
        has_live_state = bool(ctx.dom_info.get("has_live_state"))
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
            if b_id in hidden_control_bids or dom_index.is_hidden(b_id):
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
                label_txt = dom_index.label_text_for(b_id)
                if label_txt:
                    name = label_txt
            if len(name) < 2:
                agg_dom = dom_index.aggregate_text(b_id, max_depth=4, max_len=140)
                if agg_dom:
                    name = agg_dom

            dom_inter = ctx.dom_interactive(b_id)
            if raw_role == "generic" and len(name) < 2 and not dom_inter:
                continue
            norm_role = "region" if raw_role == "generic" else AX_ROLE_MAP.get(raw_role, raw_role.lower())
            if raw_role == "generic" and dom_inter:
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

            is_interactive = (
                norm_role in INTERACTIVE_BROWSER_ROLES or bool(props.get("focusable")) or dom_inter
            )
            is_landmark_text = (
                norm_role in ("heading", "text_block", "dialog", "region", "group", "cell", "icon_candidate")
                and len(name) >= 2
            )
            if norm_role == "listitem" and len(name) >= 2:
                is_landmark_text = True

            if not (is_interactive or is_landmark_text):
                continue
            if norm_role == "text_block" and not name:
                continue
            if not name and not is_interactive:
                continue
            if norm_role == "option" and not name and not props.get("focusable") and not dom_inter:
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
            if dom_index.node_tag(b_id) == "INPUT":
                dattrs = dom_index.attrs.get(b_id, {})
                if has_live_state:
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
                group_name = ctx.dom_group_name(b_id) or _ax_group_name(str(node.get("nodeId") or ""))
                if group_name:
                    extra_handle["group_name"] = group_name

            cand_doc, cand_real = ctx.resolve_identity(b_id)
            fid = str(node.get("frameId") or node.get("_frameId") or ctx.frame_id_for_doc(cand_doc))
            cand = {
                "backendNodeId": b_id,
                "real_backend_node_id": cand_real,
                "doc_index": cand_doc,
                "role": norm_role,
                "name": name,
                "value": val,
                "states": states,
                "frameId": fid,
                "is_interactive": is_interactive,
                "order": order_idx,
                "focusable": bool(props.get("focusable")),
                "extra_handle": extra_handle,
                "_dom_tag": "",
            }
            ctx.enrich(cand, b_id)
            raw_candidates.append(cand)
            ctx.register_candidate(cand)
        return raw_candidates

    @staticmethod
    def _bind_hidden_control_proxies(
        ctx: _ExtractionContext,
        raw_candidates: list[dict[str, Any]],
        hidden_controls: list[dict[str, Any]],
        hidden_control_bids: set[int],
        ax_node_count: int,
    ) -> None:
        dom_index = ctx.dom_index
        for meta in hidden_controls:
            control_bid = int(meta["bid"])
            ctype = str(meta["type"])
            proxy_bid: int | None = None
            cid = str(meta.get("id") or "")
            if cid:
                for lbid in ctx.labels_by_for.get(cid, []):
                    if not dom_index.is_hidden(lbid):
                        proxy_bid = lbid
                        break
            if proxy_bid is None:
                for anc in dom_index.ancestors(control_bid, limit=10000):
                    if dom_index.node_tag(anc) == "LABEL" and not dom_index.is_hidden(anc):
                        proxy_bid = anc
                        break
            if proxy_bid is None:
                for anc in dom_index.ancestors(control_bid, limit=10000):
                    if dom_index.is_hidden(anc) or not ctx.dom_interactive(anc):
                        continue
                    if sum(1 for d in dom_index.descendants(anc) if d in hidden_control_bids) == 1:
                        proxy_bid = anc
                        break
            if proxy_bid is None:
                continue

            existing = ctx.candidate_for_dom_bid(proxy_bid)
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
            group_name = str(meta.get("name") or "") or ctx.dom_group_name(control_bid)
            if group_name:
                extra["group_name"] = sanitize_untrusted_text(group_name, 80)

            if existing is not None:
                existing["role"] = _CONTROL_PROXY_ROLES[ctype]
                existing["is_interactive"] = True
                if not existing.get("name") and proxy_name:
                    existing["name"] = proxy_name
                for st_name in c_states:
                    if st_name not in existing["states"]:
                        existing["states"].append(st_name)
                existing.setdefault("extra_handle", {}).update(extra)
                ctx.enrich(existing, control_bid)
            else:
                proxy_doc, proxy_real = ctx.resolve_identity(proxy_bid)
                cand = {
                    "backendNodeId": proxy_bid,
                    "real_backend_node_id": proxy_real,
                    "doc_index": proxy_doc,
                    "role": _CONTROL_PROXY_ROLES[ctype],
                    "name": proxy_name,
                    "value": None,
                    "states": c_states,
                    "frameId": ctx.frame_id_for_doc(proxy_doc),
                    "is_interactive": True,
                    "order": ax_node_count + dom_index.order.get(proxy_bid, 0),
                    "focusable": False,
                    "extra_handle": extra,
                    "_dom_tag": dom_index.node_tag(proxy_bid),
                }
                ctx.enrich(cand, control_bid)
                raw_candidates.append(cand)
                ctx.register_candidate(cand)

    @staticmethod
    def _collect_dom_candidates(
        ctx: _ExtractionContext,
        raw_candidates: list[dict[str, Any]],
        hidden_control_bids: set[int],
        ax_node_count: int,
    ) -> list[dict[str, Any]]:
        dom_index = ctx.dom_index
        has_live_state = bool(ctx.dom_info.get("has_live_state"))
        drop_bids: set[int] = set()
        control_specs_by_backend: dict[int, dict[str, Any]] | None = None

        for bid, tag in dom_index.name.items():
            if ctx.candidates_for_dom_bid(bid) or bid in hidden_control_bids:
                continue
            if tag.upper() in (
                "#TEXT", "SCRIPT", "STYLE", "TEMPLATE", "NOSCRIPT",
                "HTML", "HEAD", "BODY", "TITLE", "META", "LINK", "BR",
            ):
                continue
            if dom_index.is_hidden(bid):
                continue
            lay = dom_index.layout.get(bid)
            attrs = dom_index.attrs.get(bid, {})

            if tag == "INPUT":
                if not lay or lay[2] <= 2 or lay[3] <= 2:
                    continue
                ctype = str(attrs.get("type") or "text").lower()
                if ctype == "hidden":
                    continue
                role = _DOM_INPUT_ROLES.get(ctype, "textbox")
                name = (
                    sanitize_untrusted_text(attrs.get("aria-label"), 140)
                    or sanitize_untrusted_text(attrs.get("placeholder"), 140)
                    or dom_index.label_text_for(bid)
                    or (
                        sanitize_untrusted_text(attrs.get("value"), 140)
                        if ctype in ("submit", "button", "reset")
                        else ""
                    )
                    or sanitize_untrusted_text(attrs.get("name"), 140)
                )
                c_states: list[str] = []
                if has_live_state:
                    if bid in dom_index.live_checked:
                        c_states.append("checked")
                elif bool(dom_index.live_checked.get(bid)) or "checked" in attrs:
                    c_states.append("checked")
                if "disabled" in attrs:
                    c_states.append("disabled")
                live_val = dom_index.live_value.get(bid, attrs.get("value"))
                extra_i: dict[str, Any] = {}
                if role in ("radio", "checkbox"):
                    group_name = ctx.dom_group_name(bid)
                    if group_name:
                        extra_i["group_name"] = sanitize_untrusted_text(group_name, 120)
                    else:
                        stem = dom_index.control_group_name(bid)
                        if stem:
                            extra_i["group_name"] = stem
                input_doc, input_real = ctx.resolve_identity(bid)
                cand_i = {
                    "backendNodeId": bid,
                    "real_backend_node_id": input_real,
                    "doc_index": input_doc,
                    "role": role,
                    "name": name,
                    "value": sanitize_untrusted_text(live_val, 120) or None,
                    "states": c_states,
                    "frameId": ctx.frame_id_for_doc(input_doc),
                    "is_interactive": True,
                    "order": ax_node_count + dom_index.order.get(bid, 0),
                    "focusable": False,
                    "extra_handle": extra_i,
                    "_dom_tag": tag,
                }
                ctx.enrich(cand_i, bid)
                raw_candidates.append(cand_i)
                ctx.register_candidate(cand_i)
                continue

            if tag in ("SELECT", "TEXTAREA"):
                if not lay or lay[2] <= 2 or lay[3] <= 2:
                    continue
                name = (
                    sanitize_untrusted_text(attrs.get("aria-label"), 140)
                    or sanitize_untrusted_text(attrs.get("placeholder"), 140)
                    or dom_index.label_text_for(bid)
                )
                if control_specs_by_backend is None:
                    control_specs_by_backend = {
                        int(spec.get("backend_node_id") or 0): spec
                        for spec in dom_index.controls().values()
                    }
                spec_val = (control_specs_by_backend.get(int(bid)) or {}).get("value")
                live_val = sanitize_untrusted_text(spec_val, 120) or None
                if live_val is None and tag == "TEXTAREA":
                    live_val = dom_index.aggregate_text(bid, max_depth=3, max_len=120) or None
                select_doc, select_real = ctx.resolve_identity(bid)
                cand_s = {
                    "backendNodeId": bid,
                    "real_backend_node_id": select_real,
                    "doc_index": select_doc,
                    "role": "combobox" if tag == "SELECT" else "textbox",
                    "name": name,
                    "value": live_val,
                    "states": ["disabled"] if "disabled" in attrs else [],
                    "frameId": ctx.frame_id_for_doc(select_doc),
                    "is_interactive": True,
                    "order": ax_node_count + dom_index.order.get(bid, 0),
                    "focusable": False,
                    "extra_handle": {},
                    "_dom_tag": tag,
                }
                ctx.enrich(cand_s, bid)
                raw_candidates.append(cand_s)
                ctx.register_candidate(cand_s)
                continue

            if not lay or lay[2] <= 2 or lay[3] <= 2:
                continue
            if not ctx.dom_interactive(bid):
                continue
            agg = dom_index.aggregate_text(bid, max_depth=4, max_len=140)
            if not agg:
                continue
            if tag == "LABEL":
                for_target = dom_index.ids.get(attrs.get("for") or "")
                if for_target is not None and ctx.candidates_for_dom_bid(for_target):
                    continue
            if tag not in ("A", "BUTTON") and any(
                ctx.candidates_for_dom_bid(a) for a in dom_index.ancestors(bid, limit=10000)
            ):
                continue
            desc_cands: list[dict[str, Any]] = []
            for d in dom_index.descendants(bid):
                desc_cands.extend(ctx.candidates_for_dom_bid(d))
            if any(c["role"] in _REAL_INTERACTIVE_ROLES or c.get("focusable") for c in desc_cands):
                continue
            for c in desc_cands:
                drop_bids.add(int(c["backendNodeId"]))
            role = "link" if tag == "A" else "button"
            dom_cand_doc, dom_cand_real = ctx.resolve_identity(bid)
            cand_d = {
                "backendNodeId": bid,
                "real_backend_node_id": dom_cand_real,
                "doc_index": dom_cand_doc,
                "role": role,
                "name": agg,
                "value": None,
                "states": ["disabled"] if "disabled" in attrs else [],
                "frameId": ctx.frame_id_for_doc(dom_cand_doc),
                "is_interactive": True,
                "order": ax_node_count + dom_index.order.get(bid, 0),
                "focusable": False,
                "extra_handle": {},
                "_dom_tag": tag,
            }
            ctx.enrich(cand_d, bid)
            raw_candidates.append(cand_d)
            ctx.register_candidate(cand_d)

        for cand in list(raw_candidates):
            dtag = str(cand.get("_dom_tag") or "")
            if not dtag or dtag in ("A", "BUTTON", "INPUT", "SELECT", "TEXTAREA"):
                continue
            cbid = int(cand["backendNodeId"])
            if cbid in drop_bids:
                continue
            for desc in dom_index.descendants(cbid):
                if any(
                    int(dc["backendNodeId"]) not in drop_bids
                    and (dc["role"] in _REAL_INTERACTIVE_ROLES or dc.get("focusable"))
                    for dc in ctx.candidates_for_dom_bid(desc)
                ):
                    drop_bids.add(cbid)
                    break

        if drop_bids:
            raw_candidates = [c for c in raw_candidates if int(c["backendNodeId"]) not in drop_bids]
        return raw_candidates

    @staticmethod
    async def _shortlist_and_fetch_boxes(
        ctx: _ExtractionContext,
        raw_candidates: list[dict[str, Any]],
        calibration: BrowserViewportCalibration,
        max_candidates: int,
    ) -> dict[str, Any]:
        dom_index = ctx.dom_index
        vp_w = float(getattr(calibration, "css_viewport_width", 0) or 0)
        vp_h = float(getattr(calibration, "css_viewport_height", 0) or 0)
        sidebar_cap = max(0, int(max(1, max_candidates) * 0.2))

        def _layout_in_viewport(cand: dict[str, Any]) -> bool | None:
            lay_c = dom_index.layout.get(int(cand["backendNodeId"]))
            if not lay_c or vp_h <= 0:
                return None
            fid_c = str(cand.get("frameId") or ctx.default_frame_id)
            _fx, fy_c = ctx.frame_offsets.get(fid_c, (0.0, 0.0))
            y_doc = lay_c[1] + ctx.base_offset[1] + fy_c
            return (y_doc + lay_c[3] > ctx.scroll_y) and (y_doc < ctx.scroll_y + vp_h)

        total_candidates = len(raw_candidates)
        in_viewport_candidates = sum(1 for c in raw_candidates if _layout_in_viewport(c) is True)

        def _shortlist_key(cand: dict[str, Any]) -> tuple[int, int, int]:
            lv = _layout_in_viewport(cand)
            vp_rank = 0 if lv is True else (2 if lv is False else 1)
            return (vp_rank, 0 if cand["is_interactive"] else 1, int(cand.get("order", 0)))

        raw_candidates.sort(key=_shortlist_key)
        side_candidates = [c for c in raw_candidates if c.get("sidebar")]
        main_candidates = [c for c in raw_candidates if not c.get("sidebar")]
        shortlist = main_candidates[: max_candidates * 2]
        shortlist.extend(side_candidates[: max(2, sidebar_cap * 2)])

        sem = asyncio.Semaphore(24)
        target_sessions = getattr(ctx.cdp, "target_to_session", None) or {}
        own_session_scroll_y_cache: list[float | None] = [None]
        own_session_scroll_y_done = False

        def _own_session_scroll_y() -> float | None:
            nonlocal own_session_scroll_y_done
            if own_session_scroll_y_done:
                return own_session_scroll_y_cache[0]
            own_session_scroll_y_done = True
            scroll_rects = getattr(dom_index, "scroll_rects", {}) or {}
            for rbid, sr in scroll_rects.items():
                if int(dom_index.node_doc.get(int(rbid), 0)) != 0:
                    continue
                if str(dom_index.node_tag(int(rbid)) or "").upper() in ("HTML", "BODY"):
                    if isinstance(sr, (list, tuple)) and len(sr) >= 2:
                        own_session_scroll_y_cache[0] = float(sr[1])
                        return own_session_scroll_y_cache[0]
            return None

        def _snapshot_box_for(
            cand: dict[str, Any], doc_idx_c: Any, fid_c: str, box_session: str
        ) -> list[float] | None:
            if doc_idx_c != 0 or fid_c != ctx.default_frame_id or box_session != ctx.session_id:
                return None
            bid_c = int(cand["backendNodeId"])
            internal: int | None = None
            if bid_c in dom_index.layout and int(dom_index.node_doc.get(bid_c, 1)) == 0:
                internal = bid_c
            else:
                real_c = cand.get("real_backend_node_id")
                real_int = int(real_c) if isinstance(real_c, int) and real_c > 0 else bid_c
                internals = [
                    i
                    for i in ctx.real_to_internals.get(real_int, [])
                    if int(dom_index.node_doc.get(int(i), 1)) == 0 and int(i) in dom_index.layout
                ]
                if len(internals) == 1:
                    internal = int(internals[0])
                else:
                    return None
            rect = dom_index.layout.get(internal)
            if not rect or len(rect) < 4 or float(rect[2]) <= 0 or float(rect[3]) <= 0:
                return None
            if float(ctx.base_offset[0]) == 0.0 and float(ctx.base_offset[1]) == 0.0:
                sess_scroll = float(ctx.scroll_y or 0.0)
            else:
                sess_scroll_opt = _own_session_scroll_y()
                if sess_scroll_opt is None:
                    return None
                sess_scroll = float(sess_scroll_opt)
            return [float(rect[0]), float(rect[1]) - sess_scroll, float(rect[2]), float(rect[3])]

        async def _fetch_box(cand: dict[str, Any]) -> tuple[dict[str, Any], list[float] | None]:
            async with sem:
                fid_c = str(cand.get("frameId") or ctx.default_frame_id)
                cand["frameId"] = fid_c
                real_bid_c = cand.get("real_backend_node_id")
                if not isinstance(real_bid_c, int) or isinstance(real_bid_c, bool) or real_bid_c <= 0:
                    doc_c, real_bid_c = ctx.resolve_identity(int(cand["backendNodeId"]))
                    cand["real_backend_node_id"] = real_bid_c
                    cand.setdefault("doc_index", doc_c)
                if "doc_index" not in cand:
                    cand["doc_index"] = ctx.resolve_identity(int(cand["backendNodeId"]))[0]
                doc_idx_c = cand.get("doc_index")
                frame_session = (
                    target_sessions.get(fid_c) if isinstance(target_sessions, dict) else None
                )
                box_session = str(frame_session) if frame_session else ctx.session_id
                cand["_box_session_id"] = box_session
                cand["_box_frame_session_explicit"] = bool(frame_session)
                cand["_fusion_key"] = (box_session, fid_c, doc_idx_c, int(real_bid_c))
                if not frame_session and fid_c != ctx.default_frame_id:
                    cand["_box_frame_session_unresolved"] = True
                if doc_idx_c is None:
                    cand["_box_doc_ambiguous"] = True
                snap_box = _snapshot_box_for(cand, doc_idx_c, fid_c, box_session)
                if snap_box is not None:
                    cand["_box_source"] = "snapshot"
                    return (cand, snap_box)
                cand["_box_source"] = "live"
                try:
                    res = await ctx.cdp.get_box_model(box_session, backend_node_id=int(real_bid_c))
                    model = res.get("model") or {}
                    quad = model.get("border") or model.get("content") or []
                    return (cand, _quad_to_bbox(quad))
                except Exception:
                    return (cand, None)

        box_results = await asyncio.gather(*(_fetch_box(c) for c in shortlist))

        fusion_box_warnings: list[str] = []
        unresolved_cands = [c for c in shortlist if c.get("_box_frame_session_unresolved")]
        if unresolved_cands:
            fusion_box_warnings.append(
                f"{len(unresolved_cands)} fusion candidate(s) had a frameId with no "
                "resolvable target session; DOM.getBoxModel used the call session "
                "(main-session fallback)"
            )
        ambiguous_cands = [c for c in shortlist if c.get("_box_doc_ambiguous")]
        if ambiguous_cands:
            fusion_box_warnings.append(
                f"{len(ambiguous_cands)} fusion candidate(s) have a backend id present "
                "in multiple snapshot documents with no frame/doc resolution; the box "
                "was fetched by (session, real backend id) and may belong to another "
                "document"
            )
        subdoc_cands = [
            c
            for c in shortlist
            if isinstance(c.get("doc_index"), int)
            and not isinstance(c.get("doc_index"), bool)
            and int(c["doc_index"]) > 0
            and not c.get("_box_frame_session_explicit")
        ]
        if subdoc_cands:
            fusion_box_warnings.append(
                f"{len(subdoc_cands)} fusion candidate(s) belong to a sub-document "
                "without a distinct frame session; DOM.getBoxModel used the call "
                "session with the real backend id (synthetic cross-document bid "
                "collisions may share a box; real Chrome backend ids are unique "
                "per session)"
            )
        doc_frame_fallback_cands = [
            c
            for c in shortlist
            if isinstance(c.get("doc_index"), int)
            and not isinstance(c.get("doc_index"), bool)
            and int(c["doc_index"]) > 0
            and int(c["doc_index"]) not in ctx.doc_frame_map
        ]
        if doc_frame_fallback_cands:
            fusion_box_warnings.append(
                f"{len(doc_frame_fallback_cands)} fusion candidate(s) belong to a "
                "sub-document with no doc->frame mapping; frameId fell back to "
                "the default frame and its frame offset calibration was skipped"
            )

        return {
            "shortlist": shortlist,
            "box_results": box_results,
            "side_candidates": side_candidates,
            "main_candidates": main_candidates,
            "total_candidates": total_candidates,
            "in_viewport_candidates": in_viewport_candidates,
            "sidebar_cap": sidebar_cap,
            "vp_w": vp_w,
            "vp_h": vp_h,
            "fusion_box_warnings": fusion_box_warnings,
            "subdoc_cands": subdoc_cands,
            "unresolved_cands": unresolved_cands,
            "doc_frame_fallback_cands": doc_frame_fallback_cands,
        }

    def _assemble_fusion_elements(
        self,
        ctx: _ExtractionContext,
        box_data: dict[str, Any],
        *,
        calibration: BrowserViewportCalibration,
        max_candidates: int,
        doc_height: float | None,
        view: str,
        ax_node_count: int,
        skipped_frames: int,
        scroll_containers: list[dict[str, Any]],
    ) -> tuple[list[UIElement], dict[str, Any]]:
        elements: list[UIElement] = []
        seen_backends: set[tuple[Any, ...]] = set()
        sidebar_shown = 0
        sidebar_cap = int(box_data["sidebar_cap"])

        def _append_element(cand: dict[str, Any], vbox: list[float] | None) -> bool:
            nonlocal sidebar_shown
            if vbox is None:
                return False
            vx, vy, vw, vh = vbox
            if vw <= 2.0 or vh <= 2.0 or vx < -2000.0 or vy < -2000.0:
                return False
            b_id = int(cand["backendNodeId"])
            fid = str(cand.get("frameId") or ctx.default_frame_id)
            fusion_key = cand.get("_fusion_key") or (
                str(cand.get("_box_session_id") or ctx.session_id),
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
            fx_local, fy_local = ctx.frame_offsets.get(fid, (0.0, 0.0))
            eff_offset = (ctx.base_offset[0] + fx_local, ctx.base_offset[1] + fy_local)
            bbox_screen, is_offscreen = self.coords.cdp_viewport_to_screen(
                bbox_viewport=vbox,
                frame_offset_css=eff_offset,
                calibration=calibration,
            )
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
            box_session_h = str(cand.get("_box_session_id") or ctx.session_id)
            if (
                float(ctx.base_offset[0]) != 0.0
                or float(ctx.base_offset[1]) != 0.0
                or box_session_h != str(ctx.session_id)
            ):
                coord_prov = "oopif_session"
            elif (
                float(eff_offset[0]) != 0.0
                or float(eff_offset[1]) != 0.0
                or cand.get("_box_source") == "snapshot"
            ):
                coord_prov = "dom_snapshot_local"
            else:
                coord_prov = "live_main_document"
            handle: dict[str, Any] = {
                "backendNodeId": b_id,
                "sessionId": box_session_h,
                "frameId": fid,
                "frameOffsetCss": [round(eff_offset[0], 2), round(eff_offset[1], 2)],
                "coord_provenance": coord_prov,
            }
            real_bid_h = cand.get("real_backend_node_id")
            if (
                isinstance(real_bid_h, int)
                and not isinstance(real_bid_h, bool)
                and real_bid_h > 0
                and real_bid_h != b_id
            ):
                handle["realBackendNodeId"] = int(real_bid_h)
            doc_h = cand.get("doc_index")
            if isinstance(doc_h, int) and not isinstance(doc_h, bool) and doc_h > 0:
                handle["docIndex"] = int(doc_h)
            for hk, hv in (cand.get("extra_handle") or {}).items():
                handle.setdefault(hk, hv)
            if handle.get("hidden_backendNodeId") is not None:
                handle["label_proxy"] = True
                handle["emit_bid"] = int(b_id)
                handle["proxy_backend_node_id"] = (
                    int(real_bid_h)
                    if isinstance(real_bid_h, int)
                    and not isinstance(real_bid_h, bool)
                    and real_bid_h > 0
                    else int(b_id)
                )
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

        box_results = box_data["box_results"]
        main_results = [(c, v) for c, v in box_results if not c.get("sidebar")]
        side_results = [(c, v) for c, v in box_results if c.get("sidebar")]
        reserved_sidebar = min(sidebar_cap, len(side_results))
        main_budget = max(1, max_candidates - reserved_sidebar)

        main_pos = 0
        while main_pos < len(main_results) and len(elements) < main_budget:
            _append_element(*main_results[main_pos])
            main_pos += 1
        for cand, vbox in side_results:
            if sidebar_shown >= sidebar_cap or len(elements) >= max_candidates:
                break
            _append_element(cand, vbox)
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
        vp_w = float(box_data["vp_w"])
        vp_h = float(box_data["vp_h"])
        total_candidates = int(box_data["total_candidates"])
        coverage: dict[str, Any] = {
            "total_candidates": total_candidates,
            "ax_nodes": ax_node_count,
            "in_viewport_candidates": int(box_data["in_viewport_candidates"]),
            "shown": len(elements),
            "truncated": max(0, total_candidates - len(elements)),
            "doc_height": doc_height,
            "scroll_y": float(ctx.scroll_y or 0.0),
            "viewport_w": vp_w if vp_w > 0 else None,
            "viewport_h": vp_h if vp_h > 0 else None,
            "skipped_frames": int(skipped_frames),
            "shortlisted": len(box_data["shortlist"]),
            "sidebar_shown": sidebar_shown,
            "sidebar_cap": sidebar_cap,
            "sidebar_candidates": len(box_data["side_candidates"]),
            "main_candidates": len(box_data["main_candidates"]),
            "scroll_containers": scroll_containers,
            "scroll_height": doc_height,
            "fusion_box_warnings": box_data["fusion_box_warnings"],
            "fusion_multi_doc_candidates": len(box_data["subdoc_cands"]),
            "fusion_unresolved_frame_sessions": len(box_data["unresolved_cands"]),
            "fusion_doc_frame_fallbacks": len(box_data["doc_frame_fallback_cands"]),
        }
        return (elements, coverage)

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
        """Extract clean, prompt-injection-filtered `UIElement`s from a page or OOPIF CDP session."""
        if dom_index is None:
            try:
                snap, style_keys = await self._capture_snapshot(cdp, session_id)
                dom_info = _parse_dom_snapshot_info(snap, style_keys)
                dom_index = PageDomIndex(dom_info)
            except Exception as exc:
                logger.warning("DOMSnapshot skipped on session %s: %s", session_id, exc)
                dom_info = _parse_dom_snapshot_info({})
                dom_index = PageDomIndex(dom_info)
        scroll_containers = dom_index.scroll_containers()

        doc_frame_map: dict[int, str] = {0: str(default_frame_id or "")}
        for doc_idx_key, fid_val in (doc_frame_ids or {}).items():
            try:
                doc_idx_int = int(doc_idx_key)
            except (TypeError, ValueError):
                continue
            if fid_val:
                doc_frame_map[doc_idx_int] = str(fid_val)

        labels_by_for: dict[str, list[int]] = {}
        for lbid, lattrs in dom_index.attrs.items():
            if dom_index.node_tag(lbid) == "LABEL":
                for_val = str(lattrs.get("for") or "")
                if for_val:
                    labels_by_for.setdefault(for_val, []).append(lbid)

        ctx = _ExtractionContext(
            dom_index=dom_index,
            cdp=cdp,
            session_id=session_id,
            default_frame_id=str(default_frame_id or ""),
            frame_offsets=frame_offsets,
            base_offset=base_offset,
            scroll_y=float(scroll_y or 0.0),
            doc_frame_map=doc_frame_map,
            labels_by_for=labels_by_for,
        )
        self._last_candidates_cache_stats = ctx.cache_stats

        ax_nodes, skipped_frames = await self._fetch_session_ax_nodes(
            cdp, session_id, dom_index, frame_tree=frame_tree
        )
        hidden_controls, hidden_control_bids = self._collect_hidden_native_controls(dom_index)
        raw_candidates = self._collect_ax_candidates(ctx, ax_nodes, hidden_control_bids)
        self._bind_hidden_control_proxies(
            ctx, raw_candidates, hidden_controls, hidden_control_bids, len(ax_nodes)
        )
        raw_candidates = self._collect_dom_candidates(
            ctx, raw_candidates, hidden_control_bids, len(ax_nodes)
        )
        box_data = await self._shortlist_and_fetch_boxes(
            ctx, raw_candidates, calibration, max_candidates
        )
        return self._assemble_fusion_elements(
            ctx,
            box_data,
            calibration=calibration,
            max_candidates=max_candidates,
            doc_height=doc_height,
            view=view,
            ax_node_count=len(ax_nodes),
            skipped_frames=skipped_frames,
            scroll_containers=scroll_containers,
        )
