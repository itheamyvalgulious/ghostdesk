"""Pure `DOMSnapshot`-backed page model (`PageDomIndex`) for browser observation.

Authoritative home of the snapshot parser (`_parse_dom_snapshot_info` and
its nested layout/rect helpers), `_aggregate_descendant_text`, the
`PageDomIndex` class shared by markdown rendering, browser observation
and `ui_find`, and the shared role/style/tag constants those consumers
(and `adapter`) rely on. `markdown` depends on this module; this module
depends only on `eval` (sanitizers), never on `markdown` or `adapter`.
"""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urljoin, urlparse

from ghostdesk.sandbox.browser.eval import (
    INVISIBLE_CHARS_RE,
    _escape_untrusted_boundary_markers,
    sanitize_untrusted_text,
)

logger = logging.getLogger(__name__)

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
    "switch": "switch",
    "radio": "radio",
    "menuitem": "menuitem",
    "menuitemcheckbox": "menuitem",
    "menuitemradio": "menuitem",
    "tab": "tab",
    "option": "option",
    "listitem": "listitem",
    "cell": "cell",
    "columnheader": "cell",
    "rowheader": "cell",
    "gridcell": "cell",
    "legend": "text_block",
    "status": "text_block",
    "alert": "text_block",
    "img": "icon_candidate",
    "figure": "group",
    "radiogroup": "group",
    "group": "group",
    "treeitem": "treeitem",
    "slider": "slider",
    "heading": "heading",
    "dialog": "dialog",
    "alertdialog": "dialog",
    "region": "region",
    "StaticText": "text_block",
    "LabelText": "text_block",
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
        "option",
        "radio",
        "switch",
        "treeitem",
        "slider",
    }
)

_DOM_SNAPSHOT_STYLE_KEYS = ("display", "visibility", "opacity", "pointer-events", "cursor")

# Rich computed-style set requested by the Phase-2 reading/interaction paths. The prefix MUST stay
# aligned with `_DOM_SNAPSHOT_STYLE_KEYS` so a legacy 5-style snapshot still parses identically.
BROWSER_RICH_STYLE_KEYS = (
    "display",
    "visibility",
    "opacity",
    "pointer-events",
    "cursor",
    "position",
    "overflow-y",
    "overflow-x",
    "top",
    "left",
    "float",
)

HEADING_TAGS = ("H1", "H2", "H3", "H4", "H5", "H6")
MARKDOWN_BLOCK_TAGS = frozenset(
    {
        *HEADING_TAGS,
        "P",
        "LI",
        "DT",
        "DD",
        "TR",
        "FIELDSET",
        "LEGEND",
        "BLOCKQUOTE",
        "PRE",
        "TABLE",
        "THEAD",
        "TBODY",
        "TFOOT",
        "UL",
        "OL",
        "DL",
        "SECTION",
        "ARTICLE",
        "MAIN",
        "FORM",
        "DIV",
        "FIGURE",
        "FIGCAPTION",
        "HR",
        "BR",
        "ADDRESS",
        "DETAILS",
        "SUMMARY",
        "BODY",
    }
)

_BOILERPLATE_TAGS = frozenset({"NAV", "ASIDE", "FOOTER"})
_BOILERPLATE_ROLES = frozenset(
    {
        "navigation",
        "banner",
        "complementary",
        "contentinfo",
        "menu",
        "menubar",
        "search",
        "toolbar",
        "tablist",
    }
)
_LINK_FARM_CONTAINER_TAGS = frozenset(
    {"DIV", "SECTION", "UL", "OL", "TABLE", "TBODY", "FORM", "FIGURE", "HEADER", "NAV", "ASIDE"}
)
_BLOCK_DISPLAYS = frozenset(
    {
        "block",
        "list-item",
        "table",
        "table-row",
        "table-cell",
        "table-row-group",
        "table-header-group",
        "flex",
        "grid",
        "flow-root",
    }
)
_SCROLL_OVERFLOW_VALUES = frozenset({"auto", "scroll", "overlay"})
_CONTROL_INPUT_TYPES = {
    "radio": "radio",
    "checkbox": "checkbox",
    "range": "slider",
    "submit": "button",
    "button": "button",
    "reset": "button",
    "image": "button",
    "file": "button",
}
# R20 item 3: ARIA widget roles that become form controls even on non-native
# tags (`<div role="radio">`, `<div role="slider">`, ...). Native tags keep
# their native branch below, so a covered element is never emitted twice.
_ARIA_CONTROL_ROLES = frozenset(
    {"radio", "checkbox", "switch", "textbox", "combobox", "slider", "button"}
)
_NATIVE_CONTROL_TAGS = frozenset({"INPUT", "SELECT", "TEXTAREA", "BUTTON"})

def _parse_dom_snapshot_info(
    snap: dict[str, Any],
    style_keys: tuple[str, ...] = _DOM_SNAPSHOT_STYLE_KEYS,
) -> dict[str, Any]:
    """Parse a `DOMSnapshot.captureSnapshot` payload into fused per-node info (pure).

    Returns a dict with keys:
      - ``styles``: ``{bid: {display, visibility, opacity, pointer-events, cursor, ...}}``
        (style string-index arrays are in the requested `computedStyles` order, i.e. the
        ``style_keys`` argument; defaulting to the legacy 5-key set).
      - ``clickable``: ``set[int]`` of backend ids with ``nodes.isClickable``.
      - ``layout``: ``{bid: [x, y, w, h]}`` in *document* coordinates.
      - ``node_name``: ``{bid: str}`` upper-cased (e.g. ``"INPUT"``, ``"#TEXT"``).
      - ``attrs``: ``{bid: {attr_name_lower: value}}``.
      - ``parent``: ``{bid: parent_bid | None}``.
      - ``node_type``: ``{bid: int}`` (3 = text).
      - ``node_value``: ``{bid: str}`` (text content for text nodes, else "").
      - ``children``: ``{bid: [child_bid, ...]}`` in document order, from parentIndex.
      - ``live_value``: ``{bid: str}`` current `inputValue` (property, not content attribute).
      - ``live_checked``: ``{bid: bool}`` current `inputChecked` / `optionSelected` state.
      - ``scroll_rects`` / ``client_rects``: ``{bid: [x, y, w, h]}`` when Chrome reports them.
      - ``warnings``: ``list[str]`` of observable layout-parse problems (length
        mismatches, malformed rect entries). Parse problems are recorded here
        (and logged) instead of silently discarding the whole layout map.
    """
    info: dict[str, Any] = {
        "styles": {},
        "clickable": set(),
        "layout": {},
        "node_name": {},
        "attrs": {},
        "parent": {},
        "node_type": {},
        "node_value": {},
        "children": {},
        "live_value": {},
        "live_checked": {},
        "scroll_rects": {},
        "client_rects": {},
        "has_live_state": False,
        "warnings": [],
        # Multi-document (same-origin iframe) sharding, keyed by *internal* bid:
        # internal == real backendNodeId unless a later document reuses a bid
        # already seen in an earlier document (collision), in which case a
        # synthetic internal id above every real bid is assigned and the real
        # bid is kept in `node_real_bid` so the two nodes never merge.
        "node_doc": {},
        "node_real_bid": {},
        "frame_offset": {},
        "frame_offsets": [],
        "document_root_bids": [],
        "document_root_bid": None,
        "document_same_origin": [],
        "document_urls": [],
    }

    if not isinstance(snap, dict):
        return info
    strings: list[Any] = snap.get("strings") or []
    docs: list[dict[str, Any]] = snap.get("documents") or []

    def _s(idx: Any) -> str:
        if isinstance(idx, str):
            return idx
        if isinstance(idx, int) and 0 <= idx < len(strings):
            val = strings[idx]
            return str(val) if val is not None else ""
        return ""

    def _doc_url(raw: Any) -> str:
        # Real Chrome DOMSnapshot documents carry `documentURL` as a
        # StringIndex into `snap["strings"]` (like nodeName/nodeValue);
        # legacy fixtures carry the literal string. Decode ints (out of
        # range / bool / missing -> "") so origin checks and iframe-host
        # src matching see the real URL, never "0"/"5".
        if isinstance(raw, bool):
            return ""
        return _s(raw)

    styles_map: dict[int, dict[str, str]] = info["styles"]
    clickable: set[int] = info["clickable"]
    layout_map: dict[int, list[float]] = info["layout"]
    node_name_map: dict[int, str] = info["node_name"]
    attrs_map: dict[int, dict[str, str]] = info["attrs"]
    parent_map: dict[int, int | None] = info["parent"]
    node_type_map: dict[int, int] = info["node_type"]
    node_value_map: dict[int, str] = info["node_value"]
    children_map: dict[int, list[int]] = info["children"]
    live_value_map: dict[int, str] = info["live_value"]
    live_checked_map: dict[int, bool] = info["live_checked"]
    scroll_rects_map: dict[int, list[float]] = info["scroll_rects"]
    client_rects_map: dict[int, list[float]] = info["client_rects"]

    parse_warnings: list[str] = info["warnings"]

    def _warn(msg: str) -> None:
        parse_warnings.append(msg)
        logger.warning("DOMSnapshot layout parse: %s", msg)

    def _rect_from_entry(entry: Any) -> tuple[list[float] | None, bool]:
        """Decode one real-Chrome DOMSnapshot rect entry.

        Returns ``(rect, malformed)``: ``(None, False)`` is a legitimate
        absence (Chrome emits ``null`` for layout nodes without e.g. a
        scroll/client rect); ``(None, True)`` is a malformed entry the caller
        counts and reports instead of silently dropping the whole series.
        """
        if entry is None:
            return None, False
        if isinstance(entry, dict):
            try:
                return [
                    float(entry.get("x", 0)),
                    float(entry.get("y", 0)),
                    float(entry.get("width", entry.get("w", 0))),
                    float(entry.get("height", entry.get("h", 0))),
                ], False
            except (TypeError, ValueError):
                return None, True
        if isinstance(entry, (list, tuple)) and len(entry) >= 4:
            try:
                return [float(entry[0]), float(entry[1]), float(entry[2]), float(entry[3])], False
            except (TypeError, ValueError):
                return None, True
        return None, True

    def _parse_layout_series(
        series: Any, layout_bids: list[int | None], field: str
    ) -> dict[int, list[float]]:
        """Map a LayoutTreeSnapshot rect series onto backend ids by *layout* index.

        Real Chrome sends ``bounds`` / ``scrollRects`` / ``clientRects`` as
        ``list[list[float]]`` (one ``[x, y, w, h]`` per layout entry, positionally
        aligned with ``layout.nodeIndex`` — NOT with ``nodes.backendNodeId``).
        ``layout_bids[l_pos]`` is the backend id for layout position ``l_pos``
        (already resolved through ``layout.nodeIndex``), so each entry is hung
        off that integer bid. The legacy flat ``[x, y, w, h] * N`` numeric form
        (old test fixtures) is still accepted as a fallback, but the nested
        real-Chrome form is detected and preferred first.
        """
        out: dict[int, list[float]] = {}
        if series is None:
            return out
        if not isinstance(series, list):
            _warn(f"{field}: expected list, got {type(series).__name__}")
            return out
        if not series:
            return out
        n = len(layout_bids)
        first = series[0]
        if isinstance(first, (list, tuple, dict)) or first is None:
            # Real-Chrome nested form (preferred).
            if len(series) != n:
                _warn(
                    f"{field}: nested series length {len(series)} != layout entries {n}; "
                    "mapping the common prefix positionally"
                )
            malformed = 0
            for pos, bid in enumerate(layout_bids[: len(series)]):
                if bid is None or bid <= 0:
                    continue
                rect, bad = _rect_from_entry(series[pos])
                if bad:
                    malformed += 1
                    continue
                if rect is not None:
                    out[bid] = rect
            if malformed:
                _warn(f"{field}: {malformed} malformed rect entries skipped")
            return out
        # Legacy flat numeric form: `[x, y, w, h] * N` aligned to layout entries.
        if not n:
            _warn(f"{field}: flat series present but no layout entries to align to")
            return out
        if len(series) == 4 * n:
            base = 0
        elif len(series) == 4 * (n + 1):
            # Older builds prepend the document placeholder entry.
            base = 4
        else:
            _warn(f"{field}: flat series length {len(series)} != 4 * layout entries {n}; series skipped")
            return out
        malformed = 0
        for pos, bid in enumerate(layout_bids):
            if bid is None or bid <= 0:
                continue
            off = base + 4 * pos
            try:
                out[bid] = [
                    float(series[off]),
                    float(series[off + 1]),
                    float(series[off + 2]),
                    float(series[off + 3]),
                ]
            except (TypeError, ValueError, IndexError):
                malformed += 1
        if malformed:
            _warn(f"{field}: {malformed} malformed flat rect entries skipped")
        return out

    node_doc_map: dict[int, int] = info["node_doc"]
    node_real_bid_map: dict[int, int] = info["node_real_bid"]
    document_root_bids: list[int] = info["document_root_bids"]
    _max_real_bid = 0
    for _doc in docs:
        if not isinstance(_doc, dict):
            continue
        for _raw in ((_doc.get("nodes") or {}).get("backendNodeId") or []):
            try:
                _max_real_bid = max(_max_real_bid, int(_raw or 0))
            except (TypeError, ValueError):
                continue
    _next_synthetic_bid = _max_real_bid + 1
    _seen_real_bids: set[int] = set()
    _doc_internals: list[list[int]] = []
    _main_doc_url = _doc_url((docs[0] or {}).get("documentURL")) if docs and isinstance(docs[0], dict) else ""

    def _same_origin_as_main(doc_url: str) -> bool:
        if not doc_url or not _main_doc_url:
            return True
        try:
            a = urlparse(doc_url)
            b = urlparse(_main_doc_url)
            return (a.scheme, a.netloc) == (b.scheme, b.netloc)
        except Exception:
            return True

    for doc_index, doc in enumerate(docs):
        if not isinstance(doc, dict):
            _doc_internals.append([])
            info["document_same_origin"].append(True)
            info["document_urls"].append("")
            continue
        _decoded_url = _doc_url(doc.get("documentURL"))
        info["document_urls"].append(_decoded_url)
        info["document_same_origin"].append(_same_origin_as_main(_decoded_url))
        nodes = doc.get("nodes") or {}
        layout = doc.get("layout") or {}
        backend_ids: list[Any] = nodes.get("backendNodeId") or []
        node_types: list[Any] = nodes.get("nodeType") or []
        node_names: list[Any] = nodes.get("nodeName") or []
        node_values: list[Any] = nodes.get("nodeValue") or []
        parent_idxs: list[Any] = nodes.get("parentIndex") or []
        raw_attrs: list[Any] = nodes.get("attributes") or []
        # `isClickable` is `RareBooleanData {index:[...]}` in DOMSnapshot, not a per-node bool list.
        raw_clickable = nodes.get("isClickable")
        if isinstance(raw_clickable, dict):
            _clickable_idxs = {
                int(i) for i in (raw_clickable.get("index") or []) if isinstance(i, int)
            }
            is_clickable: list[Any] = [i in _clickable_idxs for i in range(len(backend_ids))]
        elif isinstance(raw_clickable, list):
            is_clickable = raw_clickable
        else:
            is_clickable = []

        # First pass: register every node so parent/children links resolve.
        # `bids` holds *internal* ids: the real backendNodeId, unless that id
        # was already claimed by an earlier document/node (cross-document
        # collision), in which case a synthetic id keeps (doc, bid) sharded
        # instead of silently merging two different nodes into one flat entry.
        bids: list[int | None] = []
        for idx, raw_bid in enumerate(backend_ids):
            try:
                real_bid = int(raw_bid) if raw_bid is not None else None
            except (TypeError, ValueError):
                real_bid = None
            bid: int | None = None
            if real_bid is not None and real_bid > 0:
                if real_bid in _seen_real_bids:
                    bid = _next_synthetic_bid
                    _next_synthetic_bid += 1
                else:
                    bid = real_bid
                    _seen_real_bids.add(real_bid)
            bids.append(bid)
            if bid is None or bid <= 0 or real_bid is None:
                continue
            node_doc_map[bid] = doc_index
            node_real_bid_map[bid] = real_bid
            if idx < len(node_types):
                try:
                    node_type_map[bid] = int(node_types[idx])
                except (TypeError, ValueError):
                    pass
            if idx < len(node_names):
                node_name_map[bid] = _s(node_names[idx]).upper()
            if idx < len(node_values):
                node_value_map[bid] = _s(node_values[idx])
            # attributes: flat string-index pairs [name0, value0, name1, value1, ...]
            flat = raw_attrs[idx] if idx < len(raw_attrs) else []
            node_attrs: dict[str, str] = {}
            if isinstance(flat, list):
                for j in range(0, len(flat) - 1, 2):
                    a_name = _s(flat[j]).lower().strip()
                    if a_name:
                        node_attrs[a_name] = _s(flat[j + 1])
            elif isinstance(flat, dict):
                for k, v in flat.items():
                    node_attrs[str(k).lower()] = str(v)
            attrs_map[bid] = node_attrs
            if idx < len(is_clickable) and is_clickable[idx]:
                clickable.add(bid)
            children_map.setdefault(bid, [])

        _doc_internals.append([b for b in bids if b is not None and b > 0])
        _first_internal = next((b for b in bids if b is not None and b > 0), None)
        if _first_internal is not None:
            document_root_bids.append(int(node_real_bid_map.get(_first_internal, _first_internal)))
        else:
            document_root_bids.append(0)

        # Live form state (`RareStringData` / `RareBooleanData`) — property values, not attributes.
        raw_input_value = nodes.get("inputValue")
        if isinstance(raw_input_value, dict):
            val_idxs = raw_input_value.get("value") or []
            for pos, n_idx in enumerate(raw_input_value.get("index") or []):
                if not isinstance(n_idx, int) or not (0 <= n_idx < len(bids)):
                    continue
                bid = bids[n_idx]
                if bid is None or bid <= 0:
                    continue
                if pos < len(val_idxs):
                    live_value_map[bid] = _s(val_idxs[pos])
        for key in ("inputChecked", "optionSelected"):
            raw_flag = nodes.get(key)
            if not isinstance(raw_flag, dict):
                continue
            for n_idx in raw_flag.get("index") or []:
                if not isinstance(n_idx, int) or not (0 <= n_idx < len(bids)):
                    continue
                bid = bids[n_idx]
                if bid is None or bid <= 0:
                    continue
                live_checked_map[bid] = True

        for idx, bid in enumerate(bids):
            if bid is None or bid <= 0:
                continue
            parent_bid: int | None = None
            if idx < len(parent_idxs):
                p_idx = parent_idxs[idx]
                if isinstance(p_idx, int) and 0 <= p_idx < len(bids):
                    parent_bid = bids[p_idx]
            parent_map[bid] = parent_bid
            if parent_bid is not None and parent_bid > 0:
                children_map.setdefault(parent_bid, []).append(bid)

        layout_node_idxs: list[Any] = layout.get("nodeIndex") or []
        layout_styles: list[Any] = layout.get("styles") or []
        # Layout position -> backendNodeId (via layout.nodeIndex into nodes[]).
        # bounds/scrollRects/clientRects are all aligned to *layout* positions,
        # never directly to nodes/backend ids.
        layout_bids: list[int | None] = []
        for n_idx in layout_node_idxs:
            bid_at_pos: int | None = None
            if isinstance(n_idx, int) and 0 <= n_idx < len(bids):
                candidate = bids[n_idx]
                if candidate is not None and candidate > 0:
                    bid_at_pos = candidate
            layout_bids.append(bid_at_pos)
        layout_map.update(_parse_layout_series(layout.get("bounds"), layout_bids, "layout.bounds"))
        for l_pos, bid in enumerate(layout_bids):
            if bid is None:
                continue
            s_arr = layout_styles[l_pos] if l_pos < len(layout_styles) else []
            parsed: dict[str, str] = {}
            if isinstance(s_arr, list):
                for k_i, k_name in enumerate(style_keys):
                    if k_i < len(s_arr):
                        parsed[k_name] = _s(s_arr[k_i]).lower().strip()
            styles_map[bid] = parsed

        scroll_rects_map.update(
            _parse_layout_series(layout.get("scrollRects"), layout_bids, "layout.scrollRects")
        )
        client_rects_map.update(
            _parse_layout_series(layout.get("clientRects"), layout_bids, "layout.clientRects")
        )
        if "inputChecked" in nodes or "inputValue" in nodes or "optionSelected" in nodes:
            info["has_live_state"] = True

    # --- Frame offsets: synthesize each sub-document's coordinates into the
    # main document's coordinate space. `frame_offset[bid]` is the cumulative
    # translation from that node's *local* document coords to main-doc coords:
    #   main = host_iframe_origin_in_main + (local - own_document_scroll)
    # where the host origin composes through any ancestor frames. Layout
    # rects themselves stay local (fusion's getBoxModel path is unaffected);
    # `PageDomIndex.doc_rect` applies this offset.
    frame_offset_map: dict[int, list[float]] = info["frame_offset"]
    frame_offsets: list[list[float]] = info["frame_offsets"]
    _iframe_hosts = [
        b for b in node_name_map if str(node_name_map.get(b) or "").upper() in ("IFRAME", "FRAME")
    ]
    _used_hosts: set[int] = set()
    for _doc_idx, _internals in enumerate(_doc_internals):
        _offset = [0.0, 0.0]
        if _doc_idx > 0:
            _sub_doc_url = _doc_url((docs[_doc_idx] or {}).get("documentURL")) if _doc_idx < len(docs) and isinstance(docs[_doc_idx], dict) else ""
            _candidates = [
                h
                for h in _iframe_hosts
                if h not in _used_hosts and int(node_doc_map.get(h, 0)) < _doc_idx
            ]
            _host: int | None = None
            if _sub_doc_url and _candidates:
                # R23 item 7: host `src` attributes are frequently relative
                # ("/quiz", "frame.html") while the sub-document URL is the
                # resolved absolute URL, so exact string equality misses and
                # the by-order fallback below misattributes the frame offset
                # to the first iframe. Normalize with urljoin against the
                # host node's own document URL (the main document for a
                # top-level iframe; the containing sub-document for a nested
                # one) and compare absolute URLs. Absolute `src` values pass
                # through urljoin unchanged, and a cross-origin sub-document
                # URL can never equal a same-origin joined src, so the
                # same-origin gate above is unaffected. If normalization
                # still matches nothing (or several hosts), the existing
                # by-order fallback (`_candidates[0]`) is kept as-is.
                def _host_src_matches_subdoc(_h: int) -> bool:
                    _src = str((attrs_map.get(_h) or {}).get("src") or "")
                    if not _src:
                        return False
                    if _src == _sub_doc_url:
                        return True
                    _host_doc = int(node_doc_map.get(_h, 0))
                    _host_doc_urls = info.get("document_urls") or []
                    _base_url = (
                        str(_host_doc_urls[_host_doc])
                        if 0 <= _host_doc < len(_host_doc_urls)
                        else ""
                    ) or _main_doc_url
                    try:
                        return urljoin(_base_url, _src) == _sub_doc_url
                    except Exception:
                        return False

                _host = next((h for h in _candidates if _host_src_matches_subdoc(h)), None)
            if _host is None and _candidates:
                _host = _candidates[0]
            if _host is not None:
                _used_hosts.add(_host)
                _hrect = layout_map.get(_host)
                _hoff = frame_offset_map.get(_host) or [0.0, 0.0]
                _ox = float(_hoff[0]) + float(_hrect[0]) if _hrect else float(_hoff[0])
                _oy = float(_hoff[1]) + float(_hrect[1]) if _hrect else float(_hoff[1])
                _scroll_x = 0.0
                _scroll_y = 0.0
                _scroll_found = False
                for _want in ("HTML", "BODY"):
                    _found = False
                    for _internal in _internals:
                        if node_name_map.get(_internal) == _want and _internal in scroll_rects_map:
                            _sr = scroll_rects_map[_internal]
                            if len(_sr) >= 2:
                                _scroll_x = float(_sr[0])
                                _scroll_y = float(_sr[1])
                            _found = True
                            _scroll_found = True
                            break
                    if _found:
                        break
                if not _scroll_found:
                    _warn(
                        f"document {_doc_idx} has no scrollRect for its HTML/BODY; "
                        "sub-document scroll treated as 0 in frame offset"
                    )
                _offset = [_ox - _scroll_x, _oy - _scroll_y]
            else:
                _warn(f"document {_doc_idx} has no matching iframe host element; frame offset (0, 0)")
        frame_offsets.append(list(_offset))
        for _internal in _internals:
            frame_offset_map[_internal] = list(_offset)
    info["document_root_bid"] = int(document_root_bids[0]) if document_root_bids else None
    return info


def _aggregate_descendant_text(
    children_by_id: dict[Any, Any],
    text_by_id: dict[Any, Any],
    node_id: Any,
    max_depth: int = 3,
    max_len: int = 140,
) -> str:
    """Collect sanitized descendant text under ``node_id`` (pre-order, pure).

    ``children_by_id`` maps a node id to its ordered child ids;
    ``text_by_id`` maps a node id to its (AX name / DOM text-node) text.
    Only *descendants* contribute (the node's own text is excluded).
    Depth is measured in edges from ``node_id`` (1 = direct children).
    """
    if not children_by_id or not text_by_id or node_id is None:
        return ""

    def _children(nid: Any) -> list[Any]:
        kids = children_by_id.get(nid)
        if kids is None and not isinstance(nid, type(None)):
            # Tolerate int/str id mismatches between AX (str) and DOM (int) maps.
            alt = str(nid) if isinstance(nid, int) else None
            if alt is not None:
                kids = children_by_id.get(alt)
        if isinstance(kids, (list, tuple)):
            return list(kids)
        return []

    def _text(nid: Any) -> str:
        txt = text_by_id.get(nid)
        if txt is None and isinstance(nid, int):
            txt = text_by_id.get(str(nid))
        if txt is None and isinstance(nid, str) and nid.isdigit():
            txt = text_by_id.get(int(nid))
        return sanitize_untrusted_text(str(txt), max_len) if txt else ""

    parts: list[str] = []
    visited: set[Any] = {node_id}
    stack: list[tuple[Any, int]] = [(c, 1) for c in reversed(_children(node_id))]
    while stack:
        nid, depth = stack.pop()
        if nid in visited:
            continue
        visited.add(nid)
        txt = _text(nid)
        if txt:
            parts.append(txt)
        if depth < max_depth:
            for c in reversed(_children(nid)):
                if c not in visited:
                    stack.append((c, depth + 1))
        if sum(len(p) + 1 for p in parts) >= max_len:
            break
    return sanitize_untrusted_text(" ".join(parts), max_len)


class PageDomIndex:
    """Pure `DOMSnapshot`-backed page model shared by `observe(markdown)`, `observe(browser)` & `ui_find`.

    Strictly zero-JS: everything here is derived from DOMSnapshot node tree, computed styles,
    layout bounds, live input state (`inputValue` / `inputChecked`), attributes and text nodes.
    """

    # R23 item 5: cap on full-traversal (`limit=None`) descendants memo
    # entries per index (one snapshot lifetime). Without a cap, a large DOM
    # queried from many ancestors caches one overlapping subtree tuple per
    # ancestor — O(N x depth) retained ints. At the cap the bid is simply
    # not cached (no eviction: the first entries keep their slots for this
    # snapshot's lifetime) and `descendants()` recomputes on demand, so
    # results are identical either way, only repeated walks differ.
    _DESCENDANTS_CACHE_MAX_ENTRIES = 256
    # Per-entry size guard: a single huge subtree tuple is also not memoized
    # (the caller still receives the full list; it is just not retained).
    _DESCENDANTS_CACHE_MAX_ENTRY_NODES = 4096

    def __init__(self, info: dict[str, Any]) -> None:
        self.info = info or {}
        self.styles: dict[int, dict[str, str]] = self.info.get("styles") or {}
        self.layout: dict[int, list[float]] = self.info.get("layout") or {}
        # Node names are canonicalized to upper-case here so every tag
        # comparison (`#TEXT`, `#DOCUMENT`, `H1`, ...) is case-insensitive by
        # construction regardless of the producer's casing.
        self.name: dict[int, str] = {
            int(bid): str(tag).upper()
            for bid, tag in (self.info.get("node_name") or {}).items()
        }
        # Multi-document sharding: internal bid -> doc index / real bid, and
        # the cumulative local->main-document translation per node.
        self.node_doc: dict[int, int] = {
            int(k): int(v) for k, v in (self.info.get("node_doc") or {}).items()
        }
        self.node_real_bid: dict[int, int] = {
            int(k): int(v) for k, v in (self.info.get("node_real_bid") or {}).items()
        }
        self.real_to_internals: dict[int, list[int]] = {}
        for _internal_bid, _real_bid in self.node_real_bid.items():
            self.real_to_internals.setdefault(_real_bid, []).append(_internal_bid)
        self.frame_offset: dict[int, list[float]] = self.info.get("frame_offset") or {}
        self.document_root_bids: list[int] = list(self.info.get("document_root_bids") or [])
        _root_bid = self.info.get("document_root_bid")
        self.document_root_bid: int | None = int(_root_bid) if _root_bid else None
        self.document_same_origin: list[bool] = list(self.info.get("document_same_origin") or [])
        self.document_urls: list[str] = list(self.info.get("document_urls") or [])
        self.attrs: dict[int, dict[str, str]] = self.info.get("attrs") or {}
        self.parent: dict[int, int | None] = self.info.get("parent") or {}
        self.node_type: dict[int, int] = self.info.get("node_type") or {}
        self.node_value: dict[int, str] = self.info.get("node_value") or {}
        self.children: dict[int, list[int]] = self.info.get("children") or {}
        self.live_value: dict[int, str] = self.info.get("live_value") or {}
        self.live_checked: dict[int, bool] = self.info.get("live_checked") or {}
        self.scroll_rects: dict[int, list[float]] = self.info.get("scroll_rects") or {}
        self.client_rects: dict[int, list[float]] = self.info.get("client_rects") or {}
        self.has_live_state = bool(self.info.get("has_live_state"))
        self.parse_warnings: list[str] = list(self.info.get("warnings") or [])
        self.order: dict[int, int] = {bid: i for i, bid in enumerate(self.name.keys())}
        self.ids: dict[str, int] = {}
        for bid, attrs in self.attrs.items():
            node_id = str(attrs.get("id") or "")
            if node_id:
                self.ids.setdefault(node_id, bid)
        self._text_cache: dict[tuple[int, int, int], str] = {}
        self._own_text_cache: dict[tuple[int, int], str] = {}
        self._aggregate_len_cache: dict[tuple[int, int, int], int] = {}
        self._label_cache: dict[int, str] = {}
        self._group_cache: dict[int, str] = {}
        # Per-ancestor group-stem pieces cache (shared by every radio/checkbox
        # inside the same ancestor), plus tree-walk memoization. All caches are
        # instance-local to this snapshot's index: a new snapshot builds a new
        # PageDomIndex, so there is no cross-document reuse/staleness.
        self._group_anchor_cache: dict[int, str] = {}
        self._ancestors_cache: dict[tuple[int, int], tuple[int, ...]] = {}
        self._descendants_cache: dict[int, tuple[int, ...]] = {}
        # Probe counters: incremented only on an actual tree walk (cache miss),
        # so repeated calls on a warm cache do not grow them.
        self.ancestors_compute_count = 0
        self.descendants_compute_count = 0
        self._labels_by_for: dict[str, int] | None = None
        self._boilerplate: set[int] | None = None
        self._sidebar: set[int] | None = None
        self._controls_cache: dict[int, dict[str, Any]] | None = None
        self._scroll_cache: list[dict[str, Any]] | None = None
        # R19 item 4: `Page.getFrameTree` result for *this* snapshot capture
        # (None = not fetched yet). The frame-offsets path
        # (`_frame_maps_for_session`) and the fusion candidate path
        # (`_extract_session_candidates`) share this single fetch; a new
        # capture builds a new PageDomIndex, so the cache never leaks
        # across captures.
        self._frame_tree_cache: dict[str, Any] | None = None
        self._frame_tree_fetch_error: Exception | None = None
        self._hidden = self._compute_hidden()
        self._stats = self._compute_stats()
        self._heading_before = self._compute_heading_before()

    # -- basic tree helpers -------------------------------------------------

    def resolve_candidate_identity(self, bid_value: int) -> tuple[int | None, int]:
        """Map an internal or real backend id onto `(doc_index, real_backend_id)`.

        Ambiguous real ids shared across multiple snapshot documents return
        `doc_index=None` so callers disambiguate by frame/session instead of
        silently picking the first document.
        """
        bid_int = int(bid_value)
        if bid_int in self.node_real_bid:
            return (int(self.node_doc.get(bid_int, 0)), int(self.node_real_bid[bid_int]))
        internals_for_real = self.real_to_internals.get(bid_int) or []
        if len(internals_for_real) == 1:
            return (int(self.node_doc.get(internals_for_real[0], 0)), bid_int)
        if len(internals_for_real) >= 2:
            return (None, bid_int)
        return (0, bid_int)

    def bid_composite_keys(
        self,
        internal_bids: Any,
        sess: str,
        spec: dict[str, Any] | None = None,
    ) -> set[tuple[str, int]]:
        """Return `(session_id, backend_id)` composite keys across internal and real ids."""
        keys: set[tuple[str, int]] = set()
        for _b in internal_bids or ():
            try:
                _bi = int(_b)
            except (TypeError, ValueError):
                continue
            if _bi <= 0:
                continue
            keys.add((sess, _bi))
            keys.add((sess, int(self.node_real_bid.get(_bi, _bi))))
        if spec:
            for _field in ("real_backend_node_id", "emit_real_backend_node_id"):
                _v = spec.get(_field)
                if _v:
                    try:
                        keys.add((sess, int(_v)))
                    except (TypeError, ValueError):
                        pass
        return keys

    def node_tag(self, bid: int) -> str:
        return self.name.get(bid, "")

    def children_of(self, bid: int) -> list[int]:
        return self.children.get(bid) or []

    def ancestors(self, bid: int, limit: int = 12) -> list[int]:
        key = (int(bid), int(limit))
        cached = self._ancestors_cache.get(key)
        if cached is not None:
            return list(cached)
        self.ancestors_compute_count += 1
        out: list[int] = []
        seen: set[int] = set()
        cur = self.parent.get(bid)
        while cur is not None and cur not in seen and len(out) < limit:
            seen.add(cur)
            out.append(cur)
            cur = self.parent.get(cur)
        self._ancestors_cache[key] = tuple(out)
        return out

    def descendants(self, bid: int, limit: int | None = None) -> list[int]:
        # R20 item 4: a limited call must not populate the full-subtree cache.
        # Only a complete (unlimited) traversal backfills `_descendants_cache`;
        # a finite `limit` walks at most `limit` nodes (DFS order, so the
        # result is exactly the first `limit` entries of the full list) and
        # stops there, avoiding the O(N) full walk + O(depth) cached tuples a
        # large DOM would otherwise pay per distinct ancestor. Callers that
        # hit an already-cached full list still get the prefix for free.
        if limit is not None and limit <= 0:
            return []
        cached = self._descendants_cache.get(int(bid))
        if cached is not None:
            return list(cached[: int(limit)]) if limit is not None else list(cached)
        self.descendants_compute_count += 1
        out: list[int] = []
        seen: set[int] = {bid}
        stack: list[int] = list(reversed(self.children_of(bid)))
        while stack and (limit is None or len(out) < limit):
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            out.append(cur)
            for child in reversed(self.children_of(cur)):
                if child not in seen:
                    stack.append(child)
        if limit is None:
            # Complete traversal (stack exhausted): safe to memoize in full,
            # subject to the R23 item 5 caps (entry count + per-entry size).
            # Over-cap results are returned uncached and recomputed per call.
            if (
                len(out) <= self._DESCENDANTS_CACHE_MAX_ENTRY_NODES
                and len(self._descendants_cache) < self._DESCENDANTS_CACHE_MAX_ENTRIES
            ):
                self._descendants_cache[int(bid)] = tuple(out)
        return out

    def own_text(self, bid: int, max_len: int = 4000) -> str:
        key = (int(bid), int(max_len))
        cached = self._own_text_cache.get(key)
        if cached is not None:
            return cached
        parts: list[str] = []
        total = 0
        for child in self.children_of(bid):
            if self.node_type.get(child) == 3 or str(self.name.get(child) or "").upper() == "#TEXT":
                raw = self.node_value.get(child, "")
                if raw:
                    parts.append(raw)
                    total += len(raw)
                    if total >= max_len:
                        break
        text = sanitize_untrusted_text(" ".join(parts), max_len)
        self._own_text_cache[key] = text
        return text

    def raw_text(self, bid: int, max_len: int = 8000) -> str:
        """Text content preserving newlines (used for `<pre>`)."""
        chunks: list[str] = []
        total = 0
        for nid in [bid, *self.descendants(bid, limit=8000)]:
            if self.node_type.get(nid) != 3 and str(self.name.get(nid) or "").upper() != "#TEXT":
                continue
            if self.is_hidden(nid):
                continue
            val = self.node_value.get(nid, "")
            if not val:
                continue
            chunks.append(val)
            total += len(val)
            if total >= max_len:
                break
        text = INVISIBLE_CHARS_RE.sub("", "".join(chunks))
        # <pre> raw text feeds markdown verbatim: forged boundary markers must
        # never survive (same escape as `sanitize_untrusted_text`, but without
        # its whitespace collapse so `<pre>` layout is preserved).
        text = _escape_untrusted_boundary_markers(text)
        return text[:max_len]

    def aggregate_text(self, bid: int, max_depth: int = 8, max_len: int = 4000) -> str:
        key = (bid, max_depth, max_len)
        cached = self._text_cache.get(key)
        if cached is not None:
            return cached
        parts: list[str] = []
        total = 0
        seen: set[int] = set()
        stack: list[tuple[int, int]] = [(bid, 0)]
        while stack:
            cur, depth = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            if self.is_hidden(cur):
                continue
            if self.node_type.get(cur) == 3 or str(self.name.get(cur) or "").upper() == "#TEXT":
                val = self.node_value.get(cur, "")
                if val:
                    parts.append(val)
                    total += len(val)
            elif depth < max_depth:
                for child in reversed(self.children_of(cur)):
                    stack.append((child, depth + 1))
            if total >= max_len:
                break
        text = sanitize_untrusted_text(" ".join(parts), max_len)
        self._text_cache[key] = text
        return text

    def aggregate_text_len(self, bid: int, max_depth: int = 8, max_len: int = 4000) -> int:
        """Cached `len(aggregate_text(...))` (same key口径 as the text cache)."""
        key = (int(bid), int(max_depth), int(max_len))
        cached = self._aggregate_len_cache.get(key)
        if cached is not None:
            return cached
        length = len(self.aggregate_text(bid, max_depth=max_depth, max_len=max_len))
        self._aggregate_len_cache[key] = length
        return length

    def doc_rect(self, bid: int) -> list[float] | None:
        """Document rect synthesized into *main*-document coordinates.

        The stored layout rect is in the node's own document; for nodes in a
        sub-document (same-origin iframe) the cumulative `frame_offset`
        (host iframe origin composed through ancestor frames, minus the
        sub-document's own scroll) is applied so callers comparing against
        main-document scroll/viewport stay correct.
        """
        cur: int | None = bid
        seen: set[int] = set()
        while cur is not None and cur not in seen:
            seen.add(cur)
            rect = self.layout.get(cur)
            if rect and rect[2] > 0 and rect[3] > 0:
                off = self.frame_offset.get(cur) or [0.0, 0.0]
                if off and (off[0] or off[1]):
                    return [
                        float(rect[0]) + float(off[0]),
                        float(rect[1]) + float(off[1]),
                        float(rect[2]),
                        float(rect[3]),
                    ]
                return list(rect)
            cur = self.parent.get(cur)
        return None

    def visible_rect(self, bid: int) -> bool:
        rect = self.layout.get(bid)
        return bool(rect and rect[2] > 2 and rect[3] > 2 and not self.is_hidden(bid))

    def is_blockish(self, bid: int) -> bool:
        tag = self.node_tag(bid)
        if tag in MARKDOWN_BLOCK_TAGS and tag not in ("BR",):
            return True
        return str((self.styles.get(bid) or {}).get("display") or "") in _BLOCK_DISPLAYS

    def style(self, bid: int, key: str) -> str:
        return str((self.styles.get(bid) or {}).get(key) or "")

    def tag_of_input(self, bid: int) -> str:
        attrs = self.attrs.get(bid) or {}
        return str(attrs.get("type") or "text").lower()

    def _aria_control_role(self, bid: int) -> str:
        """ARIA control role for a non-native element, else "" (R20 item 3)."""
        if self.node_tag(bid) in _NATIVE_CONTROL_TAGS:
            return ""
        raw = str((self.attrs.get(bid) or {}).get("role") or "").strip().lower()
        if not raw:
            return ""
        token = raw.split()[0]
        return token if token in _ARIA_CONTROL_ROLES else ""

    # -- hidden / text statistics ------------------------------------------

    def _compute_hidden(self) -> dict[int, bool]:
        hidden: dict[int, bool] = {}
        for bid in sorted(self.name.keys(), key=lambda b: self.order.get(b, 0)):
            styles = self.styles.get(bid) or {}
            own = False
            if styles.get("display") == "none":
                own = True
            elif styles.get("visibility") in ("hidden", "collapse"):
                own = True
            else:
                op = styles.get("opacity", "")
                if op:
                    try:
                        if float(op) < 0.05:
                            own = True
                    except ValueError:
                        pass
            if not own and str((self.attrs.get(bid) or {}).get("aria-hidden") or "").lower() == "true":
                own = True
            if not own:
                parent = self.parent.get(bid)
                if parent is not None:
                    own = hidden.get(parent, False)
            hidden[bid] = own
        return hidden

    def is_hidden(self, bid: int) -> bool:
        return bool(self._hidden.get(bid))

    def _compute_stats(self) -> dict[int, dict[str, int]]:
        """Bottom-up `text_len / links / link_text / controls` stats (DOMSnapshot parent-first order)."""
        stats: dict[int, dict[str, int]] = {}
        for bid in sorted(self.name.keys(), key=lambda b: self.order.get(b, 0), reverse=True):
            tag = self.node_tag(bid)
            is_text_node = self.node_type.get(bid) == 3 or tag.upper() == "#TEXT"
            hidden = self.is_hidden(bid)
            text_len = 0 if hidden else len(self.node_value.get(bid, "") if is_text_node else "")
            links = 0
            link_text = 0
            controls = 0
            for child in self.children_of(bid):
                st = stats.get(child)
                if not st:
                    continue
                text_len += st["text_len"]
                links += st["links"]
                link_text += st["link_text"]
                controls += st["controls"]
            if not hidden and tag == "A":
                links += 1
                link_text += text_len
            if tag in ("INPUT", "SELECT", "TEXTAREA", "BUTTON") or self._aria_control_role(bid):
                controls += 1
            if tag in ("SCRIPT", "STYLE", "TEMPLATE", "NOSCRIPT"):
                text_len = 0
            stats[bid] = {
                "text_len": text_len,
                "links": links,
                "link_text": link_text,
                "controls": controls,
            }
        return stats

    def stats(self, bid: int) -> dict[str, int]:
        return self._stats.get(bid) or {"text_len": 0, "links": 0, "link_text": 0, "controls": 0}

    def text_len(self, bid: int) -> int:
        return self.stats(bid)["text_len"]

    def _compute_heading_before(self) -> dict[int, str]:
        """Map DOM order index -> nearest *preceding* visible heading text (section context)."""
        out: dict[int, str] = {}
        current = ""
        for bid in sorted(self.name.keys(), key=lambda b: self.order.get(b, 0)):
            out[self.order.get(bid, 0)] = current
            role = str((self.attrs.get(bid) or {}).get("role") or "").lower()
            is_section = self.node_tag(bid) in HEADING_TAGS or role in ("dialog", "alertdialog")
            if is_section and not self.is_hidden(bid) and self.visible_rect(bid):
                text = self.aggregate_text(bid, max_depth=3, max_len=160)
                if text:
                    current = text
        return out

    def heading_before(self, bid: int) -> str:
        return self._heading_before.get(self.order.get(bid, 0), "")

    # -- labels / grouping --------------------------------------------------

    def _label_for_map(self) -> dict[str, int]:
        if self._labels_by_for is None:
            mapping: dict[str, int] = {}
            for bid, attrs in self.attrs.items():
                if self.node_tag(bid) != "LABEL":
                    continue
                target = str(attrs.get("for") or "")
                if target and not self.is_hidden(bid):
                    mapping.setdefault(target, bid)
            self._labels_by_for = mapping
        return self._labels_by_for

    def label_text_for(self, bid: int) -> str:
        cached = self._label_cache.get(bid)
        if cached is not None:
            return cached
        attrs = self.attrs.get(bid) or {}
        text = ""
        label_bid = self._label_for_map().get(str(attrs.get("id") or ""))
        if label_bid is not None:
            text = self.aggregate_text(label_bid, max_depth=5, max_len=200)
        if not text:
            for anc in self.ancestors(bid, limit=10):
                if self.node_tag(anc) == "LABEL":
                    # Label text excluding the control's own (empty) subtree.
                    text = self.aggregate_text(anc, max_depth=5, max_len=200)
                    if text:
                        break
        if not text:
            labelledby = str(attrs.get("aria-labelledby") or "").strip()
            for ref_id in labelledby.split():
                ref_bid = self.ids.get(ref_id)
                if ref_bid is not None:
                    piece = self.aggregate_text(ref_bid, max_depth=4, max_len=160)
                    if piece:
                        text = f"{text} {piece}".strip()
        if not text:
            text = sanitize_untrusted_text(attrs.get("aria-label"), 160)
        self._label_cache[bid] = text
        return text

    def _group_pieces_for_ancestor(self, anc: int) -> str:
        """Group stem for one ancestor anchor (cached; shared by all its controls)."""
        cached = self._group_anchor_cache.get(anc)
        if cached is not None:
            return cached
        pieces: list[str] = []
        for desc in self.descendants(anc, limit=4000):
            if self.is_hidden(desc):
                continue
            dt = self.node_tag(desc)
            if dt not in (*HEADING_TAGS, "P", "DIV", "SPAN", "LEGEND", "LABEL", "TD"):
                continue
            if self.stats(desc)["controls"] > 0:
                continue
            if self.node_tag(desc) == "DIV" and any(
                self.is_blockish(c) for c in self.children_of(desc)
            ):
                continue
            text = self.own_text(desc, max_len=160) or self.aggregate_text(
                desc, max_depth=4, max_len=160
            )
            if len(text) < 2:
                continue
            pieces.append(text)
            if len(pieces) >= 2 or sum(len(p) for p in pieces) >= 90:
                break
        result = sanitize_untrusted_text(" ".join(pieces), 140) if pieces else ""
        self._group_anchor_cache[anc] = result
        return result

    def control_group_name(self, bid: int) -> str:
        """Nearest question stem / group label for a radio/checkbox (generic heuristic)."""
        cached = self._group_cache.get(bid)
        if cached is not None:
            return cached
        tag = self.node_tag(bid)
        result = ""
        _is_checkable = (
            tag == "INPUT" and self.tag_of_input(bid) in ("radio", "checkbox")
        ) or self._aria_control_role(bid) in ("radio", "checkbox", "switch")
        if _is_checkable:
            for anc in self.ancestors(bid, limit=10):
                if self.stats(anc)["controls"] < 2:
                    continue
                result = self._group_pieces_for_ancestor(anc)
                if result:
                    break
        self._group_cache[bid] = result
        return result

    # -- boilerplate detection ---------------------------------------------

    def _link_farm(self, bid: int) -> bool:
        st = self.stats(bid)
        if st["controls"] > 0 or st["links"] < 6:
            return False
        if st["text_len"] < 40:
            return False
        return (st["link_text"] / max(1, st["text_len"])) >= 0.5

    def _looks_like_nav_bar(self, bid: int) -> bool:
        st = self.stats(bid)
        if st["links"] < 2:
            return False
        return st["text_len"] <= 600 and st["controls"] <= 1

    def boilerplate_roots(self) -> set[int]:
        """Top-most boilerplate subtrees (nav/aside/header/footer, landmark roles, fixed/sticky nav,
        high-link-density directory lists)."""
        if self._boilerplate is not None:
            return self._boilerplate
        roots: set[int] = set()
        for bid in sorted(self.name.keys(), key=lambda b: self.order.get(b, 0)):
            if any(anc in roots for anc in self.ancestors(bid, limit=64)):
                continue
            tag = self.node_tag(bid)
            if tag in ("SCRIPT", "STYLE", "TEMPLATE", "NOSCRIPT", "HTML", "HEAD") or tag.upper() == "#DOCUMENT":
                continue
            role = str((self.attrs.get(bid) or {}).get("role") or "").lower()
            styles = self.styles.get(bid) or {}
            position = str(styles.get("position") or "")
            if tag in _BOILERPLATE_TAGS:
                roots.add(bid)
                continue
            if role in _BOILERPLATE_ROLES:
                roots.add(bid)
                continue
            if tag == "HEADER":
                inside_article = any(
                    self.node_tag(anc) in ("ARTICLE", "MAIN", "SECTION", "DIALOG")
                    for anc in self.ancestors(bid, limit=12)
                )
                if not inside_article:
                    roots.add(bid)
                    continue
            if position in ("fixed", "sticky") and (
                tag in ("NAV", "ASIDE", "HEADER", "FOOTER", "MENU")
                or role in _BOILERPLATE_ROLES
                or self._looks_like_nav_bar(bid)
                or self._link_farm(bid)
            ):
                roots.add(bid)
                continue
            if tag in _LINK_FARM_CONTAINER_TAGS and self._link_farm(bid):
                roots.add(bid)
        self._boilerplate = roots
        return roots

    def sidebar_bids(self) -> set[int]:
        """All backend ids living inside a boilerplate/sidebar subtree (for budget capping)."""
        if self._sidebar is not None:
            return self._sidebar
        out: set[int] = set(self.boilerplate_roots())
        for root in list(self.boilerplate_roots()):
            out.update(self.descendants(root, limit=6000))
        self._sidebar = out
        return out

    def is_sidebar(self, bid: int) -> bool:
        sidebar = self.sidebar_bids()
        if bid in sidebar:
            return True
        return any(anc in sidebar for anc in self.ancestors(bid, limit=64))

    # -- scroll containers ---------------------------------------------------

    def scroll_containers(self) -> list[dict[str, Any]]:
        """Detect overflowing `overflow-y: auto|scroll` containers with real scroll offsets."""
        if self._scroll_cache is not None:
            return self._scroll_cache
        out: list[dict[str, Any]] = []
        for bid in sorted(self.layout.keys(), key=lambda b: (self.layout[b][1], self.order.get(b, 0))):
            if self.node_tag(bid).upper() in ("HTML", "BODY", "#DOCUMENT"):
                # Document-root scrolling is page scroll, not an embedded container.
                continue
            overflow = self.style(bid, "overflow-y")
            if overflow not in _SCROLL_OVERFLOW_VALUES:
                continue
            rect = self.layout.get(bid)
            if not rect or rect[2] <= 2 or rect[3] <= 2 or self.is_hidden(bid):
                continue
            client = self.client_rects.get(bid)
            client_h = float(client[3]) if client and client[3] > 2 else float(rect[3])
            scroll = self.scroll_rects.get(bid)
            # Real Chrome: `scrollRects[i]` is `[scrollLeft, scrollTop,
            # scrollWidth, scrollHeight]` in the container's own scroll
            # coordinate space, so `[1]` *is* scrollTop — take it directly
            # (never `container_rect_y - scrollRect_y`, which mixed spaces).
            if scroll and len(scroll) >= 4 and float(scroll[3]) > 2:
                content_h = float(scroll[3])
                scroll_y = max(0.0, float(scroll[1]))
                scroll_y_source = "scrollRect"
            else:
                # No scrollRect reported: content height still comes from the
                # descendant extent (for overflow detection), but scrollTop is
                # unknowable from DOMSnapshot — fall back to 0 and annotate it.
                content_top = float(rect[1])
                content_bottom = float(rect[1]) + float(rect[3])
                for desc in self.descendants(bid, limit=3000):
                    drect = self.layout.get(desc)
                    if not drect or self.is_hidden(desc):
                        continue
                    content_top = min(content_top, drect[1])
                    content_bottom = max(content_bottom, drect[1] + drect[3])
                content_h = max(0.0, content_bottom - content_top)
                scroll_y = 0.0
                scroll_y_source = "fallback_zero"
            if content_h <= client_h + 2.0:
                continue
            out.append(
                {
                    "backendNodeId": bid,
                    "tag": self.node_tag(bid),
                    "overflow_y": overflow,
                    "scroll_y": round(scroll_y, 2),
                    "scroll_y_source": scroll_y_source,
                    "scroll_height": round(content_h, 2),
                    "client_height": round(client_h, 2),
                    "bbox_doc": [round(v, 2) for v in (self.doc_rect(bid) or rect)],
                }
            )
        self._scroll_cache = out
        return out

    def nearest_scroll_container(self, bid: int) -> dict[str, Any] | None:
        containers = {int(c["backendNodeId"]): c for c in self.scroll_containers()}
        if not containers:
            return None
        for anc in [bid, *self.ancestors(bid, limit=64)]:
            if anc in containers:
                return containers[anc]
        return None

    # -- form controls (markdown inline handles) ----------------------------

    def controls(self) -> dict[int, dict[str, Any]]:
        """Map `emit_bid -> control spec` for form controls, promoting hidden natives to their
        visible label/wrapper (so the rendered line is clickable at the position a human sees)."""
        if self._controls_cache is not None:
            return self._controls_cache
        out: dict[int, dict[str, Any]] = {}
        claimed: dict[int, int] = {}
        for bid in sorted(self.name.keys(), key=lambda b: self.order.get(b, 0)):
            tag = self.node_tag(bid)
            attrs = self.attrs.get(bid) or {}
            role = ""
            ctype = ""
            if tag == "INPUT":
                ctype = self.tag_of_input(bid)
                if ctype == "hidden":
                    continue
                role = _CONTROL_INPUT_TYPES.get(ctype, "textbox")
            elif tag == "SELECT":
                role = "combobox"
            elif tag == "TEXTAREA":
                role = "textbox"
            elif tag == "BUTTON":
                role = "button"
            else:
                # R20 item 3: ARIA custom widgets on non-native tags.
                role = self._aria_control_role(bid)
                if not role:
                    continue
            is_aria = tag not in _NATIVE_CONTROL_TAGS
            if self.is_hidden(bid) and role not in ("radio", "checkbox"):
                continue
            emit_bid = self._control_emit_bid(bid, role, attrs)
            if emit_bid is None:
                continue
            if claimed.get(emit_bid, bid) != bid:
                continue
            claimed[emit_bid] = bid

            name = ""
            if is_aria:
                # Same label口径 as natives first (`<label for>`/wrapping
                # label, then aria-labelledby, then aria-label via
                # `label_text_for`), then the widget's own text for
                # checkable/button roles (their visible caption).
                name = self.label_text_for(bid)
                if not name and role in ("radio", "checkbox", "switch", "button"):
                    name = self.own_text(bid, max_len=120) or self.aggregate_text(
                        bid, max_depth=3, max_len=120
                    )
                if not name:
                    name = sanitize_untrusted_text(attrs.get("placeholder"), 120) or sanitize_untrusted_text(
                        attrs.get("name"), 80
                    )
            elif role in ("radio", "checkbox"):
                name = self.label_text_for(bid)
                if not name and emit_bid != bid:
                    name = self.aggregate_text(emit_bid, max_depth=4, max_len=120)
                if not name:
                    name = sanitize_untrusted_text(attrs.get("value"), 120)
            elif role == "button":
                name = (
                    self.own_text(bid, max_len=120)
                    or self.aggregate_text(bid, max_depth=3, max_len=120)
                    or sanitize_untrusted_text(attrs.get("aria-label"), 120)
                    or sanitize_untrusted_text(attrs.get("value"), 120)
                )
            elif role == "combobox":
                selected = []
                for desc in self.descendants(bid, limit=400):
                    if self.node_tag(desc) == "OPTION" and self.live_checked.get(desc):
                        selected.append(self.aggregate_text(desc, max_depth=3, max_len=120))
                name = (
                    self.label_text_for(bid)
                    or sanitize_untrusted_text(attrs.get("aria-label"), 120)
                    or sanitize_untrusted_text(attrs.get("name"), 80)
                )
                if selected and not name:
                    name = " / ".join(s for s in selected if s)[:120]
            else:
                name = (
                    self.label_text_for(bid)
                    or sanitize_untrusted_text(attrs.get("placeholder"), 120)
                    or sanitize_untrusted_text(attrs.get("aria-label"), 120)
                    or sanitize_untrusted_text(attrs.get("name"), 80)
                )

            value = None
            if role == "slider":
                # R20 item 2: `<input type="range">` (role slider) value, same
                #口径 as other inputs: live `inputValue` wins, content
                # attribute falls back. ARIA sliders carry aria-valuenow /
                # aria-valuetext instead (item 3).
                if is_aria:
                    value = (
                        attrs.get("aria-valuenow")
                        or attrs.get("aria-valuetext")
                        or self.live_value.get(bid)
                        or attrs.get("value")
                    )
                else:
                    value = self.live_value.get(bid)
                    if value is None:
                        value = attrs.get("value")
                value = sanitize_untrusted_text(value, 120) or None
            elif role in ("textbox", "combobox"):
                if is_aria:
                    value = (
                        self.live_value.get(bid)
                        or attrs.get("aria-valuetext")
                        or attrs.get("aria-valuenow")
                        or attrs.get("value")
                    )
                    if value is None and role == "textbox" and "contenteditable" in attrs:
                        # A contenteditable textbox's text is its value.
                        value = self.own_text(bid, max_len=120) or None
                    if value is None and role == "combobox":
                        value = self.own_text(bid, max_len=120) or None
                else:
                    value = self.live_value.get(bid)
                    if value is None:
                        value = attrs.get("value")
                value = sanitize_untrusted_text(value, 120) or None
            if is_aria and role in ("radio", "checkbox", "switch"):
                # ARIA checked state: aria-checked (missing = unchecked).
                checked = str(attrs.get("aria-checked") or "").strip().lower() == "true"
            elif self.has_live_state and role in ("radio", "checkbox", "switch"):
                # `inputChecked` (property) wins over the content attribute.
                checked = bid in self.live_checked
            else:
                checked = bool(self.live_checked.get(bid)) or (
                    "checked" in attrs and str(attrs.get("checked") or "").lower() != "false"
                )
            if role == "combobox" and value is None:
                selected_text = [
                    self.aggregate_text(desc, max_depth=3, max_len=80)
                    for desc in self.descendants(bid, limit=400)
                    if self.node_tag(desc) == "OPTION" and self.live_checked.get(desc)
                ]
                value = next((s for s in selected_text if s), None)

            rect = self.doc_rect(emit_bid) or self.doc_rect(bid)
            out[emit_bid] = {
                "backend_node_id": int(bid),
                "real_backend_node_id": int(self.node_real_bid.get(bid, bid)),
                # Real CDP id of the *emitted* node. For a hidden native promoted
                # to its visible label this is the label's bid (usable for
                # getBoxModel/scrollIntoView), while `real_backend_node_id`
                # above remains the hidden input's bid (checked/value readback).
                "emit_real_backend_node_id": int(self.node_real_bid.get(emit_bid, emit_bid)),
                "doc_index": int(self.node_doc.get(bid, 0)),
                "frame_offset": list(self.frame_offset.get(bid) or [0.0, 0.0]),
                "emit_bid": int(emit_bid),
                "label_proxy": bool(self.is_hidden(bid) and emit_bid != bid),
                "role": role,
                "name": sanitize_untrusted_text(name, 160) or "(unnamed)",
                "value": value,
                "checked": bool(checked),
                "disabled": "disabled" in attrs
                or str(attrs.get("aria-disabled") or "").strip().lower() == "true",
                "group_name": self.control_group_name(bid),
                "section_title": self.heading_before(bid),
                "bbox_doc": list(rect) if rect else None,
                "source_tag": tag,
                "input_type": ctype,
                "hidden_native": bool(self.is_hidden(bid)),
            }
        self._controls_cache = out
        return out

    def _control_emit_bid(self, bid: int, role: str, attrs: dict[str, str]) -> int | None:
        tag = self.node_tag(bid)
        if tag == "BUTTON":
            return bid if not self.is_hidden(bid) else None
        if tag in ("SELECT", "TEXTAREA") or (tag == "INPUT" and role in ("textbox", "combobox", "slider")):
            # Prefer a wrapping <label> with a single control: that is the click target and it
            # already owns the visible label text (prevents duplicated label paragraphs).
            for anc in self.ancestors(bid, limit=8):
                if (
                    self.node_tag(anc) == "LABEL"
                    and not self.is_hidden(anc)
                    and self.stats(anc)["controls"] == 1
                    and self.stats(anc)["text_len"] <= 240
                ):
                    return anc
            if self.is_hidden(bid):
                return None
            return bid
        if tag != "INPUT":
            # ARIA custom widget (R20 item 3): it is its own emit target,
            # but a hidden one has no visible promotion path — skip it.
            return None if self.is_hidden(bid) else bid
        if role in ("radio", "checkbox", "slider", "button"):
            visible_self = self.visible_rect(bid)
            if role in ("radio", "checkbox"):
                # A wrapping LABEL with exactly one control is where a human clicks: emit the
                # option line there (also prevents the label text from rendering twice).
                for anc in self.ancestors(bid, limit=10):
                    if (
                        self.node_tag(anc) == "LABEL"
                        and not self.is_hidden(anc)
                        and self.stats(anc)["controls"] == 1
                    ):
                        return anc
                node_id = str(attrs.get("id") or "")
                label_bid = self._label_for_map().get(node_id)
                if label_bid is not None:
                    return label_bid
            if visible_self:
                return bid
            if role in ("radio", "checkbox"):
                for anc in self.ancestors(bid, limit=4):
                    if self.is_hidden(anc):
                        continue
                    if self.node_tag(anc) in ("LABEL", "DIV", "SPAN", "LI", "TD", "P"):
                        st = self.stats(anc)
                        if st["controls"] == 1 and 0 < st["text_len"] <= 240:
                            return anc
                return None
            for anc in self.ancestors(bid, limit=4):
                if not self.is_hidden(anc) and self.stats(anc)["controls"] == 1:
                    return anc
            return bid
        return bid if not self.is_hidden(bid) else None
