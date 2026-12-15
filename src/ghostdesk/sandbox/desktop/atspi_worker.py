"""Isolated AT-SPI2 subprocess worker: desktop traversal, node-record extraction, action execution.

Launched by `atspi.AtspiCollector` as `python -m ghostdesk.sandbox.desktop.atspi_worker`
with either `--serve` (resident NDJSON-RPC over stdin/stdout) or `--worker` (one-shot collect)
plus `--action-*` / `--lookup-path` one-shot modes. All `gi.repository.Atspi` introspection
happens here, in a dedicated subprocess, so a D-Bus stall can be hard-killed by the client
without freezing the daemon. This module must not import the client module
(`ghostdesk.sandbox.desktop.atspi`); shared pure helpers/constants live here and the
client imports them.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys
from typing import Any, Callable

logger = logging.getLogger(__name__)


ROLE_NORMALIZATION: dict[str, str] = {
    "push button": "button",
    "button": "button",
    "toggle button": "button",
    "radio button": "radio",
    "radio": "radio",
    "check box": "checkbox",
    "checkbox": "checkbox",
    "check menu item": "menuitem",
    "radio menu item": "menuitem",
    "menu item": "menuitem",
    "menu": "menuitem",
    "menu bar": "menubar",
    "text": "textbox",
    "entry": "textbox",
    "password text": "textbox",
    "spin button": "textbox",
    "combo box": "combobox",
    "link": "link",
    "page tab": "tab",
    "list item": "listitem",
    "table cell": "cell",
    "tree item": "treeitem",
    "slider": "slider",
    "scroll bar": "scrollbar",
    "label": "text_block",
    "static": "text_block",
    # Document containers (GTK4/LibreOffice/Evans) are static text
    # surfaces like label/static: normalize to the canonical
    # text-bearing role so text fetching/segments treat them alike.
    "document frame": "text_block",
    "document text": "text_block",
    "document web": "text_block",
    "document": "text_block",
    "paragraph": "text_block",
    "heading": "heading",
    "frame": "window",
    "window": "window",
    "dialog": "dialog",
    "file chooser": "dialog",
    "alert": "dialog",
    "icon": "icon_candidate",
    "filler": "filler",
    "panel": "panel",
    "section": "section",
    "grouping": "group",
    "group": "group",
    "scroll pane": "scroll_pane",
    "viewport": "viewport",
    "split pane": "split_pane",
    "layered pane": "panel",
    # Spaced ATK variants audited alongside the table above: AT-SPI reports
    # "tool bar" (with a space) while ARIA/Qt report "toolbar"; glass/root
    # panes are layout containers like layered panes. Normalizing every
    # spaced variant here keeps role filters/grouping consistent.
    "tool bar": "toolbar",
    "toolbar": "toolbar",
    "glass pane": "panel",
    "root pane": "panel",
}


# Per-node text/value/name caps in emitted records (kept identical to the
# historical magic numbers; truncation is now flagged, never silent).
MAX_NODE_TEXT_CHARS: int = 20000
MAX_NODE_VALUE_CHARS: int = 4000
MAX_NODE_NAME_CHARS: int = 160
# Traversal hard bounds (see _traverse_desktop): total visited nodes and
# raw (pre free-container exemption) depth. 5000 aligns with the ui_find
# whole-tree collect budget; raw depth 128 still admits the classic
# 20-layer unnamed GTK/Qt wrappers while making free containers finite.
DEFAULT_MAX_VISITED_NODES: int = 5000
MAX_RAW_DEPTH_HARD: int = 128
# Effective-depth budget has three layers (unnamed layout containers are
# free and never consume it; named containers do):
#   1. default/observe: 14 (DEFAULT_MAX_DEPTH) — the render snapshot budget;
#   2. explicit whole-tree search: an explicit `max_depth`, or a
#      `max_nodes` above the default records cap (250) with no explicit
#      depth, may go deeper up to MAX_EFF_DEPTH_HARD;
#   3. hard top: MAX_EFF_DEPTH_HARD (64), clamped in _traverse_desktop and
#      in collect(), so no caller can deepen the walk without limit.
# Named nodes deeper than the *effective* budget in force are pruned and
# reported via truncated/eff_depth_capped meta, never silently dropped.
DEFAULT_MAX_DEPTH: int = 14
MAX_EFF_DEPTH_HARD: int = 64
DEFAULT_MAX_NODES: int = 250
# Per-node fan-out cap in traversal: a node with more raw children than this
# has the excess pruned (never silently: `child_truncated_count` in meta).
MAX_CHILDREN_PER_NODE: int = 96


def _resolve_eff_max_depth(
    max_depth: int | None,
    max_nodes: int | None,
    default_depth: int,
) -> int:
    """Resolve the effective depth budget (see the three-layer note above).

    An explicit `max_depth` wins (clamped to the hard top); otherwise a
    whole-tree records budget (`max_nodes` above the default cap, as
    ui_find's 5000 passes) infers the hard-top depth so named deep chains
    stay findable; otherwise the caller's default (observe: 14) applies.
    """
    if max_depth is not None:
        return max(1, min(int(max_depth), MAX_EFF_DEPTH_HARD))
    if max_nodes is not None and int(max_nodes) > DEFAULT_MAX_NODES:
        return MAX_EFF_DEPTH_HARD
    return max(1, min(int(default_depth), MAX_EFF_DEPTH_HARD))


# Unnamed layout containers do not consume the `max_depth` budget while traversing:
# GTK4/Qt6/Electron/LibreOffice wrap real controls in dozens of anonymous
# panel/filler/scroll-pane layers, and charging depth for them hid deep widgets.
LAYOUT_CONTAINER_RAW_ROLES: frozenset[str] = frozenset(
    {
        "filler",
        "panel",
        "section",
        "grouping",
        "group",
        "scroll pane",
        "viewport",
        "split pane",
        "layered pane",
        "glass pane",
        "root pane",
    }
)


# Roles that open a named visual group in the emitted tree (window / menu bar /
# toolbar / panel / dialog headers keep their grouping title for descendants).
GROUP_HEADER_RAW_ROLES: frozenset[str] = frozenset(
    {
        "frame",
        "window",
        "dialog",
        "file chooser",
        "alert",
        "menu bar",
        "toolbar",
        "tool bar",
        "panel",
        "section",
        "grouping",
        "group",
        "split pane",
    }
)


def _role_key(raw_role: str | None) -> str:
    """Canonical spaced-role key: lower-cased, whitespace collapsed to one space."""
    return " ".join(str(raw_role or "").strip().lower().split())


def _normalize_window_title(title: Any) -> str:
    """Window-title normalization for matching: casefold + whitespace folded."""
    return " ".join(str(title or "").casefold().split())


def _frame_title_matches(title_needle: Any, frame_title: Any) -> bool:
    """`target_frame_title` vs AT-SPI frame标题双向包含匹配(归一化后)。

    单向 `needle in frame` 会漏掉Sway标题长于AT-SPI frame标题的情形
    (frame反为needle子串), 故任一方向包含即匹配; needle为空不过滤;
    frame标题为空时不丢窗——窗口已由window_id/target_pid选中, 整窗
    通过(由_traverse_desktop在meta中标注frame_title_missing)。
    """
    needle = _normalize_window_title(title_needle)
    frame = _normalize_window_title(frame_title)
    if not needle:
        return True
    if not frame:
        return True
    return needle in frame or frame in needle


def normalize_atspi_role(raw_role: str | None) -> str:
    raw = _role_key(raw_role)
    return ROLE_NORMALIZATION.get(raw, raw or "widget")


def is_layout_container(raw_role: str | None, name: str | None = "") -> bool:
    """True when an unnamed layout container should traverse for free (no depth cost)."""
    return _role_key(raw_role) in LAYOUT_CONTAINER_RAW_ROLES and not str(name or "").strip()


def group_header_title(raw_role: str | None, name: str | None = "") -> str:
    """Grouping title opened by a node (empty when the node opens no named group)."""
    raw = _role_key(raw_role)
    label = str(name or "").strip()
    if label and raw in GROUP_HEADER_RAW_ROLES:
        return label
    return ""


def paginate_text_segments(
    segments: list[str],
    offset: int = 0,
    max_chars: int = 6000,
) -> dict[str, Any]:
    """Join text segments with newlines and slice `[offset:offset+max_chars]` (pure)."""
    parts = [str(s).strip() for s in segments if str(s or "").strip()]
    full = "\n".join(parts)
    total = len(full)
    off = max(0, int(offset or 0))
    cap = max(0, int(max_chars or 0))
    text = full[off : off + cap] if cap > 0 else ""
    return {
        "text": text,
        "total_chars": total,
        "offset": off,
        "max_chars": cap,
        "truncated": (off + len(text)) < total,
        "next_offset": off + len(text) if (off + len(text)) < total else None,
        "segment_count": len(parts),
    }


# Roles whose `name`/`value` is used as the text segment when the node
# carries no AT-SPI `text` payload. Single source of truth for every
# text-extraction path (resident RPC partials, collect fallback, serve
# `extract_text`); the daemon's collect-reuse site (daemon.py ~L2387)
# should import `text_segments_from_accessible` instead of re-deriving.
_TEXT_SEGMENT_NAME_FALLBACK_ROLES: frozenset[str] = frozenset(
    {
        "text_block",
        "heading",
        "textbox",
        "label",
        # Raw (pre-normalization) document-container spellings, for
        # records/elements whose role was never normalized; normalized
        # records already arrive as `text_block` (see ROLE_NORMALIZATION).
        "document frame",
        "document text",
        "document web",
        "document",
        "paragraph",
    }
)


def text_segments_from_accessible(
    items: Any,
    offset: int = 0,
    max_chars: int = 6000,
) -> dict[str, Any]:
    """Build the paginated text payload from node records / UIElements (pure).

    Single segment-enumeration + pagination口径 shared by the resident
    `extract_text` RPC timeout partial (streamed node records), the
    in-process collect fallback (UIElements), and the serve/one-shot
    worker `extract_text` op (traversal records) — the three paths can
    no longer drift apart in role handling or segment joining.

    Each item may be a traversal record dict (`text`/`role`/`name`/
    `value`/`text_truncated` keys) or a UIElement-like object
    (`backend_handle["text"]` / `role` / `name` / `value`). A missing
    `text` falls back to `name`/`value` for text-bearing roles only;
    per-node 20k truncation (`text_truncated`) propagates into the
    payload's `text_truncated`/`node_text_truncated`/`truncated`
    flags exactly as the historical inline loops did.
    """
    segments: list[str] = []
    node_text_truncated = False
    for item in items or []:
        if isinstance(item, dict):
            text_val = item.get("text")
            role = item.get("role")
            name_val = item.get("name")
            value_val = item.get("value")
            trunc = item.get("text_truncated")
        else:
            handle = getattr(item, "backend_handle", None)
            if not isinstance(handle, dict):
                handle = {}
            text_val = handle.get("text")
            role = getattr(item, "role", None)
            name_val = getattr(item, "name", None)
            value_val = getattr(item, "value", None)
            trunc = handle.get("text_truncated")
        if trunc:
            node_text_truncated = True
        seg = str(text_val or "")
        if not seg and str(role or "") in _TEXT_SEGMENT_NAME_FALLBACK_ROLES:
            seg = str(name_val or value_val or "")
        if seg.strip():
            segments.append(seg)
    result = paginate_text_segments(segments, offset=offset, max_chars=max_chars)
    return {
        **result,
        "text_truncated": bool(node_text_truncated),
        "node_text_truncated": bool(node_text_truncated),
        "truncated": bool(result.get("truncated") or node_text_truncated),
    }


# Private alias (historical/internal naming); both names are the same function.
_text_segments_from_accessible = text_segments_from_accessible


def extract_full_text(txt_iface: Any) -> str:
    """Read the *full* AT-SPI Text content (no legacy 200-char cap)."""
    try:
        count = int(txt_iface.get_character_count())
    except Exception:
        return ""
    if count <= 0:
        return ""
    try:
        return str(txt_iface.get_text(0, count) or "")
    except Exception:
        return ""


INTERACTIVE_ROLES = frozenset(
    {
        "button",
        "checkbox",
        "radio",
        "menuitem",
        "textbox",
        "combobox",
        "link",
        "tab",
        "listitem",
        "cell",
        "treeitem",
        "slider",
        "icon_candidate",
    }
)


def _pid_ancestry(
    pid: int | None,
    max_hops: int = 5,
    _ppid_cache: dict[int, int | None] | None = None,
) -> set[int]:
    """Return `{pid, ppid, ...}` from `/proc/<pid>/stat` for matching wrapper child PIDs to Sway PIDs.

    `_ppid_cache` (optional, call-level): pid -> ppid (`None` when the
    stat read/parse failed) memoized for one collect/traversal call, so
    many nodes sharing an `app_pid` (or an ancestor) read each
    `/proc/<pid>/stat` at most once per call. Never shared across calls,
    so process state cannot go stale.
    """
    chain: set[int] = set()
    cur = pid
    for _ in range(max_hops):
        if not cur or cur <= 1 or cur in chain:
            break
        chain.add(cur)
        if _ppid_cache is not None and cur in _ppid_cache:
            ppid = _ppid_cache[cur]
            if ppid is None:
                break
            cur = ppid
            continue
        stat_path = f"/proc/{cur}/stat"
        try:
            with open(stat_path, "r", encoding="utf-8", errors="ignore") as fh:
                raw = fh.read()
            rparen = raw.rfind(")")
            if rparen == -1:
                if _ppid_cache is not None:
                    _ppid_cache[cur] = None
                break
            fields = raw[rparen + 2 :].split()
            ppid = int(fields[1])
        except Exception:
            if _ppid_cache is not None:
                _ppid_cache[cur] = None
            break
        if _ppid_cache is not None:
            _ppid_cache[cur] = ppid
        cur = ppid
    return chain


def fix_wayland_offset(
    raw_nodes: list[dict[str, Any]],
    sway_windows: list[dict[str, Any]],
    *,
    target_window_id: int | str | None = None,
) -> list[dict[str, Any]]:
    """Correct Wayland window-relative `(0, 0)` AT-SPI coordinates using Sway window rects.

    Matches each raw AT-SPI node's `app_pid` / `frame_title` / `app_name` against `sway_windows`.
    When `target_window_id` is given, that Sway window takes precedence over focused/other
    siblings so unfocused or same-title multi-window apps resolve to the requested window.
    When an AT-SPI root frame reports local `(root_x, root_y)` near `(0, 0)` while Sway places its
    `content_rect_screen` at `(wx, wy)` away from `(0, 0)`, shifts all nodes of that frame by
    `(wx - root_x, wy - root_y)`.
    """
    if not raw_nodes or not sway_windows:
        return raw_nodes

    target_win: dict[str, Any] | None = None
    if target_window_id is not None:
        target_id_str = str(target_window_id)
        for w in sway_windows:
            wid = w.get("id")
            if wid is not None and (wid == target_window_id or str(wid) == target_id_str):
                target_win = w
                break

    ordered_windows = (
        [target_win, *[w for w in sway_windows if w is not target_win]]
        if target_win is not None
        else list(sway_windows)
    )

    pid_to_win: dict[int, dict[str, Any]] = {}
    for w in ordered_windows:
        wpid = w.get("pid")
        if wpid:
            # Prefer explicit target_window_id first, then focused window if an app owns multiple
            prev = pid_to_win.get(int(wpid))
            if prev is None or (
                prev is not target_win and (w is target_win or (w.get("focused") and not prev.get("focused")))
            ):
                pid_to_win[int(wpid)] = w

    corrected: list[dict[str, Any]] = []
    # Per-window shift decisions (R12): whether a window's coordinates are
    # surface-local is a property of the *window* (its Sway rect vs the
    # AT-SPI frame rect), never of an individual node. Deciding per node
    # split right-half / far-edge nodes of a shifted window (their screen
    # x already beyond the window's left edge) from their left siblings.
    # Keyed by (matched window object, frame rect origin, sway rect);
    # every node of a window+frame group gets the identical shift.
    _window_shift_cache: dict[tuple[Any, ...], tuple[bool, int, int]] = {}
    # Per-call /proc stat cache (R16): ancestry is resolved per node
    # below, but every node of an app shares one app_pid chain, so each
    # pid's stat is read at most once for this whole call.
    _ppid_cache: dict[int, int | None] = {}
    for item in raw_nodes:
        node = dict(item)
        bbox = list(node.get("bbox") or [0, 0, 0, 0])
        if len(bbox) != 4:
            continue

        app_pid = node.get("app_pid")
        frame_title = str(node.get("frame_title") or "").strip().lower()
        app_name = str(node.get("app_name") or "").strip().lower()
        root_bbox = node.get("frame_bbox") or [0, 0, 0, 0]

        matched_win: dict[str, Any] | None = None

        # 1. Exact frame title + PID match (handles multi-window apps accurately)
        if frame_title:
            for w in ordered_windows:
                wname = str(w.get("name") or "").strip().lower()
                if wname and (wname == frame_title or frame_title in wname or wname in frame_title):
                    if not app_pid or w.get("pid") == app_pid or (
                        w.get("pid") in _pid_ancestry(int(app_pid), _ppid_cache=_ppid_cache)
                    ):
                        matched_win = w
                        break

        # 2. PID or PID ancestry match
        if matched_win is None and app_pid:
            ancestry = _pid_ancestry(int(app_pid), _ppid_cache=_ppid_cache)
            for anc_pid in ancestry:
                if anc_pid in pid_to_win:
                    matched_win = pid_to_win[anc_pid]
                    break

        # 3. Fallback app_id / title match
        if matched_win is None and (frame_title or app_name):
            for w in ordered_windows:
                wapp = str(w.get("app_id") or w.get("window_class") or "").strip().lower()
                wname = str(w.get("name") or "").strip().lower()
                if (frame_title and wname and frame_title == wname) or (
                    app_name and wapp and app_name in wapp
                ):
                    matched_win = w
                    break

        if matched_win is not None:
            crect = matched_win.get("content_rect_screen") or matched_win.get("rect") or {}
            wx = int(crect.get("x", 0))
            wy = int(crect.get("y", 0))
            ww = int(crect.get("width", 0))
            wh = int(crect.get("height", 0))

            rfx = int(root_bbox[0]) if len(root_bbox) == 4 else 0
            rfy = int(root_bbox[1]) if len(root_bbox) == 4 else 0

            # Wayland surface-local detection, decided once per window:
            # root frame reported near (0, 0) while Sway positioned the
            # window elsewhere on screen => AT-SPI coords for the whole
            # window are surface-relative. The node's own bbox plays no
            # part, so far-edge nodes of a right-half split window are
            # shifted identically to their left siblings.
            _shift_key = (id(matched_win), rfx, rfy, wx, wy, ww, wh)
            _decision = _window_shift_cache.get(_shift_key)
            if _decision is None:
                _needs = bool(
                    ww > 0
                    and wh > 0
                    and (abs(wx - rfx) > 3 or abs(wy - rfy) > 3)
                    and abs(rfx) <= 48
                    and abs(rfy) <= 64
                )
                _decision = (_needs, wx - rfx, wy - rfy)
                _window_shift_cache[_shift_key] = _decision
            needs_shift, shift_x, shift_y = _decision

            if needs_shift:
                bbox = [int(bbox[0]) + shift_x, int(bbox[1]) + shift_y, int(bbox[2]), int(bbox[3])]
                node["wayland_offset_applied"] = [shift_x, shift_y]
            node["window_id"] = matched_win.get("id")

        node["bbox"] = bbox
        corrected.append(node)

    return corrected



# ---------------------------------------------------------------------------
# Isolated Subprocess Worker Entrypoint (`python3 -m ghostdesk.sandbox.desktop.atspi_worker --worker`)
# ---------------------------------------------------------------------------


def _node_identity(acc: Any) -> tuple[str, str]:
    """Fetch `(raw_role, name)` for one node exactly once.

    Traversal previously re-queried role/name at push time, at pop time in
    `_extract_node_record`, and again for the group header (up to 3x each =
    6 D-Bus round trips per node). Callers fetch identity once, cache it on
    the stack entry, and thread it through extraction/grouping.
    `get_description` is intentionally NOT queried: a whole-repo consumer
    audit found no reader of the node `description` field (daemon/host
    never read it; collect's backend_handle never carried it), so per-node
    D-Bus identity queries drop from 3 to 2 (role/name各1次)。
    """
    try:
        raw = _role_key(acc.get_role_name())
    except Exception:
        raw = ""
    try:
        nm = (acc.get_name() or "").strip()
    except Exception:
        nm = ""
    return (raw, nm)


def _extract_node_record(
    acc: Any,
    Atspi: Any,
    app_name: str,
    app_pid: int | None,
    frame_title: str,
    frame_bbox: list[int],
    path: list[int],
    include_text: bool = False,
    *,
    _identity: tuple[str, str] | None = None,
    raw_role: str | None = None,
    name: str | None = None,
    description: str | None = None,
) -> tuple[dict[str, Any] | None, bool]:
    """Inspect a single `Atspi.Accessible` node inside the isolated worker process.

    Returns `(node_record_or_None, should_traverse_children)`. Identity
    (role/name) is fetched once via `_node_identity` unless the caller
    threads a cached `_identity` (or explicit role/name) from traversal
    push time, in which case no D-Bus identity query repeats. Records no
    longer carry a `description` field (no consumers; see _node_identity);
    the legacy `description` parameter is accepted for caller compatibility
    but ignored (never queried, never emitted).
    """
    try:
        state_set = acc.get_state_set()
        states_ok_visible = state_set.contains(Atspi.StateType.VISIBLE)
        states_ok_showing = state_set.contains(Atspi.StateType.SHOWING)
    except Exception:
        return (None, False)

    if _identity is None and raw_role is None and name is None:
        _identity = _node_identity(acc)
    raw_role = _role_key(raw_role if raw_role is not None else ((_identity or ("", ""))[0]))
    cached_name = str(name if name is not None else ((_identity or ("", ""))[1] or "")).strip()

    # Containers like application/frame/panel may wrap showing children; prune invisible subtrees
    if not (states_ok_visible and states_ok_showing):
        if raw_role in ("application", "frame", "window", "dialog", "file chooser", "alert"):
            return (None, True)
        return (None, False)

    norm_role = normalize_atspi_role(raw_role)

    bbox = [0, 0, 0, 0]
    try:
        comp = acc.get_component_iface()
        if comp is not None:
            rect = comp.get_extents(Atspi.CoordType.SCREEN)
            bbox = [int(rect.x), int(rect.y), int(rect.width), int(rect.height)]
    except Exception:
        pass

    name = cached_name

    val_str: str | None = None
    full_text = ""
    text_roles = ("textbox", "combobox", "text_block", "heading", "slider")
    if norm_role in text_roles or (include_text and raw_role in ("label", "static", "text", "document", "paragraph", "document frame", "document text", "document web")):
        try:
            txt_iface = acc.get_text_iface()
            if txt_iface is not None:
                full_text = extract_full_text(txt_iface).strip()
                if full_text:
                    if norm_role in ("text_block", "heading") and not name:
                        name = full_text
                    elif norm_role in ("textbox", "combobox", "slider"):
                        val_str = full_text
        except Exception:
            pass

    if val_str is None and norm_role == "slider":
        try:
            v_iface = acc.get_value_iface()
            if v_iface is not None:
                val_str = str(round(float(v_iface.get_current_value()), 3))
        except Exception:
            pass

    is_interactive = norm_role in INTERACTIVE_ROLES
    # Shared pure helper (also used by the action performer): keeps every
    # original index, including empty-named slots, so list position ==
    # original do_action(index).
    action_entries = _accessible_action_entries(acc)
    actions = [str(e.get("name") or "") for e in action_entries]
    if action_entries:
        is_interactive = True
        if norm_role not in INTERACTIVE_ROLES and norm_role == "widget":
            norm_role = "button"

    has_meaningful_text = bool(name) and norm_role in ("text_block", "heading", "dialog", "window")
    if include_text and full_text:
        has_meaningful_text = True
    if not (is_interactive or has_meaningful_text):
        return (None, True)

    if bbox[2] <= 1 or bbox[3] <= 1:
        # (R17, Item3) Zero-size TEXT nodes (native paragraphs scrolled
        # off-screen report 0x0) carry readable text even though they
        # have no on-screen box: when the caller asked for text
        # (`include_text`), keep text-bearing nodes — a text-segment
        # fallback role, a raw text/paragraph/document spelling, or an
        # actual text payload. The size filter otherwise keeps its
        # historical口径 for non-text/interactive nodes, and
        # `include_text=False` drops zero-size nodes exactly as before.
        _is_text_bearing = bool(
            full_text
            or norm_role in _TEXT_SEGMENT_NAME_FALLBACK_ROLES
            or raw_role
            in (
                "label",
                "static",
                "text",
                "document",
                "paragraph",
                "document frame",
                "document text",
                "document web",
            )
        )
        if not (include_text and _is_text_bearing):
            return (None, True)

    states: list[str] = []
    try:
        if state_set.contains(Atspi.StateType.FOCUSED):
            states.append("focused")
        if not state_set.contains(Atspi.StateType.ENABLED) or not state_set.contains(
            Atspi.StateType.SENSITIVE
        ):
            states.append("disabled")
        if state_set.contains(Atspi.StateType.CHECKED) or state_set.contains(Atspi.StateType.SELECTED):
            states.append("checked")
        if state_set.contains(Atspi.StateType.EXPANDED):
            states.append("expanded")
    except Exception:
        pass

    rec = {
        "kind": "node",
        "role": norm_role,
        "raw_role": raw_role,
        "name": name[:MAX_NODE_NAME_CHARS],
        "name_truncated": len(name) > MAX_NODE_NAME_CHARS,
        "value": val_str[:MAX_NODE_VALUE_CHARS] if val_str else None,
        "value_truncated": bool(val_str and len(val_str) > MAX_NODE_VALUE_CHARS),
        "text": full_text[:MAX_NODE_TEXT_CHARS] if full_text else None,
        # Per-node 20k cap is never silent: consumers (collect meta,
        # extract_text) propagate this into their `truncated` flags.
        "text_truncated": len(full_text) > MAX_NODE_TEXT_CHARS,
        "text_original_chars": len(full_text),
        "actions": actions,
        "action_entries": action_entries,
        "checks": {"checked": "checked" in states} if norm_role in ("radio", "checkbox", "switch") else None,
        "states": states,
        "bbox": bbox,
        "app_name": app_name,
        "app_pid": app_pid,
        "frame_title": frame_title,
        "frame_bbox": frame_bbox,
        "atspi_path": [int(x) for x in (path or [])],
        # Neighbour locators (R16): same-frame siblings share
        # `parent_path`; `sibling_index` orders them. Derived from the
        # same path, so daemon nearby_controls can group without
        # re-walking the AT-SPI tree.
        "parent_path": [int(x) for x in (path or [])][:-1],
        "sibling_index": int(path[-1]) if path else None,
    }
    return (rec, True)


def _traverse_desktop(
    desktop: Any,
    Atspi: Any,
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_nodes: int = 250,
    exclude_chrome: bool = False,
    target_pid: int | None = None,
    target_frame_title: str | None = None,
    include_text: bool = False,
    max_visited_nodes: int | None = None,
    max_raw_depth: int = MAX_RAW_DEPTH_HARD,
    on_record: Callable[[dict[str, Any]], None] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Traverse the whole AT-SPI desktop; unnamed layout containers cost no depth.

    Returns `(records, meta)`. Each record carries `depth` (effective, post
    free-container accounting), `group_path`/`group_title` (window/menu/toolbar/
    panel/dialog grouping), `actions`, and full `text` when requested.

    When `on_record` is given it is invoked synchronously for each record
    the moment it is produced (serve/one-shot workers flush it as an NDJSON
    line immediately), so a hard timeout kill mid-walk still delivers the
    records already produced instead of an all-or-nothing batch. The
    returned `records` list is unchanged when no callback is given.

    Robustness bounds (all stops are reported, never silent/unbounded):
    - visited set keyed by object id + accessible path (strong refs held
      for the call so CPython cannot recycle an id) breaks cycles;
    - total visited nodes hard-capped by `max_visited_nodes` (default
      5000, aligned with the ui_find whole-tree budget; an explicit value
      is honored as-is, otherwise a larger `max_nodes` raises it);
    - raw depth hard-capped by `max_raw_depth` (default 128) *in addition*
      to the effective depth, so free unnamed containers cannot deepen
      the walk without limit;
    - effective (named-container) depth: default 14, explicit whole-tree
      callers may raise it up to the MAX_EFF_DEPTH_HARD (64) hard top
      clamped above; nodes beyond the effective budget are pruned and
      counted (`eff_depth_pruned_count`), never silently dropped;
    - records hard-capped by `max_nodes` as before.
    `meta["truncated"]` is True whenever a cap (records/visited/raw-depth/
    effective-depth pruning) stopped the walk with work remaining; raw and
    effective depth pruning are counted separately (`raw_depth_capped`/
    `eff_depth_capped` + `*_pruned_count`). Identity (role/name; description
    has no consumers and is not queried) is fetched once per node at push
    time and threaded through extraction.
    """
    # Three-layer effective-depth budget: default 14, explicit whole-tree
    # up to the MAX_EFF_DEPTH_HARD (64) hard top clamped here.
    eff_depth = max(1, min(int(max_depth or DEFAULT_MAX_DEPTH), MAX_EFF_DEPTH_HARD))
    eff_nodes = max(1, min(int(max_nodes or 250), 20000))
    if max_visited_nodes is not None:
        eff_visited = max(1, min(int(max_visited_nodes), 20000))
    else:
        eff_visited = max(1, min(max(DEFAULT_MAX_VISITED_NODES, eff_nodes), 20000))
    try:
        eff_raw_depth = int(max_raw_depth or MAX_RAW_DEPTH_HARD)
    except Exception:
        eff_raw_depth = MAX_RAW_DEPTH_HARD
    eff_raw_depth = max(1, min(eff_raw_depth, 512))
    records: list[dict[str, Any]] = []
    visited_nodes = 0
    truncated = False
    raw_depth_capped = False
    raw_depth_pruned_count = 0
    eff_depth_pruned_count = 0
    records_capped = False
    visited_capped = False
    child_truncated_count = 0
    cycle_skipped = 0
    frame_title_missing = False
    seen_ids: set[int] = set()
    seen_paths: set[tuple[int, ...]] = set()
    seen_refs: list[Any] = []
    # Call-level /proc stat cache (R16): target-pid ancestry checks per
    # app share ancestor chains; each pid's stat is read at most once
    # per traversal.
    _ppid_cache: dict[int, int | None] = {}

    def _mark_seen(node_obj: Any, node_path: list[int]) -> bool:
        pkey = tuple(int(x) for x in node_path)
        if id(node_obj) in seen_ids or pkey in seen_paths:
            return False
        seen_ids.add(id(node_obj))
        seen_paths.add(pkey)
        seen_refs.append(node_obj)  # pin id against CPython reuse during this walk
        return True

    def _meta(app_count_val: int) -> dict[str, Any]:
        return {
            "app_count": app_count_val,
            "raw_count": len(records),
            "truncated": bool(truncated),
            "traversal_truncated": bool(truncated),
            "visited_nodes": visited_nodes,
            "max_visited_nodes": eff_visited,
            "max_nodes": eff_nodes,
            "max_depth": eff_depth,
            "max_raw_depth": eff_raw_depth,
            "raw_depth_capped": bool(raw_depth_capped),
            "eff_depth_capped": bool(eff_depth_pruned_count > 0),
            "raw_depth_pruned_count": raw_depth_pruned_count,
            "eff_depth_pruned_count": eff_depth_pruned_count,
            "records_capped": bool(records_capped),
            "visited_capped": bool(visited_capped),
            "child_truncated": bool(child_truncated_count > 0),
            "child_truncated_count": int(child_truncated_count),
            "child_capped": bool(child_truncated_count > 0),
            "max_children_per_node": MAX_CHILDREN_PER_NODE,
            "cycle_skipped": cycle_skipped,
            "frame_title_missing": bool(frame_title_missing),
        }

    try:
        app_count = desktop.get_child_count()
    except Exception:
        return (records, _meta(0))
    title_needle = _normalize_window_title(target_frame_title)
    for app_idx in range(app_count):
        if len(records) >= eff_nodes or visited_nodes >= eff_visited:
            truncated = True
            records_capped = records_capped or len(records) >= eff_nodes
            visited_capped = visited_capped or visited_nodes >= eff_visited
            break
        try:
            app = desktop.get_child_at_index(app_idx)
            if app is None:
                continue
            app_name = (app.get_name() or "").strip()
            try:
                pid_val = int(app.get_process_id())
                app_pid = pid_val if pid_val > 0 else None
            except Exception:
                app_pid = None
            if target_pid is not None and app_pid is not None and app_pid != target_pid:
                if (
                    target_pid not in _pid_ancestry(app_pid, _ppid_cache=_ppid_cache)
                    and app_pid not in _pid_ancestry(target_pid, _ppid_cache=_ppid_cache)
                ):
                    continue
            low_app = app_name.lower()
            raw_frame_count = int(app.get_child_count())
            frame_count = min(raw_frame_count, 32)
            if raw_frame_count > 32:
                # Same fan-out rule at the app->frame level: skipped frames
                # count into child truncation instead of vanishing silently.
                child_truncated_count += raw_frame_count - 32
                truncated = True
        except Exception:
            continue
        for f_idx in range(frame_count):
            if len(records) >= eff_nodes or visited_nodes >= eff_visited:
                truncated = True
                records_capped = records_capped or len(records) >= eff_nodes
                visited_capped = visited_capped or visited_nodes >= eff_visited
                break
            try:
                frame = app.get_child_at_index(f_idx)
                if frame is None:
                    continue
                frame_title = (frame.get_name() or "").strip()
                frame_role = _role_key(frame.get_role_name())
                if exclude_chrome and any(k in low_app for k in ("chrome", "chromium")):
                    if frame_role not in ("file chooser", "dialog", "alert"):
                        continue
                if title_needle and not _normalize_window_title(frame_title):
                    # frame标题为空不丢窗: 窗口已由window_id/target_pid
                    # 选中, 整窗通过, meta标注frame_title_missing。
                    frame_title_missing = True
                if not _frame_title_matches(title_needle, frame_title):
                    continue
                frame_bbox = [0, 0, 0, 0]
                try:
                    fc = frame.get_component_iface()
                    if fc is not None:
                        fr = fc.get_extents(Atspi.CoordType.SCREEN)
                        frame_bbox = [int(fr.x), int(fr.y), int(fr.width), int(fr.height)]
                except Exception:
                    pass
            except Exception:
                continue
            if not _mark_seen(frame, [app_idx, f_idx]):
                cycle_skipped += 1
                continue
            frame_identity: tuple[str, str] = (frame_role, frame_title)
            root_groups: tuple[str, ...] = (frame_title,) if frame_title else ()
            # Stack entries carry the push-time identity cache and the raw
            # (pre-exemption) depth alongside the effective depth.
            stack: list[tuple[Any, int, list[int], tuple[str, ...], int, tuple[str, str]]] = [
                (frame, 1, [app_idx, f_idx], root_groups, 1, frame_identity)
            ]
            while stack:
                if len(records) >= eff_nodes:
                    truncated = True
                    records_capped = True
                    break
                if visited_nodes >= eff_visited:
                    truncated = True
                    visited_capped = True
                    break
                node, depth, path, groups, raw_depth, identity = stack.pop()
                visited_nodes += 1
                rec, go_deeper = _extract_node_record(
                    node, Atspi, app_name, app_pid, frame_title, frame_bbox, path,
                    include_text=include_text,
                    _identity=identity,
                )
                if rec is not None:
                    rec["depth"] = depth
                    rec["raw_depth"] = raw_depth
                    rec["group_path"] = list(groups)
                    rec["group_title"] = groups[-1] if groups else ""
                    records.append(rec)
                    if on_record is not None:
                        # Incremental delivery: serve/one-shot flush this
                        # record now, before descending further, so a
                        # timeout kill retains everything produced so far.
                        on_record(rec)
                    if len(records) >= eff_nodes:
                        if stack:
                            truncated = True
                            records_capped = True
                        break
                if not go_deeper:
                    continue
                raw_here, name_here = identity[0], identity[1]
                header = group_header_title(raw_here, name_here)
                child_groups = groups
                if header and (not groups or groups[-1] != header):
                    child_groups = (*groups, header)
                try:
                    raw_child_count = int(node.get_child_count())
                except Exception:
                    raw_child_count = 0
                if raw_child_count > MAX_CHILDREN_PER_NODE:
                    # Fan-out pruning is never silent: excess raw children
                    # beyond the per-node cap are counted into truncated
                    # meta (records behavior itself is unchanged).
                    child_truncated_count += raw_child_count - MAX_CHILDREN_PER_NODE
                    truncated = True
                c_cnt = min(raw_child_count, MAX_CHILDREN_PER_NODE)
                for c_idx in range(c_cnt - 1, -1, -1):
                    try:
                        ch = node.get_child_at_index(c_idx)
                    except Exception:
                        continue
                    if ch is None:
                        continue
                    child_path = [*path, c_idx]
                    # Anti-cycle before spending any D-Bus identity query.
                    if id(ch) in seen_ids or tuple(child_path) in seen_paths:
                        cycle_skipped += 1
                        continue
                    craw, cname = _node_identity(ch)
                    child_raw_depth = raw_depth + 1
                    if child_raw_depth > eff_raw_depth:
                        raw_depth_capped = True
                        raw_depth_pruned_count += 1
                        truncated = True
                        continue
                    child_depth = depth if is_layout_container(craw, cname) else depth + 1
                    if child_depth > eff_depth:
                        # Effective-depth pruning counts toward truncation
                        # separately from raw-depth pruning (budget
                        # semantics unchanged: still capped at eff_depth).
                        eff_depth_pruned_count += 1
                        truncated = True
                        continue
                    if not _mark_seen(ch, child_path):
                        cycle_skipped += 1
                        continue
                    stack.append(
                        (ch, child_depth, child_path, child_groups, child_raw_depth, (craw, cname))
                    )
    return (records, _meta(app_count))


def _resolve_path_context(
    desktop: Any,
    Atspi: Any,
    target_path: list[int],
) -> tuple[Any | None, str, int | None, str, list[int]]:
    """Resolve `target_path` plus its app/frame record context (pure, shared).

    Returns `(node_or_None, app_name, app_pid, frame_title, frame_bbox)`.
    This is the single path-walk + context extraction used by both the
    serve `lookup` op (via `_lookup_record`) and the one-shot `--worker
    --lookup-path` mode, so the two transports cannot drift apart.
    """
    cur = desktop
    app_name = ""
    app_pid: int | None = None
    frame_title = ""
    frame_bbox = [0, 0, 0, 0]
    if cur is None:
        return (None, app_name, app_pid, frame_title, frame_bbox)
    for depth_idx, child_idx in enumerate(target_path or []):
        try:
            cur = cur.get_child_at_index(int(child_idx))
        except Exception:
            return (None, app_name, app_pid, frame_title, frame_bbox)
        if cur is None:
            return (None, app_name, app_pid, frame_title, frame_bbox)
        if depth_idx == 0:
            try:
                app_name = cur.get_name() or ""
            except Exception:
                app_name = ""
            try:
                app_pid = int(cur.get_process_id())
            except Exception:
                app_pid = None
        elif depth_idx == 1:
            try:
                frame_title = cur.get_name() or ""
            except Exception:
                frame_title = ""
            try:
                c_if = cur.get_component_iface()
                if c_if is not None:
                    r = c_if.get_extents(Atspi.CoordType.SCREEN)
                    frame_bbox = [int(r.x), int(r.y), int(r.width), int(r.height)]
            except Exception:
                pass
    return (cur, app_name, app_pid, frame_title, frame_bbox)


def _lookup_record(desktop: Any, Atspi: Any, target_path: list[int]) -> dict[str, Any] | None:
    """Resolve one AT-SPI path to a node record (drift-check fast path)."""
    node, app_name, app_pid, frame_title, frame_bbox = _resolve_path_context(desktop, Atspi, target_path)
    if node is None:
        return None
    rec, _ = _extract_node_record(node, Atspi, app_name, app_pid, frame_title, frame_bbox, list(target_path or []))
    return rec


def _node_for_path(desktop: Any, target_path: list[int]) -> Any | None:
    """Resolve one AT-SPI path (`[app_idx, frame_idx, child_idx, ...]`) to a node (pure)."""
    cur = desktop
    if cur is None:
        return None
    for child_idx in target_path or []:
        try:
            cur = cur.get_child_at_index(int(child_idx))
        except Exception:
            return None
        if cur is None:
            return None
    return cur


def _accessible_action_entries(acc: Any) -> list[dict[str, Any]]:
    """AT-SPI actions as `[{"index": original_idx, "name": name}, ...]`.

    Every original index is preserved, including empty-named actions
    (`name == ""`): filtering them out would shift all later indices and
    make `do_action(idx)` invoke the wrong action.
    """
    entries: list[dict[str, Any]] = []
    try:
        iface = acc.get_action_iface() if hasattr(acc, "get_action_iface") else None
    except Exception:
        iface = None
    if iface is None:
        return entries
    try:
        count = int(iface.get_n_actions())
    except Exception:
        return entries
    for idx in range(max(0, count)):
        try:
            nm = str(iface.get_action_name(idx) or "").strip().lower()
        except Exception:
            nm = ""
        entries.append({"index": int(idx), "name": nm})
    return entries


def _perform_action_on_accessible(
    acc: Any,
    *,
    kind: str,
    action_name: str | None = None,
    value: Any = None,
    expected_meta: dict[str, Any] | None = None,
    actual_app_pid: int | None = None,
) -> dict[str, Any]:
    """Invoke one AT-SPI semantic action on a resolved node (pure worker helper).

    `kind="invoke"`: `Action.do_action(idx)` for `action_name` (case-insensitive)
    or the default (first, original-index) action. `kind="set_value"`:
    `EditableText` first (`set_text_contents`), else `Value`
    (`set_current_value(float(value))`); a place holder entry is kept for
    empty-named actions so indices never shift, and a `False` bool return
    from either setter is a structured read-only/rejected failure (with
    `Value` fallback attempted when EditableText is unavailable/rejected),
    never a fake success. Unsupported interfaces return a structured
    failure carrying the node's `role`/`raw_role`/`actions`/
    `supported_interfaces` list. Successes carry `snapshot_stale=True`
    and `mutated=True` (plus `via`/`action_name`/`action_index`/`value`)
    so the daemon can invalidate its snapshot and trace the mutation.
    """
    kind_norm = str(kind or "").strip().lower()
    try:
        raw_role = _role_key(acc.get_role_name())
    except Exception:
        raw_role = ""
    try:
        node_name = str(acc.get_name() or "").strip()
    except Exception:
        node_name = ""
    norm_role = normalize_atspi_role(raw_role)
    action_entries = _accessible_action_entries(acc)
    actions = [str(e.get("name") or "") for e in action_entries]

    def _iface(getter: str) -> Any | None:
        try:
            fn = getattr(acc, getter, None)
            return fn() if callable(fn) else None
        except Exception:
            return None

    has_editable = _iface("get_editable_text_iface") is not None
    has_value = _iface("get_value_iface") is not None
    has_text = _iface("get_text_iface") is not None
    has_action = _iface("get_action_iface") is not None
    supported_interfaces: list[str] = []
    if has_action:
        supported_interfaces.append("action")
    if has_editable:
        supported_interfaces.append("editable_text")
    if has_value:
        supported_interfaces.append("value")
    if has_text:
        supported_interfaces.append("text")
    base: dict[str, Any] = {
        "role": norm_role,
        "raw_role": raw_role,
        "name": node_name,
        "actions": actions,
        "action_entries": action_entries,
        "supported_interfaces": supported_interfaces,
        "has_editable_text": has_editable,
        "has_value_iface": has_value,
        "has_text_iface": has_text,
        "has_action_iface": has_action,
        "snapshot_stale": False,
        "mutated": False,
    }

    if isinstance(expected_meta, dict) and expected_meta:
        exp_pid = expected_meta.get("app_pid")
        if exp_pid is not None and actual_app_pid is not None:
            try:
                exp_pid_int = int(exp_pid)
                act_pid_int = int(actual_app_pid)
                if (
                    exp_pid_int != act_pid_int
                    and exp_pid_int not in _pid_ancestry(act_pid_int)
                    and act_pid_int not in _pid_ancestry(exp_pid_int)
                ):
                    return {
                        **base,
                        "ok": False,
                        "error_code": "stale_atspi_path",
                        "error": f"AT-SPI path resolved to pid={act_pid_int}, expected {exp_pid_int}",
                    }
            except (TypeError, ValueError):
                pass
        exp_role = str(expected_meta.get("role") or "").strip().lower()
        if exp_role and norm_role != exp_role and raw_role != exp_role:
            return {
                **base,
                "ok": False,
                "error_code": "stale_atspi_path",
                "error": f"AT-SPI path resolved to role={norm_role!r}, expected {exp_role!r}",
            }
        exp_name = re.sub(r"\s+", " ", str(expected_meta.get("name") or "")).strip()
        if exp_name and node_name:
            norm_node_name = re.sub(r"\s+", " ", node_name).strip()
            exp_prefix = exp_name.rstrip(".…") if len(exp_name) >= 139 else exp_name
            name_matches = (
                norm_node_name == exp_name
                or exp_name in norm_node_name
                or (
                    len(exp_name) >= 139
                    and len(exp_prefix) >= 120
                    and norm_node_name.startswith(exp_prefix)
                )
            )
            if not name_matches:
                return {
                    **base,
                    "ok": False,
                    "error_code": "stale_atspi_path",
                    "error": f"AT-SPI path resolved to name={node_name!r}, expected {exp_name!r}",
                }

    if kind_norm == "invoke":
        act_iface = _iface("get_action_iface")
        if act_iface is None or not actions:
            return {
                **base,
                "ok": False,
                "error_code": "action_interface_unavailable",
                "error": "AT-SPI node exposes no Action interface (or zero actions); cannot invoke",
            }
        wanted = str(action_name or "").strip().lower()
        if wanted:
            # Search by original index (entries keep empty-name slots), so
            # a named action after an empty-named one keeps its true index.
            match = next((e for e in action_entries if e.get("name") == wanted), None)
            if match is None:
                return {
                    **base,
                    "ok": False,
                    "error_code": "action_not_found",
                    "error": f"Action {wanted!r} not in node's actions {actions}",
                    "requested_action": wanted,
                }
            idx = int(match["index"])
        else:
            idx = int(action_entries[0]["index"]) if action_entries else 0
            wanted = actions[idx] if actions else ""
        try:
            done = act_iface.do_action(idx)
        except Exception as exc:
            return {
                **base,
                "ok": False,
                "error_code": "action_failed",
                "error": f"AT-SPI do_action({idx}) raised: {exc}",
                "action_name": wanted,
                "action_index": idx,
            }
        ok = bool(done) if isinstance(done, bool) else True
        return {
            **base,
            "ok": ok,
            "snapshot_stale": ok,
            "mutated": ok,
            "trace_op": f"ui_action:{kind_norm}",
            "action_name": wanted,
            "action_index": idx,
            "error_code": "" if done is not False else "action_failed",
            "error": "" if done is not False else f"AT-SPI do_action({idx}) returned False",
        }

    if kind_norm == "set_value":
        if value is None:
            return {
                **base,
                "ok": False,
                "error_code": "value_required",
                "error": "set_value requires a 'value' argument",
            }
        text_value = str(value)
        # Attempt chain: EditableText, then (when unavailable, raising, or
        # returning False) the numeric Value interface. Every setter's bool
        # result is honored: `False` on a (read-only) control is a
        # structured failure carrying role + supported_interfaces, never a
        # fake success. `None` (legacy/pyatspi shims) still counts as ok.
        editable_failure: str | None = None
        editable_rejected = False
        editable = _iface("get_editable_text_iface")
        if editable is not None and hasattr(editable, "set_text_contents"):
            try:
                res = editable.set_text_contents(text_value)
            except Exception as exc:
                editable_failure = f"EditableText.set_text_contents raised: {exc}"
            else:
                if res is False:
                    editable_rejected = True
                    editable_failure = "EditableText.set_text_contents returned False (read-only or rejected)"
                else:
                    return {
                        **base,
                        "ok": True,
                        "snapshot_stale": True,
                        "mutated": True,
                        "trace_op": f"ui_action:{kind_norm}",
                        "via": "editable_text",
                        "value": text_value,
                    }
        value_iface = _iface("get_value_iface")
        if value_iface is not None and hasattr(value_iface, "set_current_value"):
            try:
                numeric = float(text_value)
            except (TypeError, ValueError):
                return {
                    **base,
                    "ok": False,
                    "error_code": "value_not_numeric",
                    "error": f"Value interface needs a numeric value, got {text_value!r}"
                    + (f"; EditableText also failed: {editable_failure}" if editable_failure else ""),
                    "via": "value",
                }
            try:
                vres = value_iface.set_current_value(numeric)
            except Exception as exc:
                return {
                    **base,
                    "ok": False,
                    "error_code": "set_value_failed",
                    "error": f"Value.set_current_value raised: {exc}"
                    + (f"; EditableText also failed: {editable_failure}" if editable_failure else ""),
                    "via": "value",
                }
            if vres is False:
                return {
                    **base,
                    "ok": False,
                    "error_code": "set_value_rejected",
                    "read_only": True,
                    "error": "Value.set_current_value returned False (read-only control rejected the value)"
                    + (f"; EditableText also failed: {editable_failure}" if editable_failure else ""),
                    "via": "value",
                }
            return {
                **base,
                "ok": True,
                "snapshot_stale": True,
                "mutated": True,
                "trace_op": f"ui_action:{kind_norm}",
                "via": "value",
                "value": numeric,
            }
        if editable_rejected:
            return {
                **base,
                "ok": False,
                "error_code": "set_value_rejected",
                "read_only": True,
                "error": "EditableText.set_text_contents returned False (read-only control rejected the value); no Value fallback interface",
                "via": "editable_text",
            }
        if editable_failure is not None:
            return {
                **base,
                "ok": False,
                "error_code": "set_value_failed",
                "error": editable_failure,
                "via": "editable_text",
            }
        return {
            **base,
            "ok": False,
            "error_code": "value_interface_unavailable",
            "error": "AT-SPI node exposes neither EditableText nor Value interface; cannot set value",
        }

    return {
        **base,
        "ok": False,
        "error_code": "unsupported_action",
        "error": f"Unsupported ui_action kind {kind_norm!r}; expected 'invoke' or 'set_value'",
    }


def _isolate_worker_rpc_stdout() -> tuple[Any, Any]:
    """Isolate the NDJSON-RPC channel from FD 1 C-layer chatter (R12).

    Real worker subprocess: dup the original FD 1 (`os.dup(1)`) as the
    RPC channel, then redirect FD 1 to stderr (`dup2(2, 1)`) — any
    gi/Atspi/C-library output without a trailing newline (GLib
    CRITICALs etc.) lands on stderr instead of being glued onto the
    front of the next NDJSON line, which used to make the parent's
    `json.loads` fail on that line and silently drop a healthy
    worker's `done`. Returns `(writer, restore)`: `writer` is a
    line-buffered text stream over the dup'd RPC fd that *all* RPC /
    record output must use; `restore` flushes, points FD 1 back at
    the original destination and closes the dup (orderly exit).

    In-process callers (unit tests replacing `sys.stdout` with
    capsys/StringIO capture objects) are detected — `sys.stdout` is
    not the real interpreter stdout — and keep using `sys.stdout`
    directly with no OS fd touched, so capture fixtures keep working
    and the host process's FD 1 is never hijacked.
    """
    out = sys.stdout
    _real = out is getattr(sys, "__stdout__", None)
    if not _real:
        return (out, lambda: None)
    try:
        out.flush()
    except Exception:
        pass
    try:
        rpc_fd = os.dup(1)
    except Exception:
        return (out, lambda: None)
    try:
        os.dup2(2, 1)
    except Exception:
        try:
            os.close(rpc_fd)
        except Exception:
            pass
        return (out, lambda: None)
    try:
        writer = os.fdopen(rpc_fd, "w", encoding="utf-8", buffering=1, closefd=True)
    except Exception:
        try:
            os.dup2(rpc_fd, 1)
            os.close(rpc_fd)
        except Exception:
            pass
        return (out, lambda: None)

    def _restore() -> None:
        try:
            writer.flush()
        except Exception:
            pass
        try:
            os.dup2(writer.fileno(), 1)
        except Exception:
            pass
        try:
            writer.close()
        except Exception:
            pass

    return (writer, _restore)


def _worker_main(argv: list[str]) -> int:
    # FD 1 isolation runs before anything imports gi/Atspi: the dup'd
    # RPC fd is saved first, FD 1 is redirected to stderr, and only
    # then may the C layer initialise (see _isolate_worker_rpc_stdout).
    rpc_out, _restore_rpc = _isolate_worker_rpc_stdout()
    try:
        return _worker_main_impl(argv, rpc_out)
    finally:
        _restore_rpc()


def _worker_main_impl(argv: list[str], rpc_out: Any) -> int:
    """Worker body (serve + one-shot paths); all output goes to `rpc_out`."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker", action="store_true")
    parser.add_argument("--max-depth", type=int, default=DEFAULT_MAX_DEPTH)
    parser.add_argument("--max-nodes", type=int, default=250)
    parser.add_argument("--max-visited-nodes", type=int, default=None)
    parser.add_argument("--exclude-chrome", action="store_true")
    parser.add_argument("--target-pid", type=int, default=None)
    parser.add_argument("--lookup-path", type=str, default=None)
    parser.add_argument("--serve", action="store_true")
    parser.add_argument("--target-frame-title", type=str, default=None)
    parser.add_argument("--include-text", action="store_true")
    parser.add_argument("--action-path", type=str, default=None)
    parser.add_argument("--action-kind", type=str, default=None)
    parser.add_argument("--action-name", type=str, default=None)
    parser.add_argument("--action-value", type=str, default=None)
    parser.add_argument("--expected-meta", type=str, default=None)
    ns = parser.parse_args(argv)

    try:
        import gi

        gi.require_version("Atspi", "2.0")
        from gi.repository import Atspi
    except Exception:
        return 0

    try:
        desktop = Atspi.get_desktop(0)
        if desktop is None:
            return 0
    except Exception:
        return 0

    # Resident NDJSON-RPC mode: one warm helper serves every collect/lookup/text call.
    if ns.serve:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except Exception:
                continue
            req_id = req.get("id")
            op = str(req.get("op") or "collect")
            rargs = req.get("args") or {}

            def _emit_node(rec: dict[str, Any], _rid: Any = req_id) -> None:
                rpc_out.write(json.dumps({"id": _rid, "kind": "node", **rec}, ensure_ascii=False) + "\n")
                rpc_out.flush()

            try:
                if op in ("invoke", "set_value"):
                    req_path = [int(x) for x in (rargs.get("path") or [])]
                    exp_meta = rargs.get("expected_meta") if isinstance(rargs.get("expected_meta"), dict) else None
                    actual_app_pid: int | None = None
                    if exp_meta is not None:
                        node, _app_nm, actual_app_pid, _ft, _fb = _resolve_path_context(desktop, Atspi, req_path)
                    else:
                        node = _node_for_path(desktop, req_path)
                    if node is None:
                        action_result = {
                            "ok": False,
                            "error_code": "node_not_found",
                            "error": f"AT-SPI path {rargs.get('path')!r} did not resolve to a node",
                            "actions": [],
                        }
                    else:
                        action_result = _perform_action_on_accessible(
                            node,
                            kind=op,
                            action_name=rargs.get("action_name"),
                            value=rargs.get("value"),
                            expected_meta=exp_meta,
                            actual_app_pid=actual_app_pid,
                        )
                    rpc_out.write(
                        json.dumps(
                            {"id": req_id, "kind": "done", "ok": bool(action_result.get("ok")), "action_result": action_result},
                            ensure_ascii=False,
                        )
                        + "\n"
                    )
                elif op == "lookup":
                    rec = _lookup_record(desktop, Atspi, [int(x) for x in (rargs.get("path") or [])])
                    if rec is not None:
                        rpc_out.write(json.dumps({"id": req_id, "kind": "node", **rec}, ensure_ascii=False) + "\n")
                    rpc_out.write(json.dumps({"id": req_id, "kind": "done", "ok": True}, ensure_ascii=False) + "\n")
                elif op == "extract_text":
                    # Stream each record as produced (on_record): if the hard
                    # timeout kills this helper mid-walk, the parent already
                    # holds the streamed node lines and builds its structured
                    # timeout partial from them (previously extract_text
                    # passed no callback, so the parent partial was empty).
                    _records, meta = _traverse_desktop(
                        desktop, Atspi,
                        max_depth=_resolve_eff_max_depth(
                            rargs.get("max_depth"), rargs.get("max_nodes"), DEFAULT_MAX_DEPTH
                        ),
                        max_nodes=int(rargs.get("max_nodes") or 1000),
                        exclude_chrome=bool(rargs.get("exclude_chrome", False)),
                        target_pid=rargs.get("target_pid"),
                        target_frame_title=rargs.get("target_frame_title"),
                        include_text=True,
                        max_visited_nodes=rargs.get("max_visited_nodes"),
                        on_record=_emit_node,
                    )
                    # (R19 wire contract) The `done` frame carries NO
                    # `text_payload`: this worker already streamed every
                    # node line above, and the parent assembles the final
                    # text exclusively from those streamed records
                    # (single assembly, identical via the shared
                    # `text_segments_from_accessible` — see
                    # `AtspiCollector.extract_text`). Sending the whole
                    # assembled text again doubled the IPC payload for
                    # text the parent discards when records are present.
                    # The parent's payload-only fallback remains for
                    # workers that deliver no node lines at all.
                    # (R23) The `done` frame DOES carry the traversal
                    # `meta` flattened, exactly like the collect `done`
                    # below (`truncated`/`traversal_truncated`/caps/
                    # counts/...): previously it was discarded, so a
                    # legitimately empty (0-node) window looked like a
                    # failed resident RPC and the parent re-ran a full
                    # collect() traversal before falling back to OCR.
                    rpc_out.write(
                        json.dumps(
                            {"id": req_id, "kind": "done", "ok": True, **meta},
                            ensure_ascii=False,
                        )
                        + "\n"
                    )
                else:  # collect: stream each record as it is produced
                    _records, meta = _traverse_desktop(
                        desktop, Atspi,
                        max_depth=_resolve_eff_max_depth(
                            rargs.get("max_depth"), rargs.get("max_nodes"), ns.max_depth
                        ),
                        max_nodes=int(rargs.get("max_nodes") or ns.max_nodes),
                        exclude_chrome=bool(rargs.get("exclude_chrome", ns.exclude_chrome)),
                        target_pid=rargs.get("target_pid", ns.target_pid),
                        target_frame_title=rargs.get("target_frame_title", ns.target_frame_title),
                        include_text=bool(rargs.get("include_text", ns.include_text)),
                        max_visited_nodes=rargs.get("max_visited_nodes", ns.max_visited_nodes),
                        on_record=_emit_node,
                    )
                    rpc_out.write(
                        json.dumps({"id": req_id, "kind": "done", "ok": True, **meta}, ensure_ascii=False) + "\n"
                    )
                rpc_out.flush()
            except (BrokenPipeError, KeyboardInterrupt):
                return 0
            except Exception:
                try:
                    rpc_out.write(json.dumps({"id": req_id, "kind": "done", "ok": False}, ensure_ascii=False) + "\n")
                    rpc_out.flush()
                except Exception:
                    return 0
        return 0

    # One-shot semantic action mode (ui_action fallback when resident worker is down)
    if ns.action_path:
        try:
            target_path = [int(x) for x in json.loads(ns.action_path)]
            exp_meta = None
            if ns.expected_meta:
                try:
                    parsed_meta = json.loads(ns.expected_meta)
                    if isinstance(parsed_meta, dict):
                        exp_meta = parsed_meta
                except Exception:
                    exp_meta = None
            actual_app_pid: int | None = None
            if exp_meta is not None:
                node, _app_nm, actual_app_pid, _ft, _fb = _resolve_path_context(desktop, Atspi, target_path)
            else:
                node = _node_for_path(desktop, target_path)
            if node is None:
                action_result = {
                    "ok": False,
                    "error_code": "node_not_found",
                    "error": f"AT-SPI path {target_path!r} did not resolve to a node",
                    "actions": [],
                }
            else:
                action_result = _perform_action_on_accessible(
                    node,
                    kind=str(ns.action_kind or "invoke"),
                    action_name=ns.action_name,
                    value=ns.action_value,
                    expected_meta=exp_meta,
                    actual_app_pid=actual_app_pid,
                )
            rpc_out.write(
                json.dumps({"kind": "done", "ok": bool(action_result.get("ok")), "action_result": action_result}, ensure_ascii=False)
                + "\n"
            )
            rpc_out.flush()
        except Exception:
            pass
        return 0

    # Fast single-node lookup mode for pre-action drift check (same shared
    # path-context/record extraction as the serve `lookup` op above).
    if ns.lookup_path:
        try:
            target_path = [int(x) for x in json.loads(ns.lookup_path)]
            rec = _lookup_record(desktop, Atspi, target_path)
            if rec is not None:
                rpc_out.write(json.dumps(rec, ensure_ascii=False) + "\n")
                rpc_out.flush()
        except Exception:
            pass
        return 0

    def _emit_one_shot(rec: dict[str, Any]) -> None:
        rpc_out.write(json.dumps(rec, ensure_ascii=False) + "\n")
        rpc_out.flush()

    _one_shot_records, _one_shot_meta = _traverse_desktop(
        desktop,
        Atspi,
        max_depth=ns.max_depth,
        max_nodes=ns.max_nodes,
        exclude_chrome=ns.exclude_chrome,
        target_pid=ns.target_pid,
        target_frame_title=ns.target_frame_title,
        include_text=ns.include_text,
        max_visited_nodes=ns.max_visited_nodes,
        on_record=_emit_one_shot,
    )
    # Terminal done line carries the traversal meta (truncated/partial/
    # depth & child caps/visited/...) flattened exactly like the resident
    # serve `done` payload, so the collect one-shot fallback can merge it
    # into its meta instead of dropping it (records behavior unchanged).
    rpc_out.write(
        json.dumps({"kind": "done", "ok": True, **_one_shot_meta}, ensure_ascii=False) + "\n"
    )
    rpc_out.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(_worker_main(sys.argv[1:]))
