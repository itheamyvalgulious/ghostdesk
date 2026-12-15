"""Pure helper functions extracted mechanically from `ghostdesk.sandbox.daemon`.

These are stateless functions / module constants (coordinate & scroll math,
snapshot freshness, native-element diff/search, OCR paragraph clustering,
blind-spot detection, window/dialog classifiers, text filtering, and the
HTTP/token pure parsers) formerly defined at the top of `daemon.py`.
`daemon.py` re-imports every name here under its original spelling, so
`ghostdesk.sandbox.daemon.<name>` remains reachable exactly as before.
This module must not import `daemon` (no cycles).
"""

from __future__ import annotations

import collections
import json
import logging
import os
import re
import time
from typing import Any

from fastapi import HTTPException

from ghostdesk.models import UIElement
from ghostdesk.sandbox.browser.adapter import sanitize_untrusted_text

# Preserve the pre-split logger name so log consumers/caplog filters that
# key on `ghostdesk.sandbox.daemon` keep matching `validate_daemon_token`.
logger = logging.getLogger("ghostdesk.sandbox.daemon")

# Trailing `@[x,y,wxh]` bbox of `UIElement.compact_line()` (see `_compact_line`).
_OFFSCREEN_BBOX_RE = re.compile(r" @\[-?\d+,-?\d+,\d+x\d+\]$")


def daemon_compact_line(el: UIElement) -> str:
    """Daemon-side compact line: always routes through the offscreen-safe rendering.

    The definition layer (`UIElement.compact_line`) owns the canonical
    `@[offscreen]` rendering; this wrapper additionally rewrites a trailing
    numeric bbox for offscreen elements so no daemon call site can leak
    misleading far-off-screen coordinates (idempotent when the definition
    layer already emitted `@[offscreen]`).
    """
    line = el.compact_line()
    if "offscreen" in (el.states or []):
        line = _OFFSCREEN_BBOX_RE.sub(" @[offscreen]", line)
    return line


def parse_layout_metrics_scroll(metrics: Any) -> dict[str, Any]:
    """Extract real scroll geometry from CDP `Page.getLayoutMetrics` (pure).

    Priority follows the adapter contract: `cssLayoutViewport.pageY` first
    (never `offsetY` alone), then visual viewport `pageY`/`offsetY`.
    Accepts either raw CDP metrics or an adapter `_page_geometry` dict
    (`scroll_y`/`doc_height`/`scroll_height`/`viewport_h` already parsed).
    Missing fields stay `None` (unknown), never fabricated as 0.
    """
    out: dict[str, Any] = {"scroll_y": None, "doc_height": None, "viewport_h": None, "viewport_w": None}
    if not isinstance(metrics, dict) or not metrics:
        return out

    def _f(value: Any) -> float | None:
        try:
            return float(value) if value is not None else None
        except (TypeError, ValueError):
            return None

    # Already-parsed geometry dict (adapter `_page_geometry` shape).
    if metrics.get("scroll_y") is not None or metrics.get("doc_height") is not None or metrics.get("scroll_height") is not None:
        out["scroll_y"] = _f(metrics.get("scroll_y"))
        out["doc_height"] = _f(metrics.get("doc_height") if metrics.get("doc_height") is not None else metrics.get("scroll_height"))
        out["viewport_h"] = _f(metrics.get("viewport_h"))
        out["viewport_w"] = _f(metrics.get("viewport_w"))
        return out
    layout = metrics.get("cssLayoutViewport") or metrics.get("layoutViewport") or {}
    visual = metrics.get("cssVisualViewport") or metrics.get("visualViewport") or {}
    content = metrics.get("cssContentSize") or metrics.get("contentSize") or {}
    if not isinstance(layout, dict):
        layout = {}
    if not isinstance(visual, dict):
        visual = {}
    if not isinstance(content, dict):
        content = {}
    for src in (layout, visual):
        for key in ("pageY", "page_y", "scrollY", "scroll_y"):
            value = _f(src.get(key))
            if value is not None:
                out["scroll_y"] = value
                break
        if out["scroll_y"] is not None:
            break
    if out["scroll_y"] is None:
        value = _f(visual.get("offsetY"))
        if value is not None:
            out["scroll_y"] = value
    out["viewport_h"] = _f(visual.get("clientHeight") if visual.get("clientHeight") is not None else layout.get("clientHeight"))
    out["viewport_w"] = _f(visual.get("clientWidth") if visual.get("clientWidth") is not None else layout.get("clientWidth"))
    doc_h = _f(content.get("height"))
    if doc_h is not None and doc_h > 0:
        out["doc_height"] = doc_h
    return out


def scroll_target_y(percent: float, doc_height: float | None, viewport_h: float | None) -> float:
    """Absolute scroll target for `scroll_to(percent)` (pure).

    `percent=1.0` maps to the maximum reachable offset `doc_h - viewport_h`
    (i.e. `at_bottom`), clamped to `[0, doc_h - viewport_h]`.
    """
    pct = max(0.0, min(1.0, float(percent)))
    doc_h = float(doc_height or 0.0)
    vp_h = float(viewport_h or 0.0)
    max_y = max(0.0, doc_h - vp_h)
    return min(max_y, max(0.0, pct * max_y))


# Hard ceiling for an explicitly requested batch `timeout_s`. The host calls
# `/act/batch` with a dynamic HTTP timeout of `max(90.0, len(steps)*4.0 + 20.0)`
# seconds (mcp_tools `batch_actions`; 340s at the 80-step cap), so a daemon-side
# budget beyond this only makes sense for direct daemon callers.
MAX_BATCH_TIMEOUT_S = 600.0

# Foreground `terminal_exec` ceiling (120s): a foreground command holds
# `ActionLock.serial_lock` for its whole execution (same hold-whole-way
# design as `/act/batch`), so a 600s foreground timeout would starve every
# other serialised action behind it (`observe` does not take the lock and
# background spawns release it immediately, so only serialised actions
# queue). Foreground requests above this ceiling are refused with guidance
# to use `background=true` + `job_id` polling instead; at/under the ceiling
# foreground execution still holds the lock end to end. The `timeout_ms`
# legal domain itself (100..600000) is unchanged — background mode may
# still request the full range.
MAX_FOREGROUND_TERMINAL_TIMEOUT_MS = 120_000

# Bounded grace (seconds) for reaping a killed foreground `terminal_exec`
# child before giving up on its pipes: after the process group is SIGKILLed
# a detached grandchild may keep the stdout/stderr pipes open forever, and an
# unbounded `communicate()` there would wedge `serial_lock` permanently.
# Overridable per-daemon via `_terminal_kill_grace_s` / `kill_grace_s` body
# field (clamped in `GhostDeskDaemon._terminal_kill_grace_seconds`).
TERMINAL_KILL_GRACE_S = 2.0


def resolve_batch_timeout_s(explicit_timeout_s: Any, n_steps: int) -> float:
    """Daemon-side total deadline for one batch (pure, bounded).

    A positive explicit `timeout_s` wins (clamped to `MAX_BATCH_TIMEOUT_S`).
    Without one, derive a conservative default from the host's dynamic batch
    HTTP timeout `max(90.0, 4*n + 20)` seconds: 80% of it, capped at 300s, so
    the daemon returns a structured `batch_timeout` (releasing `serial_lock`)
    before the host gives up with a 504 — an 80-step batch of 15s waits could
    otherwise hold the lock for 1200s. Invalid/non-positive explicit values
    fall back to the derived default instead of disabling the deadline.
    """
    n = max(1, int(n_steps or 1))
    if explicit_timeout_s is not None:
        try:
            value = float(explicit_timeout_s)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            value = None
        if value is not None and value > 0:
            return min(value, MAX_BATCH_TIMEOUT_S)
    host_timeout_s = max(90.0, 4.0 * n + 20.0)
    return min(300.0, 0.8 * host_timeout_s)


def sanitize_eval_value(value: Any, *, max_len: int = 12288) -> Any:
    """Recursively sanitize a non-string `browser_eval` return value (pure).

    Numbers/bools/None pass through untouched (preserving the adapter's
    structured numeric results); strings go through the shared untrusted-text
    sanitizer and containers are walked so nested page-controlled strings
    cannot smuggle invisible/bidi characters past the daemon.
    """
    if isinstance(value, str):
        return sanitize_untrusted_text(value, max_len)
    if isinstance(value, list):
        return [sanitize_eval_value(v, max_len=max_len) for v in value[:1000]]
    if isinstance(value, dict):
        return {
            sanitize_untrusted_text(str(k), 200): sanitize_eval_value(v, max_len=max_len)
            for k, v in list(value.items())[:1000]
        }
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    try:
        text = json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        text = str(value)
    return sanitize_untrusted_text(text, max_len)

# Structural container roles: an OCR/vision candidate merely contained inside one of
# these (e.g. a full-screen `window` element) must never be swallowed as a duplicate.
CONTAINER_ROLES: set[str] = {
    "window",
    "region",
    "group",
    "dialog",
    "application",
    "panel",
    "document",
    "menubar",
    "toolbar",
    "list",
    "table",
    "form",
}

# Interactive leaf roles: containment-based dedup applies even without a name/value,
# provided the candidate/existing area ratio is comparable (see `_dedup_merge_elements`).
_DEDUP_INTERACTIVE_ROLES: set[str] = {
    "button",
    "checkbox",
    "radio",
    "switch",
    "textbox",
    "combobox",
    "link",
    "menuitem",
    "tab",
    "slider",
    "treeitem",
    "option",
    "icon_candidate",
}


def _rect_intersects(a: Any, b: Any) -> bool:
    try:
        ax, ay, aw, ah = (float(a[0]), float(a[1]), float(a[2]), float(a[3]))
        bx, by, bw, bh = (float(b[0]), float(b[1]), float(b[2]), float(b[3]))
    except (TypeError, ValueError, IndexError):
        return False
    return ax + aw > bx and bx + bw > ax and ay + ah > by and by + bh > ay


def js_eval_allowed_from_env(raw: str | None = None) -> bool:
    """Sandbox-side `browser_eval` switch (pure given `raw`).

    The container passes `GHOSTDESK_ALLOW_JS_EVAL=1|0` from the host env config
    (see `host/container.py`); only an explicit truthy value enables the
    low-risk eval track. Anything else (unset, `0`, garbage) is disabled.
    """
    value = os.environ.get("GHOSTDESK_ALLOW_JS_EVAL") if raw is None else raw
    return str(value or "").strip().lower() in ("1", "true", "yes", "on")


def filter_elements_by_region(
    elements: list[UIElement],
    region: list[int] | tuple[int, ...] | None,
) -> list[UIElement]:
    """Keep elements whose `bbox_screen` intersects `region` (pure, refs untouched).

    Used as a post-filter over the browser channel's structured elements: the
    adapter snapshot registry is not mutated, kept elements retain their
    original `@eN` refs (gaps are fine — lookup is by ref string), and the
    caller re-renders the display table from the filtered subset.
    """
    if not region or len(region) != 4:
        return list(elements)
    return [el for el in elements if _rect_intersects(el.bbox_screen, region)]


_FILE_DIALOG_TITLE_HINTS = (
    "open file",
    "open files",
    "save file",
    "save as",
    "choose file",
    "打开文件",
    "保存文件",
    "选择文件",
)

# Terminal app_ids/classes (repo terminal is `foot`: image/sway.conf.tmpl sets
# `for_window [app_id="foot"] floating enable`). Floating terminals must never
# be mistaken for a native file-dialog over Chrome.
TERMINAL_APP_IDS = frozenset(
    {
        "alacritty",
        "blackbox-terminal",
        "contour",
        "deepin-terminal",
        "elementary-terminal",
        "foot",
        "footclient",
        "ghostty",
        "gnome-console",
        "gnome-terminal",
        "kgx",
        "kitty",
        "konsole",
        "lxterminal",
        "mate-terminal",
        "org.gnome.console",
        "org.gnome.terminal",
        "ptyxis",
        "qterminal",
        "rxvt-unicode",
        "st",
        "st-256color",
        "terminator",
        "tilix",
        "urxvt",
        "uxterm",
        "wezterm",
        "xfce4-terminal",
        "xterm",
    }
)


def is_terminal_window_dict(win: dict[str, Any] | None) -> bool:
    """Whether a Sway window dict is a terminal window (pure): exact (or
    reverse-DNS suffix) `app_id`/`window_class` match against
    `TERMINAL_APP_IDS` — never substring, so e.g. `footer` stays non-terminal."""
    if not win:
        return False
    for key in ("app_id", "window_class"):
        value = str(win.get(key) or "").strip().lower()
        if not value:
            continue
        if value in TERMINAL_APP_IDS or any(value.endswith("." + t) for t in TERMINAL_APP_IDS):
            return True
    return False


def select_dialog_window(
    windows: list[dict[str, Any]] | None, *, chrome_pid: Any = None
) -> dict[str, Any] | None:
    """The single floating non-Chrome, non-terminal window that may be a native
    dialog/file-chooser over Chrome (pure), or `None`.

    File-dialog-title windows win first, then the focused candidate; Sway order
    breaks remaining ties. Windows without an `id` cannot be AT-SPI-scoped by
    `window_id`, so they are not candidates (never fall back to an unscoped scan).
    """
    candidates = [
        w
        for w in (windows or [])
        if isinstance(w, dict)
        and w.get("floating")
        and w.get("id") is not None
        and not is_chrome_window_dict(w, chrome_pid)
        and not is_terminal_window_dict(w)
    ]
    if not candidates:
        return None

    def _rank(win: dict[str, Any]) -> tuple[int, int]:
        title = str(win.get("name") or win.get("title") or "").strip().lower()
        file_title = any(hint in title for hint in _FILE_DIALOG_TITLE_HINTS)
        return (0 if file_title else 1, 0 if win.get("focused") else 1)

    return sorted(candidates, key=_rank)[0]


def is_chrome_window_dict(win: dict[str, Any] | None, chrome_pid: Any = None) -> bool:
    """Whether a Sway window dict is the Chrome window (pure): `app_id`/`window_class` or pid."""
    if not win:
        return False
    label = f"{win.get('app_id') or ''} {win.get('window_class') or ''}".lower()
    if any(k in label for k in ("chrome", "chromium")):
        return True
    if win.get("pid") is None or chrome_pid is None:
        return False
    try:
        return int(win.get("pid")) == int(chrome_pid)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return False


def resolve_observe_channel(
    *,
    req_mode: str | None,
    browser_running: bool,
    active_win: dict[str, Any] | None = None,
    target_win: dict[str, Any] | None = None,
    window_id: int | None = None,
    chrome_pid: Any = None,
    chrome_focused: bool | None = None,
    has_native_dialog_over_chrome: bool = False,
) -> str:
    """Pick the observe channel (pure): `"browser"` | `"native_text"` | `"other"`.

    Rules:
    * An explicit `window_id` naming a native window never routes to the
      browser (`native_text` for markdown/text, else `"other"` so the caller's
      desktop branching applies).
    * An explicit `window_id` naming Chrome routes markdown/text/browser to
      the browser even when a native window is focused.
    * Explicit `markdown`/`text` with a focused *non-Chrome* native window
      (and no explicit Chrome target) reads the native text channel, not a
      background Chrome tab.
    * `browser` mode always uses the browser channel; `auto` keeps the
      existing focus heuristic (`chrome_focused`, pid-aware when not given).
    `"other"` means the caller keeps its auto/desktop/ocr/visual branching.
    """
    mode = str(req_mode or "auto").strip().lower()
    if mode == "text":
        mode = "markdown"
    running = bool(browser_running)
    if window_id is not None and target_win is not None:
        if is_chrome_window_dict(target_win, chrome_pid):
            if mode in ("markdown", "browser"):
                return "browser" if running else "other"
        else:
            return "native_text" if mode == "markdown" else "other"
    active_is_native = active_win is not None and not is_chrome_window_dict(active_win, chrome_pid)
    if mode == "markdown" and active_is_native:
        return "native_text"
    if not running:
        return "other"
    if mode in ("markdown", "browser"):
        return "browser"
    if mode == "auto":
        focused = chrome_focused
        if focused is None:
            focused = active_win is None or is_chrome_window_dict(active_win, chrome_pid)
        if focused and not has_native_dialog_over_chrome:
            return "browser"
    return "other"


def filter_text_by_query(text: str, query: str | None) -> str:
    """Keep only native-text blocks matching `query` tokens (pure).

    Mirrors the browser markdown query filter: tokenise the query on word
    characters, keep blocks containing any token plus their section heading.
    Blocks are blank-line-separated paragraphs when present, else lines.
    No query (or no tokens) returns the text unchanged.
    """
    if not query:
        return text
    tokens = [t for t in re.findall(r"\w+", str(query).lower()) if t]
    if not tokens:
        return text
    if "\n\n" in text:
        blocks = text.split("\n\n")
        joiner = "\n\n"
    else:
        blocks = text.split("\n")
        joiner = "\n"
    kept: list[str] = []
    last_heading = ""
    for block in blocks:
        stripped = block.strip()
        if not stripped:
            continue
        is_heading = stripped.startswith("#")
        if is_heading:
            last_heading = block
        lowered = block.lower()
        if any(tok in lowered for tok in tokens):
            if is_heading:
                if not kept or kept[-1] != block:
                    kept.append(block)
            else:
                if last_heading and (not kept or kept[-1] != last_heading):
                    kept.append(last_heading)
                kept.append(block)
    return joiner.join(kept)


def css_viewport_point_to_physical(
    vx: float,
    vy: float,
    *,
    window_x: float = 0.0,
    window_y: float = 0.0,
    chrome_top_offset: float = 0.0,
    chrome_left_offset: float = 0.0,
    dpr: float = 1.0,
) -> tuple[float, float]:
    """Map a CSS-viewport point to physical screen px (pure).

    Physical = Sway content-rect origin + Chrome UI offset + CSS point * DPR
    (the same mapping as `CoordinateMapper.cdp_viewport_to_screen`).
    """
    scale = float(dpr) if dpr and float(dpr) > 0 else 1.0
    return (
        float(window_x) + float(chrome_left_offset or 0.0) + float(vx) * scale,
        float(window_y) + float(chrome_top_offset or 0.0) + float(vy) * scale,
    )


def _rect_intersection_area(a: Any, b: Any) -> float:
    try:
        ax, ay, aw, ah = (float(a[0]), float(a[1]), float(a[2]), float(a[3]))
        bx, by, bw, bh = (float(b[0]), float(b[1]), float(b[2]), float(b[3]))
    except (TypeError, ValueError, IndexError):
        return 0.0
    iw = max(0.0, min(ax + aw, bx + bw) - max(ax, bx))
    ih = max(0.0, min(ay + ah, by + bh) - max(ay, by))
    return iw * ih


def _rect_clipped_to(
    a: Any, b: Any
) -> tuple[float, float, float, float] | None:
    """Intersection rect `(x1, y1, x2, y2)` of `a` with `b`, or None (pure)."""
    try:
        ax, ay, aw, ah = (float(a[0]), float(a[1]), float(a[2]), float(a[3]))
        bx, by, bw, bh = (float(b[0]), float(b[1]), float(b[2]), float(b[3]))
    except (TypeError, ValueError, IndexError):
        return None
    x1, y1 = max(ax, bx), max(ay, by)
    x2, y2 = min(ax + aw, bx + bw), min(ay + ah, by + bh)
    if x2 <= x1 or y2 <= y1:
        return None
    return (x1, y1, x2, y2)


def _rect_union_area(rects: list[tuple[float, float, float, float]]) -> float:
    """Exact union area of axis-aligned `(x1, y1, x2, y2)` rects (pure).

    X-slab sweep: between consecutive distinct x edges the set of covering
    rects is constant, so each slab contributes width * (merged y-union).
    Control counts are bounded (observe cap), so the O(n^2) slab scan is cheap.
    Overlapping rects are counted once — unlike summing per-rect areas.
    """
    clean = [r for r in rects if r[2] > r[0] and r[3] > r[1]]
    if not clean:
        return 0.0
    xs = sorted({r[0] for r in clean} | {r[2] for r in clean})
    total = 0.0
    for x_lo, x_hi in zip(xs, xs[1:]):
        if x_hi <= x_lo:
            continue
        intervals = sorted((r[1], r[3]) for r in clean if r[0] <= x_lo and r[2] >= x_hi)
        if not intervals:
            continue
        union_y = 0.0
        cur_lo, cur_hi = intervals[0]
        for lo, hi in intervals[1:]:
            if lo > cur_hi:
                union_y += cur_hi - cur_lo
                cur_lo, cur_hi = lo, hi
            elif hi > cur_hi:
                cur_hi = hi
        union_y += cur_hi - cur_lo
        total += (x_hi - x_lo) * union_y
    return total


def normalize_observe_request(
    mode: str | None = None,
    scope: str | None = None,
    view: str | None = None,
) -> dict[str, Any]:
    """Normalize unified `observe` params (pure).

    `mode`: auto|markdown|browser|desktop|ocr|visual (`text` aliases markdown).
    `scope`/`view`: main|viewport|document|desktop. Defaults: markdown->main,
    browser->viewport, desktop->focused active window (internal scope "window");
    explicit scope="desktop" requests the cross-window overview.

    `scope_explicit` preserves whether the caller actually pinned a scope
    (a concrete `scope`, or a `view` in main|viewport|document|desktop)
    versus `scope` merely being the default resolved above. The browser
    channel needs that distinction: an unpinned `auto` request must reach
    the adapter as the `scope="auto"` sentinel so the adapter's
    auto->markdown selection can re-default to `main` instead of being
    stuck with the pre-resolved `viewport` default.
    """
    mode_in = str(mode or "auto").strip().lower()
    mode_alias = {"text": "markdown", "md": "markdown", "read": "markdown", "elements": "browser", "": "auto"}
    norm_mode = mode_alias.get(mode_in, mode_in)
    if norm_mode not in ("auto", "markdown", "browser", "desktop", "ocr", "visual"):
        norm_mode = "auto"
    scope_in = str(scope or "").strip().lower()
    view_in = str(view or "").strip().lower()
    explicit_scope = scope_in if scope_in in ("main", "viewport", "document", "desktop") else None
    if explicit_scope is None and view_in in ("main", "viewport", "document", "desktop"):
        explicit_scope = view_in
    if norm_mode == "auto" and view_in in ("text", "both"):
        norm_mode = "markdown"
    overview = explicit_scope == "desktop" and norm_mode in ("desktop", "auto")
    if explicit_scope is not None:
        resolved_scope = explicit_scope
    elif norm_mode == "markdown":
        resolved_scope = "main"
    elif norm_mode == "browser":
        resolved_scope = "viewport"
    elif norm_mode == "desktop":
        resolved_scope = "window"
    elif norm_mode in ("ocr", "visual"):
        resolved_scope = "window"
    else:  # auto
        resolved_scope = "viewport"
    resolved_view = view_in if view_in in ("main", "viewport", "document", "desktop") else "auto"
    if resolved_view == "auto" and resolved_scope in ("main", "viewport", "document"):
        resolved_view = resolved_scope
    return {
        "mode": norm_mode,
        "scope": resolved_scope,
        "view": resolved_view,
        "overview": bool(overview),
        "scope_explicit": explicit_scope is not None,
    }


def needs_visual_blind_spot(
    elements: list[UIElement],
    roi: list[int] | tuple[int, int, int, int] | None,
    *,
    top_exclude_px: int = 80,
    coverage_threshold: float = 0.03,
) -> dict[str, Any]:
    """Body-area coverage heuristic (pure): sparse AT-SPI coverage below the window
    title/menu/toolbar strip (~80px) means the real content is probably self-drawn
    (Electron/Qt/Wine) and needs OCR + icon-candidate supplement."""
    if roi is None or len(roi) != 4:
        body_roi: list[int] | None = None
        body_count = sum(1 for e in elements if e.role not in CONTAINER_ROLES)
        return {
            "trigger": body_count < 3,
            "coverage": 0.0,
            "body_count": body_count,
            "body_roi": None,
            "top_exclude_px": int(top_exclude_px),
        }
    rx, ry, rw, rh = (int(roi[0]), int(roi[1]), int(roi[2]), int(roi[3]))
    if rw <= 0 or rh <= 0:
        return {"trigger": True, "coverage": 0.0, "body_count": 0, "body_roi": None, "top_exclude_px": int(top_exclude_px)}
    body_y = ry + min(int(top_exclude_px), max(0, rh - 1)) if rh > int(top_exclude_px) else ry
    body_h = max(0, (ry + rh) - body_y)
    body_roi = [rx, body_y, rw, body_h]
    body_area = float(rw * body_h)
    clipped: list[tuple[float, float, float, float]] = []
    body_count = 0
    for el in elements:
        if el.role in CONTAINER_ROLES:
            continue
        rect = _rect_clipped_to(el.bbox_screen, body_roi)
        if rect is not None:
            body_count += 1
            clipped.append(rect)
    # Union (not sum): overlapping element bboxes must not double-count
    # coverage and overstate how much of the body is AT-SPI-covered.
    covered = _rect_union_area(clipped)
    coverage = min(1.0, covered / body_area) if body_area > 0 else 0.0
    trigger = body_area > 0 and (body_count == 0 or (coverage < float(coverage_threshold) and body_count < 8))
    return {
        "trigger": bool(trigger),
        "coverage": round(coverage, 5),
        "body_count": body_count,
        "body_roi": body_roi,
        "top_exclude_px": int(top_exclude_px),
    }


def cluster_ocr_paragraphs(elements: list[UIElement]) -> str:
    """Rebuild flowing text from OCR boxes by y-coordinate line/paragraph clustering (pure)."""
    items: list[tuple[float, float, float, str]] = []
    for el in elements:
        text = str(el.name or "").strip()
        if not text:
            continue
        bx, by, bw, bh = (float(el.bbox_screen[0]), float(el.bbox_screen[1]), float(el.bbox_screen[2]), float(el.bbox_screen[3]))
        items.append((by + bh * 0.5, bx, max(bh, 1.0), text))
    if not items:
        return ""
    items.sort(key=lambda it: (it[0], it[1]))
    lines: list[dict[str, Any]] = []
    for cy, bx, bh, text in items:
        if lines:
            cur = lines[-1]
            tol = max(8.0, 0.6 * max(cur["height"], bh))
            if abs(cy - cur["cy"]) <= tol:
                cur["parts"].append((bx, text))
                cur["height"] = max(cur["height"], bh)
                continue
        lines.append({"cy": cy, "height": bh, "parts": [(bx, text)]})
    paragraphs: list[str] = []
    current: list[str] = []
    prev_line: dict[str, Any] | None = None
    for line in lines:
        line_text = " ".join(t for _x, t in sorted(line["parts"], key=lambda p: p[0]))
        if prev_line is not None and current:
            gap = float(line["cy"]) - float(prev_line["cy"])
            if gap > 1.8 * max(float(prev_line["height"]), 1.0):
                paragraphs.append("\n".join(current))
                current = []
        current.append(line_text)
        prev_line = line
    if current:
        paragraphs.append("\n".join(current))
    return "\n\n".join(paragraphs)


def _native_element_key(el: UIElement) -> tuple[Any, ...]:
    handle = el.backend_handle or {}
    if not isinstance(handle, dict):
        handle = {}
    path = handle.get("atspi_path")
    if path:
        try:
            return ("path", tuple(path), el.role)
        except TypeError:
            return ("path", (str(path),), el.role)
    name_key = str(el.name or "").strip().lower()
    if str(el.role or "") == "icon_candidate":
        # Vision icon candidates share the empty name (`"icon"`) and carry
        # no AT-SPI path, so role+name alone would collide every icon onto
        # one diff key and drop all but the first. Prefer handle identity,
        # then position (bbox, else centre); position-less icons keep the
        # shared key and are preserved by occurrence order in the diff.
        for field in ("id", "element_id", "handle_id"):
            if handle.get(field) is not None:
                return ("icon-handle", str(handle.get(field)), name_key)
        coords: tuple[Any, ...] | None = None
        bbox = getattr(el, "bbox_screen", None)
        if bbox and len(bbox) == 4 and any(int(v) for v in bbox):
            coords = ("bbox", tuple(int(v) for v in bbox))
        else:
            center = getattr(el, "center", None)
            if center and len(center) == 2 and any(int(v) for v in center):
                coords = ("center", tuple(int(v) for v in center))
        if coords is not None:
            return ("icon", coords, name_key)
        return ("icon", name_key)
    return ("loose", el.role, name_key)


def diff_native_elements(
    base_elements: list[UIElement],
    current_elements: list[UIElement],
) -> tuple[list[str], dict[str, Any]]:
    """`+`/`~`/`-` diff of two native element lists, adapter-diff style (pure).

    Matching is occurrence-aware: base elements queue per key and each
    current element consumes the earliest queued predecessor with its
    key, so elements sharing one key (e.g. position-less icon
    candidates) are matched one-for-one in order and leftovers are all
    reported removed instead of collapsing onto a single entry.
    """
    base_map: dict[tuple[Any, ...], collections.deque[UIElement]] = {}
    for el in base_elements:
        base_map.setdefault(_native_element_key(el), collections.deque()).append(el)
    lines: list[str] = []
    added: list[str] = []
    changed: list[str] = []
    for el in current_elements:
        key = _native_element_key(el)
        line = daemon_compact_line(el)
        queue = base_map.get(key)
        prev = queue.popleft() if queue else None
        if prev is None:
            lines.append(f"+ {line}")
            added.append(line)
            continue
        if (
            (prev.name or "") != (el.name or "")
            or (str(prev.value or "")) != (str(el.value or ""))
            or list(prev.states or []) != list(el.states or [])
            or prev.role != el.role
        ):
            lines.append(f"~ {line}")
            changed.append(line)
    removed: list[str] = []
    for queue in base_map.values():
        for prev in queue:
            removed_line = daemon_compact_line(prev)
            lines.append(f"- {removed_line}")
            removed.append(removed_line)
    payload = {
        "added": added,
        "changed": changed,
        "removed": removed,
        "counts": {"added": len(added), "changed": len(changed), "removed": len(removed)},
    }
    return (lines, payload)


def normalize_verify_mode(op_name: str | None, verify: Any = None) -> str:
    """Resolve per-step verify mode; hover/scroll default to light (pure)."""
    v = str(verify or "").strip().lower()
    if v in ("full", "light", "none"):
        return v
    if str(op_name or "").strip().lower() in ("hover", "scroll", "scroll_to", "ui_action"):
        return "light"
    return "full"


def compute_snapshot_freshness(
    snapshot: Any,
    *,
    invalidated: bool = False,
    current_url: str | None = None,
    current_window_id: int | None = None,
    now_ts: float | None = None,
    snapshot_epoch: int | None = None,
    current_epoch: int | None = None,
) -> dict[str, Any]:
    """Snapshot age/staleness for `screenshot` responses (pure).

    Epoch rule (R10): the snapshot's creation epoch (explicit
    `snapshot_epoch`, else the snapshot record's `snapshot_epoch`/`epoch`
    attribute or `meta["snapshot_epoch"]`) is compared against the daemon's
    current `stale_snapshot_epoch`; a mismatch means a human-takeover
    hand-back happened after the snapshot was minted, so it is stale even
    when url/window/invalidated all look fresh. Snapshots without any epoch
    on record keep the pre-R10 behaviour (epoch check skipped, reported as
    `snapshot_epoch=None`) instead of a false stale.
    """
    snap_epoch: Any = snapshot_epoch
    if snap_epoch is None and snapshot is not None:
        snap_epoch = getattr(snapshot, "snapshot_epoch", None)
    if snap_epoch is None and snapshot is not None:
        snap_epoch = getattr(snapshot, "epoch", None)
    if snap_epoch is None and snapshot is not None:
        _meta = getattr(snapshot, "meta", None)
        if isinstance(_meta, dict):
            snap_epoch = _meta.get("snapshot_epoch", _meta.get("epoch"))
    if snapshot is None:
        return {
            "latest_observe_snapshot_id": None,
            "snapshot_age_ms": None,
            "snapshot_stale": True,
            "snapshot_epoch": snap_epoch,
        }
    ts = float(getattr(snapshot, "timestamp", 0.0) or 0.0)
    now = float(now_ts) if now_ts is not None else time.time()
    age_ms = int(max(0.0, (now - ts) * 1000.0)) if ts > 0 else None
    stale = bool(invalidated)
    if snap_epoch is not None and current_epoch is not None and int(snap_epoch) != int(current_epoch):
        stale = True
    snap_url = str(getattr(snapshot, "browser_state", {}).get("url") or "") if isinstance(getattr(snapshot, "browser_state", None), dict) else ""
    if current_url and snap_url and str(current_url) != snap_url:
        stale = True
    snap_win = getattr(snapshot, "active_window", {}) if isinstance(getattr(snapshot, "active_window", None), dict) else {}
    snap_wid = snap_win.get("id") if isinstance(snap_win, dict) else None
    if current_window_id is not None and snap_wid is not None and int(current_window_id) != int(snap_wid):
        stale = True
    return {
        "latest_observe_snapshot_id": getattr(snapshot, "snapshot_id", None),
        "snapshot_age_ms": age_ms,
        "snapshot_stale": stale,
        "snapshot_epoch": snap_epoch,
    }


def resolve_scroll_args(args: dict[str, Any]) -> dict[str, Any]:
    """Resolve scroll `unit`/`dx`/`dy` with the Phase-2 default `unit="viewport"` (pure)."""
    from ghostdesk.sandbox.input_client import normalize_scroll_unit

    raw_unit = args.get("unit")
    unit = normalize_scroll_unit(raw_unit) if str(raw_unit or "").strip() else "viewport"
    amount = args.get("amount")
    dx = args.get("dx")
    dy = args.get("dy")
    amount_x = args.get("amount_x")
    if amount is None and dx is None and dy is None and amount_x is None:
        amount = 0.8 if unit == "viewport" else 0.0
    dy_eff = amount if amount is not None else dy
    dx_eff = amount_x if amount_x is not None else dx
    return {"unit": unit, "dx": float(dx_eff or 0.0), "dy": float(dy_eff or 0.0)}


_NATIVE_ROLE_ALIASES = {"radio button": "radio", "check box": "checkbox", "text field": "textbox", "input": "textbox"}


def element_is_checked(el: UIElement) -> bool | None:
    if el.role in ("radio", "checkbox", "switch", "option"):
        return "checked" in (el.states or [])
    return None


def search_native_elements(
    elements: list[UIElement],
    *,
    text: str | None = None,
    pattern: str | None = None,
    role: str | None = None,
    checked: Any = "any",
    near_text: str | None = None,
    in_viewport: bool = False,
    screen_size: tuple[int, int] | list[int] | None = None,
) -> list[tuple[UIElement, dict[str, Any]]] | dict[str, Any]:
    """Whole-tree native search over already-collected elements (pure).

    Returns `(element, match_info)` pairs; `near_text` ranks by distance to the
    nearest anchor element whose name contains it. An invalid `pattern` is
    caught here (never raised) and returned as a structured error dict with
    `error_code="invalid_pattern"` and an empty result, so direct callers do
    not depend on entry-point pre-validation.
    """
    role_filter = _NATIVE_ROLE_ALIASES.get(str(role or "").strip().lower(), str(role or "").strip().lower())
    if isinstance(checked, bool):
        checked_filter: bool | None = checked
    else:
        cv = str(checked if checked is not None else "any").strip().lower()
        checked_filter = True if cv in ("true", "1", "yes", "checked", "on") else False if cv in ("false", "0", "no", "unchecked", "off") else None
    needle = str(text or "").strip().lower()
    compiled: re.Pattern[str] | None = None
    if pattern:
        try:
            compiled = re.compile(str(pattern), re.IGNORECASE)
        except re.error as exc:
            return {
                "ok": False,
                "error_code": "invalid_pattern",
                "error": f"Invalid pattern {pattern!r}: {exc}",
                "total": 0,
                "matches": [],
                "elements": [],
            }
    anchors: list[tuple[float, float]] = []
    if near_text:
        nlow = str(near_text).strip().lower()
        for el in elements:
            if nlow in str(el.name or "").lower():
                anchors.append((float(el.center[0]), float(el.center[1])))
    sw = int(screen_size[0]) if screen_size else 0
    sh = int(screen_size[1]) if len(screen_size or []) > 1 else 0
    results: list[tuple[UIElement, dict[str, Any]]] = []
    for el in elements:
        if role_filter and el.role != role_filter:
            continue
        el_checked = element_is_checked(el)
        if checked_filter is not None and (el_checked is None or bool(el_checked) != checked_filter):
            continue
        handle = el.backend_handle or {}
        group_path = list(handle.get("group_path") or [])
        context = " / ".join(str(g) for g in group_path) or str(handle.get("frame_title") or "")
        haystacks = [str(el.name or ""), str(el.value or ""), context]
        if needle and not any(needle in h.lower() for h in haystacks):
            continue
        if compiled is not None and not any(compiled.search(h) for h in haystacks):
            continue
        is_in_vp = "offscreen" not in (el.states or [])
        if sw > 0 and sh > 0:
            bx, by, bw, bh = el.bbox_screen
            is_in_vp = is_in_vp and bx + bw > 0 and by + bh > 0 and bx < sw and by < sh
        if in_viewport and not is_in_vp:
            continue
        distance: float | None = None
        if anchors:
            cx, cy = float(el.center[0]), float(el.center[1])
            distance = round(min(abs(cx - ax) + abs(cy - ay) for ax, ay in anchors), 2)
        info = {
            "role": el.role,
            "name": el.name,
            "value": el.value,
            "checked": el_checked,
            "context": context,
            "group_title": str(handle.get("group_title") or ""),
            "group_path": group_path,
            "bbox_screen": list(el.bbox_screen),
            "in_viewport": bool(is_in_vp),
            "distance_px": distance,
            "actions": list(handle.get("actions") or []),
        }
        results.append((el, info))
    if near_text and anchors:
        results.sort(key=lambda pair: (pair[1].get("distance_px") is None, float(pair[1].get("distance_px") or 0.0)))
    return results


def parse_http_window_id(value: Any) -> int | None:
    """Parse an HTTP body's `window_id` (pure): `None` stays `None`, numeric
    strings parse, anything else is a structured 400 — never a bare 500 from
    an unguarded `int(...)` conversion at the endpoint."""
    if value is None:
        return None
    if isinstance(value, bool):
        raise HTTPException(
            status_code=400,
            detail={"error_code": "invalid_window_id", "error": f"window_id must be an integer: {value!r}"},
        )
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=400,
            detail={"error_code": "invalid_window_id", "error": f"window_id must be an integer: {value!r}"},
        ) from exc


def allow_no_auth_from_env() -> bool:
    """Explicit local-development override for unauthenticated startup (pure)."""
    return str(os.environ.get("GHOSTDESK_ALLOW_NO_AUTH") or "").strip().lower() in ("1", "true", "yes")


def validate_daemon_token(token: str | None) -> str:
    """Fail closed on an empty daemon token (startup gate).

    An empty `GHOSTDESK_DAEMON_TOKEN` historically disabled every
    HTTP/WebSocket check (`_verify_token` returned `True` for any
    caller), silently exposing the full control plane. Startup now
    refuses an empty/whitespace token with a clear error naming the
    fix, unless `GHOSTDESK_ALLOW_NO_AUTH=1` explicitly opts into
    unauthenticated local development — in which case a loud WARNING
    is logged on every startup. Returns the token unchanged.
    """
    tok = str(token or "")
    if tok.strip():
        return tok
    if allow_no_auth_from_env():
        logger.warning(
            "WARNING: GHOSTDESK_DAEMON_TOKEN is empty and GHOSTDESK_ALLOW_NO_AUTH=1 "
            "allows startup with HTTP/WebSocket authentication DISABLED. "
            "This override is for local development only; never expose this "
            "daemon beyond loopback in this mode."
        )
        return tok
    raise RuntimeError(
        "Refusing to start the GhostDesk daemon with an empty GHOSTDESK_DAEMON_TOKEN: "
        "an empty token disables all HTTP/WebSocket authentication. "
        "Set GHOSTDESK_DAEMON_TOKEN to a non-empty secret, or — for local "
        "development only — set GHOSTDESK_ALLOW_NO_AUTH=1 to explicitly allow "
        "unauthenticated startup."
    )

