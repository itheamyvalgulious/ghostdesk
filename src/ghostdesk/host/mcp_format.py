"""Host-side pure formatting/normalization helpers (split from `mcp_tools`; re-exported there).

Result rendering (`_text_block`), token scrubbing, untrusted-content
sanitization/boundary escaping, `browser_eval`/`ui_find`/`verify` payload
normalization, and the token-budgeted compact observation formatter.
"""

from __future__ import annotations

import json
import re
from typing import Any

from ..models import UIElement, VerifyResult

MAX_OBSERVE_CHARS = 8800  # ~2.2k tokens hard budget for compact @eN table


def _text_block(payload: dict[str, Any] | str, is_error: bool = False) -> dict[str, Any]:
    text = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


_SENSITIVE_TOKEN_KEYS = (
    "lock_token",
    "claim_token",
    "access_token",
    "refresh_token",
    "client_secret",
    "daemon_token",
)

_TOKEN_SHAPE_RE = re.compile(
    r"(?i)\b(lock_token|claim_token|access_token|refresh_token|client_secret|daemon_token)"
    r"\b[\"']?\s*[:=]\s*(?:\"[^\"]*\"|'[^']*'|[^\s\"',}\]]+)"
)


def _scrub_token_text(text: Any, *values: Any) -> str:
    """Return `text` with credential plaintext removed (R17 error paths).

    Exact occurrences of any known token `values` in scope at the call
    site are replaced with `***`, and remaining `key=value` /
    `key: value` / `'key': 'value'` token-shaped fragments (e.g. an
    exception rendering a dict or the request args) are swept to
    `key=***`. Applied to every error/detail string the env-management
    handlers build from exception text, so a driver/daemon exception
    that happens to embed the presented lock token (or the freshly
    acquired one) cannot carry it into the error response, and from
    there into caller logs/transcripts. Successful responses keep the
    plan's return-token-exactly-once contract untouched.
    """
    scrubbed = "" if text is None else str(text)
    for value in values:
        if value:
            scrubbed = scrubbed.replace(str(value), "***")
    return _TOKEN_SHAPE_RE.sub(lambda m: f"{m.group(1)}=***", scrubbed)


def _sensitive_arg_values(args: dict[str, Any] | None) -> list[str]:
    """Collect plaintext credential values present in a tool-call arguments dict."""
    out: list[str] = []
    for key in _SENSITIVE_TOKEN_KEYS:
        val = (args or {}).get(key)
        if isinstance(val, str) and val:
            out.append(val)
    return out


def _normalize_verify_payload(raw: dict[str, Any]) -> dict[str, Any]:
    """Guarantee every interaction tool returns a complete Post-Action `VerifyResult`.

    URL fields keep the daemon's three-state semantics (`None` = never
    observed / unknown, `""` = observed empty page, string = observed URL):
    a missing key and an explicit `None` both report `None`, a string passes
    through unchanged. This is a reporting-layer passthrough only — `changed`
    is taken from the daemon as-is, never recomputed here. No host consumer
    requires `str` (the payload is JSON-rendered via `_text_block`; the
    reviewer sync only reads `needs_human*`), so no `str()` coercion is
    applied to the `None` sentinel at any downstream point.
    """
    v_in = raw.get("verify") if isinstance(raw.get("verify"), dict) else raw
    _url_before = v_in.get("url_before")
    _url_after = v_in.get("url_after")
    vr = VerifyResult(
        settled=bool(v_in.get("settled", True)),
        changed=bool(v_in.get("changed", False)),
        frame_diff_ratio=float(v_in.get("frame_diff_ratio", 0.0) or 0.0),
        settle_ms=int(v_in.get("settle_ms", 0) or 0),
        url_before=None if _url_before is None else str(_url_before),
        url_after=None if _url_after is None else str(_url_after),
        title_before=str(v_in.get("title_before", "") or ""),
        title_after=str(v_in.get("title_after", "") or ""),
        active_window_before=str(v_in.get("active_window_before", "") or ""),
        active_window_after=str(v_in.get("active_window_after", "") or ""),
        focused_before=str(v_in.get("focused_before", "") or ""),
        focused_after=str(v_in.get("focused_after", "") or ""),
        added_summary=list(v_in.get("added_summary") or []),
        removed_summary=list(v_in.get("removed_summary") or []),
        warnings=list(v_in.get("warnings") or []),
        needs_human=bool(v_in.get("needs_human", raw.get("needs_human", False))),
        needs_human_reason=str(v_in.get("needs_human_reason", raw.get("needs_human_reason", "")) or ""),
    )
    out = {k: v for k, v in raw.items() if k != "verify"}
    out["verify"] = vr.to_dict()
    return out


# --- Host-side second-pass cleaning for `browser_eval` results ----------------
# The daemon sanitizes + 12KB-caps the *serialized* eval result and wraps it in
# `[UNTRUSTED_PAGE_CONTENT]` markers, but non-string results (dict/list) also
# ride along in the structured `value` field unsanitized. Re-running the same
# cleaning here (invisible/bidi stripping, marker escaping, whitespace collapse,
# 12KB cap) before `_text_block` renders the payload as JSON text guarantees the
# host passthrough layer cannot reintroduce uncleaned page content.
BROWSER_EVAL_MAX_RESULT_CHARS = 12 * 1024
_BROWSER_EVAL_INVISIBLE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_UNTRUSTED_OPEN_MARKER = "[UNTRUSTED_PAGE_CONTENT]"
_UNTRUSTED_CLOSE_MARKER = "[/UNTRUSTED_PAGE_CONTENT]"


def _sanitize_untrusted_string(text: Any, max_len: int | None = None) -> str:
    """Mirror the sandbox `sanitize_untrusted_text` for one leaf string (pure)."""
    cleaned = _BROWSER_EVAL_INVISIBLE_RE.sub("", "" if text is None else str(text))
    cleaned = cleaned.replace(_UNTRUSTED_CLOSE_MARKER, "[/UNTRUSTED_ESCAPED]")
    cleaned = cleaned.replace(_UNTRUSTED_OPEN_MARKER, "[UNTRUSTED_ESCAPED]")
    # Keep mirror parity with the sandbox sanitize (PAGE + SCREEN markers).
    cleaned = cleaned.replace("[/UNTRUSTED_SCREEN_CONTENT]", "[/UNTRUSTED_SCREEN_ESCAPED]")
    cleaned = cleaned.replace(
        "[BEGIN_UNTRUSTED_SCREEN_CONTENT]", "[BEGIN_UNTRUSTED_SCREEN_ESCAPED]"
    )
    cleaned = cleaned.replace(
        "[END_UNTRUSTED_SCREEN_CONTENT]", "[END_UNTRUSTED_SCREEN_ESCAPED]"
    )
    cleaned = cleaned.replace("[UNTRUSTED_SCREEN_CONTENT]", "[UNTRUSTED_SCREEN_ESCAPED]")
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:max_len] if max_len is not None else cleaned


def _sanitize_untrusted_value(value: Any, max_string_len: int | None = None) -> Any:
    """Recursively sanitize every string leaf/key of a JSON-shaped value (pure)."""
    if isinstance(value, str):
        return _sanitize_untrusted_string(value, max_string_len)
    if isinstance(value, list):
        return [_sanitize_untrusted_value(item, max_string_len) for item in value]
    if isinstance(value, tuple):
        return [_sanitize_untrusted_value(item, max_string_len) for item in value]
    if isinstance(value, dict):
        return {
            _sanitize_untrusted_string(str(key)): _sanitize_untrusted_value(item, max_string_len)
            for key, item in value.items()
        }
    if value is None or isinstance(value, bool) or isinstance(value, (int, float)):
        return value
    return _sanitize_untrusted_string(str(value), max_string_len)


def _rewrap_browser_eval_text(text: Any) -> tuple[str, bool]:
    """Sanitize + cap the inner text of a wrapped result, then re-wrap canonically."""
    raw = str(text or "")
    inner = raw.strip()
    if inner.startswith(_UNTRUSTED_OPEN_MARKER):
        inner = inner[len(_UNTRUSTED_OPEN_MARKER) :].lstrip("\n")
    if inner.endswith(_UNTRUSTED_CLOSE_MARKER):
        inner = inner[: -len(_UNTRUSTED_CLOSE_MARKER)].rstrip("\n")
    cleaned = _sanitize_untrusted_string(inner)
    truncated = len(cleaned) > BROWSER_EVAL_MAX_RESULT_CHARS
    capped = cleaned[:BROWSER_EVAL_MAX_RESULT_CHARS]
    return (f"{_UNTRUSTED_OPEN_MARKER}\n{capped}\n{_UNTRUSTED_CLOSE_MARKER}", truncated)


def _normalize_browser_eval_result(raw: dict[str, Any]) -> dict[str, Any]:
    """Second-pass clean a daemon `browser_eval` payload before text rendering (pure).

    Every string leaf (including nested dict/list `value` payloads and
    `exception_details`) is stripped of invisible/bidi characters, has spoofed
    untrusted-content markers escaped, and is whitespace-collapsed. The
    structured `value` is serialized-checked against the 12KB cap: oversized
    values are replaced by their sanitized serialized text truncated to the
    cap (with `truncated`/`original_result_chars` updated). `result_text` is
    the sole text payload and is re-wrapped canonically from sanitized inner
    text; a missing `result_text` on success is rebuilt from the cleaned
    value. Host exit contract (R14): whenever the final `result_text` is a
    non-empty string the bare structured `value` carrier is dropped, so the
    payload leaving the host carries exactly one isolated text payload
    (the adapter layer still emits `value`; only the host exit is收口).
    The legacy duplicate carrier field is dropped if present so exactly one
    text payload survives.
    """
    if not isinstance(raw, dict):
        return {"ok": False, "error_code": "eval_failed", "error": "browser_eval returned a non-dict result"}
    out: dict[str, Any] = {}
    for key, val in raw.items():
        # exception_details text is diagnostic only; cap its leaves tighter.
        leaf_cap = 2000 if str(key) == "exception_details" else None
        out[str(key)] = _sanitize_untrusted_value(val, leaf_cap)

    # Drop the legacy duplicate text carrier if a daemon ever sends it:
    # `result_text` is the only text payload downstream consumers read.
    out.pop("wrapped_result", None)

    truncated_any = bool(out.get("truncated"))
    if isinstance(raw.get("result_text"), str):
        wrapped, trunc = _rewrap_browser_eval_text(raw["result_text"])
        out["result_text"] = wrapped
        truncated_any = truncated_any or trunc
    elif "result_text" in out:
        del out["result_text"]

    if "value" in out:
        val = out["value"]
        if isinstance(val, str):
            serialized = val
        else:
            try:
                serialized = json.dumps(val, ensure_ascii=False)
            except (TypeError, ValueError):
                serialized = _sanitize_untrusted_string(str(val))
        if len(serialized) > BROWSER_EVAL_MAX_RESULT_CHARS:
            out["value"] = serialized[:BROWSER_EVAL_MAX_RESULT_CHARS]
            truncated_any = True
            try:
                original = int(out.get("original_result_chars") or 0)
            except (TypeError, ValueError):
                original = 0
            out["original_result_chars"] = max(original, len(serialized))

    if out.get("ok") and "value" in out and not isinstance(out.get("result_text"), str):
        val = out["value"]
        serialized = val if isinstance(val, str) else json.dumps(val, ensure_ascii=False)
        capped = serialized[:BROWSER_EVAL_MAX_RESULT_CHARS]
        out["result_text"] = f"{_UNTRUSTED_OPEN_MARKER}\n{capped}\n{_UNTRUSTED_CLOSE_MARKER}"
        truncated_any = truncated_any or len(serialized) > BROWSER_EVAL_MAX_RESULT_CHARS

    # Host exit收口 (R14): a present, non-empty `result_text` is the single
    # isolated text payload; the bare `value` duplicate (which would
    # otherwise double-expose the same page content, bounded only by its
    # own 12KB cap) never leaves the host. This also covers the rebuilt
    # path above, where `result_text` was just synthesized from `value`.
    if isinstance(out.get("result_text"), str) and out["result_text"]:
        out.pop("value", None)

    if truncated_any:
        out["truncated"] = True
    return out


def _wrap_untrusted_page_text(body: str) -> str:
    """Wrap page-derived text in the canonical untrusted-content boundary.

    Reuses the sandbox `wrap_untrusted_page_block` when importable; falls
    back to the identical marker format (host processes must not gain a hard
    dependency on the sandbox browser stack just to render a boundary).
    """
    try:
        from ..sandbox.browser.adapter import wrap_untrusted_page_block

        return wrap_untrusted_page_block(body)
    except Exception:
        return f"{_UNTRUSTED_OPEN_MARKER}\n{body}\n{_UNTRUSTED_CLOSE_MARKER}"


_UI_FIND_PAGE_KEYS = ("matches", "elements")


def _ui_find_page_texts(raw: dict[str, Any]) -> list[str]:
    """Collect every page-derived string leaf from a `ui_find` payload."""
    texts: list[str] = []

    def _collect(value: Any) -> None:
        if isinstance(value, str):
            texts.append(value)
        elif isinstance(value, dict):
            for item in value.values():
                _collect(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                _collect(item)

    for key in _UI_FIND_PAGE_KEYS:
        _collect(raw.get(key))
    return texts


def _normalize_ui_find_result(raw: dict[str, Any]) -> dict[str, Any]:
    """Second-pass clean a daemon `ui_find` payload (pure; mirrors browser_eval).

    The page-derived subtrees (`matches`/`elements`, including nested
    `nearby_controls` names and `backend_handle` values) and the top-level
    caller-echo `query` subtree are recursively sanitized to the same
    calibre: invisible/bidi characters stripped, spoofed untrusted markers
    escaped, whitespace collapsed. Numeric/boolean values (and
    None/structure references) are preserved as-is; string fields are
    cleaned — including synthetic `ref`/`role` values inside
    `matches`/`elements` when they contain invisible characters — so the
    payload stays machine-readable inside the boundary. A legitimate caller
    query (no invisible/marker characters or extra whitespace) is unchanged
    by this cleaning.
    """
    out = dict(raw)
    for key in (*_UI_FIND_PAGE_KEYS, "query"):
        if key in out:
            out[key] = _sanitize_untrusted_value(out[key])
    if isinstance(out.get("warnings"), list):
        out["warnings"] = [_sanitize_untrusted_string(w) for w in out["warnings"]]
    return out


def _escape_screen_boundary_markers(text: str) -> str:
    """Escape forged SCREEN boundary markers in rendered observation text (idempotent).

    Depth-second-layer counterpart of the sandbox/models escaping: applied to
    the whole host-rendered body (header, section/coverage lines, element or
    text lines — including daemon-supplied `compact_table` group/section and
    diff lines that bypass `sanitize_untrusted_text`/`compact_line`) *before*
    the host adds its own `[BEGIN_UNTRUSTED_SCREEN_CONTENT]` /
    `[END_UNTRUSTED_SCREEN_CONTENT]` wrap, so the final text always contains
    exactly one real boundary pair. Already-escaped `*_SCREEN_ESCAPED` forms
    contain no literal marker and pass through unchanged.
    """
    if not text:
        return text
    return (
        text.replace("[/UNTRUSTED_SCREEN_CONTENT]", "[/UNTRUSTED_SCREEN_ESCAPED]")
        .replace("[BEGIN_UNTRUSTED_SCREEN_CONTENT]", "[BEGIN_UNTRUSTED_SCREEN_ESCAPED]")
        .replace("[END_UNTRUSTED_SCREEN_CONTENT]", "[END_UNTRUSTED_SCREEN_ESCAPED]")
        .replace("[UNTRUSTED_SCREEN_CONTENT]", "[UNTRUSTED_SCREEN_ESCAPED]")
    )


def format_compact_observation(raw: dict[str, Any], max_elements: int = 120) -> str:
    """Format an ObservationSnapshot dict into a strict ~1k-3k token text summary."""
    snap_id = raw.get("snapshot_id", "snap_0")
    mode_used = raw.get("mode_used", "auto")
    ctrl_mode = raw.get("control_mode", "standalone")
    screen = raw.get("screen_size") or [1920, 1080]
    awin = raw.get("active_window") or {}
    bstate = raw.get("browser_state") or {}
    needs_human = bool(raw.get("needs_human", False))
    nh_reason = str(raw.get("needs_human_reason", "") or "")

    header_lines = [
        f"snapshot_id: {snap_id} | mode: {mode_used} | control: {ctrl_mode} | screen: {screen[0]}x{screen[1]}",
    ]
    if awin:
        header_lines.append(
            f"active_window: app_id={awin.get('app_id', '')!r} title={str(awin.get('title', ''))[:100]!r}"
        )
    if bstate:
        header_lines.append(
            f"browser: url={str(bstate.get('url', ''))[:180]!r} title={str(bstate.get('title', ''))[:100]!r} "
            f"tab={bstate.get('active_tab_id', '')}"
        )
    if needs_human:
        header_lines.append(f"NEEDS_HUMAN: true ({nh_reason})")

    raw_elements = raw.get("elements") or []
    meta_obj = raw.get("meta") if isinstance(raw.get("meta"), dict) else {}
    meta_text_raw = meta_obj.get("text") if isinstance(meta_obj, dict) else None
    text_meta: dict[str, Any] = meta_text_raw if isinstance(meta_text_raw, dict) else {}
    _early_coverage: dict[str, Any] = {}
    if isinstance(meta_obj.get("coverage"), dict) and meta_obj.get("coverage"):
        _early_coverage = meta_obj["coverage"]  # type: ignore[assignment]
    elif isinstance(bstate, dict) and isinstance(bstate.get("coverage"), dict):
        _early_coverage = bstate["coverage"] or {}
    _mode_str = str(mode_used or "").lower()
    # Markdown/text snapshots are text mode even when `meta.text` is empty
    # (e.g. a query matching 0 blocks): key presence counts, not truthiness.
    is_text_mode = bool(
        _mode_str.endswith("text")
        or "markdown" in _mode_str
        or _mode_str == "md"
        or meta_text_raw is not None
        or str(_early_coverage.get("mode") or "").lower() == "markdown"
    )

    compact_lines: list[str] = []
    _compact_table_text = str(raw.get("compact_table") or "")
    _zero_matched_text = is_text_mode and (
        next(
            (
                src[k]
                for src in (text_meta, _early_coverage)
                for k in ("blocks_matched", "matched_blocks")
                if k in src
            ),
            None,
        )
        == 0
    )
    if _zero_matched_text:
        # Markdown query matched 0 blocks: keep the empty-text rendering
        # (never fall back to an elements listing or a stray table).
        pass
    elif _compact_table_text.strip():
        # Priority: the daemon-rendered `compact_table` wins whenever it is
        # non-empty (all modes) — browser grouping/`|SCROLL|` lines, desktop
        # `##` sections + `actions=`, and diff `+`/`~`/`-` lines exist only
        # there and are lost if elements are re-flattened via `compact_line`.
        # The R9 SCREEN-boundary escaping below still applies to the whole
        # rendered body. Let the MAX_OBSERVE_CHARS budget (not a line-count
        # cap) truncate, matching the former text-mode branch.
        for ln in _compact_table_text.splitlines():
            compact_lines.append(ln)
    elif is_text_mode and (isinstance(meta_text_raw, str) or text_meta.get("text")):
        text_body = meta_text_raw if isinstance(meta_text_raw, str) else str(text_meta.get("text") or "")
        for ln in text_body.splitlines():
            compact_lines.append(ln)
    else:
        for item in raw_elements[: max(1, min(max_elements, 250))]:
            if isinstance(item, UIElement):
                compact_lines.append(item.compact_line())
            elif isinstance(item, dict):
                elem = UIElement(
                    ref=str(item.get("ref", "@e0")),
                    source=str(item.get("source", "cdp_ax")),
                    role=str(item.get("role", "generic")),
                    name=str(item.get("name", "")),
                    value=item.get("value"),
                    states=list(item.get("states") or []),
                    bbox_screen=list(item.get("bbox_screen") or [0, 0, 0, 0]),
                    bbox_viewport=item.get("bbox_viewport"),
                    center=list(item.get("center") or [0, 0]),
                    confidence=float(item.get("confidence", 1.0)),
                )
                compact_lines.append(elem.compact_line())

    header = "\n".join(header_lines)
    body_lines: list[str] = []
    used_chars = len(header) + 120
    truncated = 0
    for idx, ln in enumerate(compact_lines):
        if used_chars + len(ln) + 1 > MAX_OBSERVE_CHARS:
            truncated = len(compact_lines) - idx
            if is_text_mode:
                # Fill the remaining budget with a slice of the oversized line
                # so the text_offset hint below actually advances.
                remaining = MAX_OBSERVE_CHARS - used_chars - 1
                if remaining > 0:
                    body_lines.append(ln[:remaining])
                    used_chars += remaining + 1
            break
        body_lines.append(ln)
        used_chars += len(ln) + 1

    # Shown count excludes any "... omitted" notice line appended below.
    shown_n = len(body_lines)
    shown_chars = len("\n".join(body_lines))

    coverage: dict[str, Any] = {}
    if isinstance(meta_obj.get("coverage"), dict) and meta_obj.get("coverage"):
        coverage = meta_obj["coverage"]  # type: ignore[assignment]
    elif isinstance(bstate, dict) and isinstance(bstate.get("coverage"), dict):
        coverage = bstate["coverage"] or {}
    total_true = coverage.get("total_candidates") if isinstance(coverage, dict) else None

    if is_text_mode:
        try:
            text_offset = int(text_meta.get("offset") or 0)
        except (TypeError, ValueError):
            text_offset = 0
        text_total = text_meta.get("total_chars")
        if text_total is None:
            text_total = text_meta.get("total") or text_meta.get("chars") or text_meta.get("length")
        if text_total is None and isinstance(meta_text_raw, str):
            text_total = len(meta_text_raw)
        if text_total is None and text_meta.get("text"):
            text_total = len(str(text_meta.get("text") or ""))
        if text_total is None:
            text_total = len(str(raw.get("compact_table") or ""))
        try:
            text_end = int(
                text_meta.get("next_offset") or text_meta.get("end") or (text_offset + shown_chars)
            )
        except (TypeError, ValueError):
            text_end = text_offset + shown_chars
        has_more_text = False
        try:
            has_more_text = text_total is not None and int(text_total) > text_end  # type: ignore[arg-type]
        except (TypeError, ValueError):
            has_more_text = False
        if truncated > 0 or text_meta.get("truncated") or has_more_text:
            next_offset = text_end
            body_lines.append(
                f'... (text truncated; call observe(mode="markdown", offset={next_offset}) to continue)'
            )
        section_header = f"text ({text_total} chars, showing {text_offset}..{text_end}):"
        _blocks_total = next(
            (src[k] for src in (text_meta, coverage) for k in ("blocks_total", "total_blocks") if k in src),
            None,
        )
        _blocks_matched = next(
            (src[k] for src in (text_meta, coverage) for k in ("blocks_matched", "matched_blocks") if k in src),
            None,
        )
        if _blocks_total is None and _blocks_matched is None and shown_chars == 0:
            _blocks_total, _blocks_matched = 0, 0
        if _blocks_total is not None or _blocks_matched is not None:
            section_header = (
                f"text ({text_total} chars, showing {text_offset}..{text_end}; "
                f"total_blocks={_blocks_total if _blocks_total is not None else 0}, "
                f"blocks_matched={_blocks_matched if _blocks_matched is not None else 0}):"
            )
    else:
        if truncated > 0:
            body_lines.append(f"... ({truncated} additional elements omitted to fit 3k token budget)")
        total_display = total_true if total_true is not None else (len(raw_elements) or len(compact_lines))
        truncated_part = ""
        if coverage and isinstance(coverage, dict) and "truncated" in coverage:
            truncated_part = f", coverage truncated candidates={coverage.get('truncated')}"
        section_header = f"elements ({shown_n} shown / {total_display} total{truncated_part}):"

    coverage_line = ""
    if coverage and isinstance(coverage, dict):
        parts: list[str] = []
        for key, label in (
            ("in_viewport_candidates", "in_viewport"),
            ("doc_height", "doc_height"),
            ("scroll_y", "scroll_y"),
            ("skipped_frames", "skipped_frames"),
        ):
            if key in coverage:
                parts.append(f"{label}={coverage.get(key)}")
        coverage_line = ("coverage: " + " ".join(parts)) if parts else ""

    if body_lines:
        elements_section = "\n".join(body_lines)
    elif is_text_mode:
        elements_section = "(no text blocks matched)"
    else:
        elements_section = "(no interactive elements detected)"
    header_block = f"{section_header}\n{coverage_line}" if coverage_line else section_header
    # Observe-scoped guidance, emitted only when this snapshot actually trimmed
    # candidates (so routine observations stay token-lean).
    observe_note = ""
    if not is_text_mode:
        cov_truncated = 0
        try:
            cov_truncated = int(coverage.get("truncated") or 0) if isinstance(coverage, dict) else 0
        except (TypeError, ValueError):
            cov_truncated = 0
        has_offscreen = any("[offscreen]" in ln for ln in body_lines)
        if truncated > 0 or cov_truncated > 0 or has_offscreen:
            observe_note = (
                "\n[NOTE: this snapshot is viewport/budget-trimmed — scroll then re-observe for the next "
                "screen, use view=\"document\" to include offscreen controls, or observe(mode=\"markdown\") "
                "to read the full page text. Refs are valid only for this snapshot_id.]"
            )
    # Escape forged SCREEN markers in the fully rendered body first (header,
    # section/coverage lines and element/text lines alike), then add the one
    # real boundary pair — the escape never applies to the boundary added here.
    return (
        f"{_escape_screen_boundary_markers(header)}\n"
        f"{_escape_screen_boundary_markers(header_block)}\n"
        "[BEGIN_UNTRUSTED_SCREEN_CONTENT]\n"
        f"{_escape_screen_boundary_markers(elements_section)}\n"
        "[END_UNTRUSTED_SCREEN_CONTENT]"
        f"{observe_note}"
    )
