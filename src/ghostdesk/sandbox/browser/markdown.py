"""Markdown rendering of a `PageDomIndex` (pure, zero-JS).

Authoritative home of `render_page_markdown`, its pure helpers
(`_markdown_escape`, `_paginate_text_lines`) and the multiset line diff
`_diff_markdown_lines` formerly a `BrowserAdapter` staticmethod (the
adapter keeps a `staticmethod` alias to this function for compatibility).
Depends on `dom_index` for the page model/constants and on `eval` for
untrusted-text sanitizers; never imports `adapter`.
"""

from __future__ import annotations

import collections
import math
import re
from typing import Any, Callable

from ghostdesk.sandbox.browser.dom_index import HEADING_TAGS, MARKDOWN_BLOCK_TAGS, PageDomIndex
from ghostdesk.sandbox.browser.eval import _escape_untrusted_boundary_markers, sanitize_untrusted_text

_SKIP_RENDER_TAGS = frozenset(
    {"SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE", "HEAD", "META", "LINK", "TITLE"}
)


def _markdown_escape(text: str) -> str:
    """Escape table-breaking pipes and collapse whitespace inside a rendered fragment."""
    return sanitize_untrusted_text(text, 4000).replace("|", "\\|")


# Lightweight pure-Python BM25 for `observe(mode="markdown", query=...)`.
# Same idea as Crawl4AI's `BM25ContentFilter` (document-frequency IDF over the
# candidate blocks + block-length normalization) but dependency-free
# (`math.log` only) and order-preserving: blocks are scored, zero-score blocks
# are dropped, and the survivors keep their document order so the rendered
# page stays readable instead of being re-ranked into an unreadable soup.
_BM25_K1 = 1.2
_BM25_B = 0.75


def _bm25_tokenize(text: str) -> list[str]:
    """Lowercased `\\w+` word tokens (matches the previous substring matcher's alphabet)."""
    return [t for t in re.findall(r"\w+", str(text).lower()) if t]


def _bm25_block_scores(blocks: list[str], query_tokens: list[str]) -> list[float]:
    """BM25 relevance of each block for `query_tokens` (`k1=1.2`, `b=0.75`).

    IDF is computed across the candidate blocks themselves (positive-smoothed
    `log(1 + (N - df + 0.5) / (df + 0.5))`, so a term present in every block
    still scores above zero instead of going negative), and the per-block
    length normalization (`b=0.75`) keeps a short focused block ahead of a
    long block that happens to mention the term once. A block scores exactly
    `0.0` when no query token occurs in it, which is the filter predicate.
    """
    tokenized = [_bm25_tokenize(b) for b in blocks]
    total = len(tokenized)
    if total == 0 or not query_tokens:
        return [0.0] * total
    doc_freq: dict[str, int] = dict.fromkeys(query_tokens, 0)
    for toks in tokenized:
        present = set(toks)
        for token in query_tokens:
            if token in present:
                doc_freq[token] += 1
    avg_len = sum(len(toks) for toks in tokenized) / total
    idf = {
        token: math.log(1.0 + (total - df + 0.5) / (df + 0.5))
        for token, df in doc_freq.items()
    }
    scores: list[float] = []
    for toks in tokenized:
        doc_len = len(toks)
        if not doc_len:
            scores.append(0.0)
            continue
        # Never divide by zero on a corpus of empty blocks.
        length_norm = _BM25_K1 * (
            1.0 - _BM25_B + _BM25_B * (doc_len / avg_len if avg_len else 0.0)
        )
        counts = collections.Counter(toks)
        score = 0.0
        for token in query_tokens:
            tf = counts.get(token, 0)
            if not tf:
                continue
            score += idf[token] * (tf * (_BM25_K1 + 1.0)) / (tf + length_norm)
        scores.append(score)
    return scores


def _paginate_text_lines(
    text_lines: list[str], offset: int = 0, max_chars: int = 6000
) -> dict[str, Any]:
    """Block-aware pagination of whole lines (shared by markdown + markdown-diff).

    Consecutive list items / table rows stay tight (single newline);
    paragraphs and headings get a blank line between them. Returns the page
    text plus `total_chars` / `next_offset` / `truncated` meta on exactly the
    same offset口径 as the non-diff markdown path.
    """
    lines_in = [str(ln) for ln in text_lines]

    def _separator(prev: str | None, cur: str) -> int:
        if prev is None:
            return 0
        tight = ("- ", "* ", "|", "> ")
        if prev.lstrip().startswith(tight) and cur.lstrip().startswith(tight):
            return 1
        return 2

    starts: list[int] = []
    seps: list[int] = []
    pos = 0
    for idx, text in enumerate(lines_in):
        starts.append(pos)
        prev_text = lines_in[idx - 1] if idx > 0 else None
        sep_before = _separator(prev_text, text)
        seps.append(sep_before)
        pos += sep_before + len(text)
    total_chars = pos
    off = max(0, int(offset or 0))
    limit = max(0, int(max_chars or 0))
    if not lines_in:
        return {
            "text": "",
            "total_chars": 0,
            "offset": off,
            "max_chars": limit,
            "truncated": False,
            "next_offset": None,
            "line_count": 0,
            "lines_returned": 0,
        }
    start_line = len(lines_in)
    for idx, line_start in enumerate(starts):
        if line_start + len(lines_in[idx]) > off:
            start_line = idx
            break
    out_lines: list[str] = []
    used = 0
    end_line = start_line
    for idx in range(start_line, len(lines_in)):
        sep = seps[idx] if out_lines else 0
        line_len = len(lines_in[idx]) + sep
        if out_lines and used + line_len > limit:
            break
        out_lines.append(lines_in[idx])
        used += line_len
        end_line = idx + 1
        if used >= limit:
            break
    out_text = ""
    for idx, line in enumerate(out_lines):
        if idx == 0:
            out_text = line
        else:
            out_text += ("\n" if seps[start_line + idx] == 1 else "\n\n") + line
    return {
        "text": out_text,
        "total_chars": total_chars,
        "offset": off,
        "max_chars": limit,
        "truncated": end_line < len(lines_in),
        "next_offset": starts[end_line] if end_line < len(lines_in) else None,
        "line_count": len(lines_in),
        "lines_returned": end_line - start_line,
    }


def render_page_markdown(
    index: PageDomIndex,
    *,
    scope: str = "main",
    viewport: tuple[float, float] | None = None,
    query: str | None = None,
    include_controls: bool = True,
    ref_factory: Callable[[dict[str, Any]], str] | None = None,
    offset: int = 0,
    max_chars: int = 6000,
) -> dict[str, Any]:
    """Render a `PageDomIndex` into structured Markdown blocks (pure, zero-JS).

    * ``scope="main"`` prunes boilerplate (nav/aside/header/footer, landmark roles, fixed/sticky
      nav bars, high-link-density directory lists) and restricts to `<main>`/`role=main` when that
      covers most of the visible text.
    * ``scope="document"`` keeps boilerplate but still hides visually hidden bait subtrees.
    * ``scope="viewport"`` additionally drops blocks outside ``viewport=(top_doc_y, bottom_doc_y)``.
    * ``query`` keeps only blocks with positive BM25 relevance to the query tokens
      (`k1=1.2`, `b=0.75` IDF + length normalization; plus their section heading),
      preserving document order so the result stays readable.
    * ``include_controls`` inlines live form state and `@eN` handles via ``ref_factory``.
    * ``offset``/``max_chars`` paginate on whole-block (line) boundaries.
    """
    controls = index.controls() if include_controls else {}
    boilerplate = index.boilerplate_roots() if scope != "document" else set()
    text_cap = max(1200, int(max_chars or 0))
    lines: list[dict[str, Any]] = []
    consumed_emit: set[int] = set()

    # R20 item 5: two-stage ref allocation. The walk below emits these
    # placeholders instead of calling `ref_factory` (which registers into the
    # caller's snapshot registry); real refs are allocated only after the
    # query/viewport filters have chosen the surviving lines, in output
    # order. Filtered-out controls therefore never enter the registry and
    # surviving refs stay consecutive (no numbering gaps).
    _placeholder_re = re.compile(r"GHOSTREFPH(\d+)X")
    _placeholder_specs: list[dict[str, Any]] = []
    _placeholder_by_key: dict[int, str] = {}

    def _placeholder_ref(spec: dict[str, Any]) -> str:
        key = int(spec.get("emit_bid") or spec.get("backend_node_id") or 0)
        if key:
            existing = _placeholder_by_key.get(key)
            if existing:
                return existing
        token = f"GHOSTREFPH{len(_placeholder_specs)}X"
        _placeholder_specs.append(spec)
        if key:
            _placeholder_by_key[key] = token
        return token

    heading_level = {tag: i for i, tag in enumerate(HEADING_TAGS, start=1)}

    def _rect_for(bid: int | None) -> tuple[float, float]:
        rect = index.doc_rect(bid) if bid is not None else None
        if not rect:
            return (0.0, 0.0)
        return (float(rect[1]), float(rect[1]) + float(rect[3]))

    def emit(text: str, bid: int | None = None, prefix: str = "") -> None:
        # Central choke point for every rendered line: forged boundary
        # markers are escaped here even if a producer path forgot to
        # sanitize (whitespace-preserving; `<pre>` keeps its newlines).
        body = _escape_untrusted_boundary_markers(text.strip("\n").strip())
        if not body:
            return
        y0, y1 = _rect_for(bid)
        lines.append({"text": f"{prefix}{body}", "y0": y0, "y1": y1})

    def _control_display_name(spec: dict[str, Any]) -> str:
        # "(unnamed)" is the controls() placeholder for an empty name: rendering
        # it would leave a trailing empty-name segment on the token line.
        name = str(spec.get("name") or "").strip()
        return "" if name == "(unnamed)" else name

    def _is_duplicate_of_prev_consumed_control(parent_bid: int, child_bid: int, rendered_text: str) -> bool:
        """True when `child_bid` is a pure duplicate of the control just consumed.

        A bare control (`<input value="True">True`) renders its option word via
        the control token; the following same-name text sibling must not render
        it a second time. Only the nearest preceding meaningful sibling (itself
        or a consumed control inside it) counts, and only an exact whole-text
        match — genuine prose mentioning the same word is never suppressed.
        """
        txt = rendered_text.strip()
        if not txt:
            return False
        siblings = index.children_of(parent_bid)
        if child_bid not in siblings:
            return False
        idx = siblings.index(child_bid)
        prev: int | None = None
        for cand in reversed(siblings[:idx]):
            if index.node_tag(cand) == "BR":
                continue
            if (
                index.node_type.get(cand) == 3
                or index.node_tag(cand).upper() == "#TEXT"
            ) and not str(
                index.node_value.get(cand, "")
            ).strip():
                continue
            prev = cand
            break
        if prev is None:
            return False
        for pb in [prev, *index.descendants(prev, limit=64)]:
            if pb not in consumed_emit:
                continue
            spec = controls.get(pb)
            if spec is None:
                spec = next((s for s in controls.values() if s.get("backend_node_id") == pb), None)
                if spec is None:
                    continue
            candidates = {_control_display_name(spec), str(spec.get("value") or "").strip()}
            if txt in candidates:
                return True
        return False

    def control_token(bid: int, spec: dict[str, Any]) -> str:
        ref = _placeholder_ref(spec)
        ref_txt = f"{ref} " if ref else ""
        role = str(spec.get("role") or "")
        name = _control_display_name(spec)
        core = f"({ref_txt}{role})"
        named = f"{core} {name}" if name else core
        if role in ("radio", "checkbox", "switch"):
            mark = "[x]" if spec.get("checked") else "[ ]"
            return f"{mark} {named}".strip()
        if role in ("textbox", "combobox", "slider"):
            value = spec.get("value")
            val_txt = f' = "{value}"' if value else ""
            return f"{named}{val_txt}".strip()
        return named.strip()

    def emit_control(bid: int, spec: dict[str, Any], indent: int = 0) -> None:
        consumed_emit.add(bid)
        role = str(spec.get("role") or "")
        pad = "  " * indent
        if role in ("radio", "checkbox", "switch"):
            ref = _placeholder_ref(spec)
            ref_txt = f"{ref} " if ref else ""
            mark = "[x]" if spec.get("checked") else "[ ]"
            display_name = _control_display_name(spec)
            name_suffix = f" {display_name}" if display_name else ""
            emit(f"{pad}- {mark} ({ref_txt}{role}){name_suffix}", bid)
            return
        emit(f"{pad}- {control_token(bid, spec)}", bid)

    def inline_text(bid: int, depth: int = 0) -> str:
        if depth > 40 or index.is_hidden(bid):
            return ""
        tag = index.node_tag(bid)
        if index.node_type.get(bid) == 3 or tag.upper() == "#TEXT":
            return sanitize_untrusted_text(index.node_value.get(bid, ""), text_cap)
        if tag in _SKIP_RENDER_TAGS:
            return ""
        if tag == "IMG":
            alt = sanitize_untrusted_text((index.attrs.get(bid) or {}).get("alt"), 240)
            return alt
        if tag.upper() in ("#DOCUMENT", "HTML", "HEAD", "#SHADOW-ROOT"):
            # Transparent document roots (HEAD contributes nothing): flatten children.
            if tag.upper() == "HEAD":
                return ""
            parts = []
            for child in index.children_of(bid):
                if index.node_tag(child).upper() == "HEAD":
                    continue
                piece = inline_text(child, depth + 1)
                if piece:
                    parts.append(piece)
            return sanitize_untrusted_text(" ".join(parts), text_cap)
        parts: list[str] = []
        for child in index.children_of(bid):
            if index.is_hidden(child):
                continue
            ctag = index.node_tag(child)
            if ctag == "BR":
                parts.append(" ")
                continue
            if child in consumed_emit:
                continue
            if child in controls:
                # Inline-embedded controls (e.g. a radio/checkbox inside <p>/<td>/<li>,
                # possibly wrapped in <a>/<span>/<label>) keep their live state and @eN
                # handle via the shared control_token format instead of degrading to a
                # bare "[name]" placeholder. control_token also registers the ref.
                parts.append(control_token(child, controls[child]))
                consumed_emit.add(child)
                continue
            inline_tags = ("SPAN", "A", "LABEL", "STRONG", "EM", "B", "I", "CODE", "SMALL", "IMG")
            if index.is_blockish(child) and ctag not in inline_tags:
                continue
            sub = inline_text(child, depth + 1)
            if sub and not _is_duplicate_of_prev_consumed_control(bid, child, sub):
                parts.append(sub)
        return sanitize_untrusted_text(" ".join(p for p in parts if p), text_cap)

    def walk(bid: int, indent: int = 0) -> None:
        if index.is_hidden(bid):
            return
        if bid in boilerplate:
            return
        tag = index.node_tag(bid)
        tag_upper = tag.upper()
        if tag_upper in ("#DOCUMENT", "HTML", "#SHADOW-ROOT"):
            # Transparent roots: real-Chrome DOMSnapshot is #DOCUMENT -> HTML -> HEAD/BODY.
            # Descend into children (HEAD is skipped by the generic loop / _SKIP_RENDER_TAGS)
            # instead of truncating the whole page at the HTML node.
            for child in index.children_of(bid):
                if index.is_hidden(child) or child in boilerplate:
                    continue
                if index.node_tag(child).upper() == "HEAD":
                    continue
                walk(child, indent)
            return
        if tag in _SKIP_RENDER_TAGS or tag in ("IFRAME", "FRAME", "OBJECT", "EMBED", "SVG"):
            return
        if tag == "IMG":
            alt = sanitize_untrusted_text((index.attrs.get(bid) or {}).get("alt"), 240)
            if alt:
                emit(alt, bid)
            return
        if bid in controls:
            emit_control(bid, controls[bid], indent=indent)
            return
        if tag == "HR":
            emit("---", bid)
            return
        if tag == "BR":
            return
        if tag in heading_level:
            text = inline_text(bid)
            if text:
                emit(f"{'#' * heading_level[tag]} {text}", bid)
            return
        if tag == "P":
            text = inline_text(bid)
            if text:
                emit(text, bid)
            return
        if tag in ("LI", "DT", "DD"):
            text = inline_text(bid)
            pad = "  " * indent
            if text:
                emit(f"{pad}- {text}", bid)
            for child in index.children_of(bid):
                if index.is_hidden(child):
                    continue
                ctag = index.node_tag(child)
                if ctag in ("UL", "OL", "DL"):
                    walk(child, indent + 1)
                elif index.is_blockish(child):
                    walk(child, indent)
            return
        if tag == "TR":
            cells = []
            for child in index.children_of(bid):
                if index.node_tag(child) in ("TD", "TH") and not index.is_hidden(child):
                    cells.append(inline_text(child) or "")
            if any(cells):
                emit("| " + " | ".join(_markdown_escape(c) for c in cells) + " |", bid)
            return
        if tag == "PRE":
            raw = _escape_untrusted_boundary_markers(index.raw_text(bid))
            if raw.strip():
                lines.append({"text": f"```\n{raw.rstrip()}\n```", "y0": _rect_for(bid)[0], "y1": _rect_for(bid)[1]})
            return
        if tag == "BLOCKQUOTE":
            text = inline_text(bid)
            if text:
                emit(f"> {text}", bid)
            for child in index.children_of(bid):
                if index.is_blockish(child):
                    walk(child, indent)
            return
        if tag == "FIELDSET":
            legend_bid = next(
                (c for c in index.children_of(bid) if index.node_tag(c) == "LEGEND" and not index.is_hidden(c)),
                None,
            )
            if legend_bid is not None:
                legend = inline_text(legend_bid)
                if legend:
                    emit(f"**{legend}**", legend_bid)
            for child in index.children_of(bid):
                if child == legend_bid:
                    continue
                walk(child, indent)
            return
        if tag == "TABLE":
            for child in index.children_of(bid):
                if index.node_tag(child) in ("THEAD", "TBODY", "TFOOT"):
                    walk(child, indent)
                elif index.node_tag(child) == "TR":
                    walk(child, indent)
            return
        if tag in ("THEAD", "TBODY", "TFOOT"):
            for child in index.children_of(bid):
                if index.node_tag(child) == "TR":
                    walk(child, indent)
            return
        if tag in ("UL", "OL", "DL"):
            for child in index.children_of(bid):
                walk(child, indent)
            return

        # Generic container: flush inline runs as paragraphs, recurse into block children.
        buffer: list[str] = []
        buffer_bid: int | None = bid

        def flush() -> None:
            nonlocal buffer
            text = sanitize_untrusted_text(" ".join(p for p in buffer if p), 4000)
            if text:
                emit(text, buffer_bid)
            buffer = []

        for child in index.children_of(bid):
            if index.is_hidden(child) or child in boilerplate:
                continue
            ctag = index.node_tag(child)
            if ctag in _SKIP_RENDER_TAGS:
                continue
            if ctag.upper() in ("#DOCUMENT", "HTML", "#SHADOW-ROOT"):
                flush()
                walk(child, indent)
                continue
            if child in controls:
                flush()
                emit_control(child, controls[child], indent=indent)
                continue
            if ctag == "BR":
                buffer.append(" ")
                continue
            if ctag in heading_level or ctag in MARKDOWN_BLOCK_TAGS or index.is_blockish(child):
                flush()
                walk(child, indent)
                continue
            piece = inline_text(child)
            if piece and not _is_duplicate_of_prev_consumed_control(bid, child, piece):
                if not buffer:
                    buffer_bid = child
                buffer.append(piece)
        flush()

    roots = [bid for bid in index.name if index.parent.get(bid) is None]
    roots.sort(key=lambda b: index.order.get(b, 0))
    ordered_bids = sorted(index.name.keys(), key=lambda b: index.order.get(b, 0))

    def _tag_upper(bid: int) -> str:
        return index.node_tag(bid).upper()

    # Locate the BODY element anywhere in the tree (real Chrome shape is
    # #DOCUMENT -> HTML -> HEAD/BODY, so the root is never BODY itself and a
    # root-only check would miss it). Fall back to HTML, then to the first
    # non-HEAD element subtree under #DOCUMENT, then to the parentless roots
    # (legacy fragment snapshots whose root is BODY/a container already work).
    _all_body_bids = [b for b in ordered_bids if _tag_upper(b) == "BODY"]
    body_bid = _all_body_bids[0] if _all_body_bids else None
    if body_bid is not None:
        # Multi-document snapshots: render every same-origin/reachable
        # document's BODY in document order (cross-origin OOPIF documents,
        # when present at all, stay AX-only per the existing contract).
        def _doc_renderable(bid: int) -> bool:
            doc_idx = int(index.node_doc.get(bid, 0) or 0)
            same_origin = index.document_same_origin
            if 0 <= doc_idx < len(same_origin):
                return bool(same_origin[doc_idx])
            return doc_idx == 0

        _renderable_bodies = [b for b in _all_body_bids if _doc_renderable(b)]
        body_roots: list[int] = _renderable_bodies or [body_bid]
    else:
        html_bid = next((b for b in ordered_bids if _tag_upper(b) == "HTML"), None)
        if html_bid is not None:
            body_roots = [html_bid]
        else:
            body_roots = []
            for root in roots:
                if _tag_upper(root) == "#DOCUMENT":
                    elements = [
                        c
                        for c in index.children_of(root)
                        if _tag_upper(c) != "HEAD" and index.node_type.get(c) == 1
                    ]
                    non_head = [
                        c for c in index.children_of(root) if _tag_upper(c) != "HEAD"
                    ]
                    chosen = (elements or non_head)[:1]
                    body_roots.extend(chosen)
                else:
                    body_roots.append(root)
            if not body_roots:
                body_roots = roots
    main_root: int | None = None
    for bid in index.name:
        attrs = index.attrs.get(bid) or {}
        if str(attrs.get("role") or "").lower() == "main" or index.node_tag(bid) == "MAIN":
            if index.is_hidden(bid):
                continue
            if main_root is None or index.text_len(bid) > index.text_len(main_root):
                main_root = bid
    total_body_text = sum(index.text_len(b) for b in body_roots) or 1
    if scope != "document" and main_root is not None and index.text_len(main_root) >= int(0.5 * total_body_text):
        render_roots = [main_root]
        # Same-origin sub-document bodies are not ancestors/descendants of
        # the main root: keep them (in document order) after the main body
        # instead of letting the main-root restriction silently drop them.
        _main_ancestors = set(index.ancestors(main_root, limit=64))
        for _b in body_roots:
            if _b == main_root or _b in _main_ancestors:
                continue
            render_roots.append(_b)
    else:
        render_roots = body_roots
    for root in render_roots:
        walk(root)

    # Query relevance filter (keep matched blocks + their nearest section heading).
    blocks_total = len(lines)
    blocks_matched = blocks_total
    if query:
        tokens = [t for t in re.findall(r"\w+", query.lower()) if len(t) >= 1]
        if tokens:
            # Dedupe while preserving order: BM25 already weights a term's
            # in-document frequency, so repeating the same query word must not
            # multiply its weight.
            query_tokens = list(dict.fromkeys(tokens))
            # Score every block once, on placeholder-free text so a query
            # token can never hit the internal ref placeholders.
            block_texts = [_placeholder_re.sub(" ", str(ln["text"])) for ln in lines]
            block_scores = _bm25_block_scores(block_texts, query_tokens)
            kept: list[dict[str, Any]] = []
            last_heading = ""
            keep_controls = False
            # Section-level retention: when the query matches a heading itself
            # (all query tokens present in the heading), keep that heading and
            # every following block until a heading of the same or higher level.
            section_level: int | None = None
            for idx, line in enumerate(lines):
                text_low = block_texts[idx].lower()
                if line["text"].startswith("#"):
                    level = len(line["text"]) - len(line["text"].lstrip("#"))
                    # Token-boundary heading match, same `\w+` tokenization as
                    # the BM25 body filter: a query token that is merely a
                    # substring of a longer heading word ("cat" in
                    # "Category") must not retain the whole section.
                    heading_tokens = set(_bm25_tokenize(text_low))
                    heading_hits_all = all(tok in heading_tokens for tok in tokens)
                    if heading_hits_all:
                        kept.append(line)
                        section_level = level
                        last_heading = line["text"]
                        keep_controls = False
                        continue
                    if section_level is not None and level > section_level:
                        # Deeper sub-heading inside a retained section.
                        kept.append(line)
                        last_heading = line["text"]
                        continue
                    # Same/higher-level heading ends any retained section; if it
                    # partially matches under BM25, keep the heading itself (do
                    # not retain its entire section), otherwise hold it as
                    # pending context for ordinary block matches below.
                    section_level = None
                    keep_controls = False
                    last_heading = line["text"]
                    if block_scores[idx] > 0.0:
                        kept.append(line)
                    continue
                if section_level is not None:
                    kept.append(line)
                    continue
                is_control_line = bool(re.match(r"^\s*-\s*\[[ x]\]", line["text"]))
                # BM25 relevance: strictly positive only when at least one
                # query token occurs in the block (IDF + length normalization
                # handle the ranking, the order stays document order).
                score = block_scores[idx]
                if score > 0.0:
                    if last_heading and (not kept or kept[-1]["text"] != last_heading):
                        kept.append({"text": last_heading, "y0": line["y0"], "y1": line["y1"]})
                    kept.append(line)
                    keep_controls = True
                    continue
                if keep_controls and is_control_line:
                    kept.append(line)
                    continue
                keep_controls = False
            lines = kept
            blocks_matched = len(kept)

    if scope == "viewport" and viewport is not None:
        top, bottom = float(viewport[0]), float(viewport[1])
        lines = [
            ln
            for ln in lines
            if (ln["y1"] > top and ln["y0"] < bottom)
            or (top <= 0.0 and ln["y0"] == 0.0 and ln["y1"] == 0.0)
        ]

    # R20 item 5 (stage 2): allocate real refs only now, for the controls
    # that survived query/viewport filtering, in output (document) order.
    # Allocation runs over the full surviving set *before* pagination, so
    # every page of one observe is numbered from the same document-order
    # selected set: page 2 refs continue page 1's numbering instead of
    # restarting or colliding, and re-rendering the same filtered document
    # (a fresh observe per page in the adapter) reproduces identical refs.
    # With no filtering (scope="main" full selection) the surviving set is
    # every emitted control in walk order, so numbering is unchanged.
    _selected_placeholder_order: list[int] = []
    _seen_placeholders: set[int] = set()
    for _ln in lines:
        for _m in _placeholder_re.finditer(str(_ln["text"])):
            _ph_idx = int(_m.group(1))
            if _ph_idx not in _seen_placeholders and _ph_idx < len(_placeholder_specs):
                _seen_placeholders.add(_ph_idx)
                _selected_placeholder_order.append(_ph_idx)
    _real_ref_by_placeholder: dict[int, str] = {}
    _selected_specs: list[dict[str, Any]] = []
    for _ph_idx in _selected_placeholder_order:
        _spec = _placeholder_specs[_ph_idx]
        _selected_specs.append(_spec)
        _real_ref_by_placeholder[_ph_idx] = (
            str(ref_factory(_spec) or "") if ref_factory is not None else ""
        )
    if _placeholder_specs:
        def _replace_placeholder(m: re.Match[str]) -> str:
            real = _real_ref_by_placeholder.get(int(m.group(1)), "")
            return f"{real} " if real else ""

        _ph_sub_re = re.compile(r"GHOSTREFPH(\d+)X ?")
        for _ln in lines:
            _ln["text"] = _ph_sub_re.sub(_replace_placeholder, str(_ln["text"]))

    # Block-aware pagination on whole-line boundaries (shared helper so the
    # diff path paginates on exactly the same口径).
    text_lines = [ln["text"] for ln in lines]
    off = max(0, int(offset or 0))
    limit = max(0, int(max_chars or 0))
    if not text_lines:
        return {
            "text": "",
            "lines": [],
            "total_chars": 0,
            "offset": off,
            "max_chars": limit,
            "truncated": False,
            "next_offset": None,
            "blocks_total": blocks_total,
            "blocks_matched": blocks_matched,
            "line_count": 0,
            "controls": [],
        }
    page = _paginate_text_lines(text_lines, offset=off, max_chars=limit)
    control_specs = list(_selected_specs)
    return {
        "text": page["text"],
        "lines": lines,
        "total_chars": page["total_chars"],
        "offset": off,
        "max_chars": limit,
        "truncated": page["truncated"],
        "next_offset": page["next_offset"],
        "blocks_total": blocks_total,
        "blocks_matched": blocks_matched,
        "line_count": len(text_lines),
        "lines_returned": page["lines_returned"],
        "controls": control_specs,
    }


def _diff_markdown_lines(
    base_lines: list[str],
    current_lines: list[str],
) -> tuple[dict[str, Any], list[str]]:
    """Multiset line diff keyed by handle-stripped normalized text (R17 item 4).

    The match key strips the `(@eN ...)` handle token and the bare
    standalone `@eN` token form (refs renumber freely when a control is
    inserted at the top of the page) and canonicalizes volatile control
    state (the `[ ]`/`[x]` checked mark and the trailing `= "value"` on
    handle-bearing control lines, bare-token lines included), so
    the same control with a new state/value pairs up by occurrence
    order instead of renumbering the whole page. Pairing is a true
    multiset match in appearance order — duplicate lines are counted,
    never set-deduped — and a pair is reported as `~` only when the
    handle-stripped content (checked mark / value included) differs.
    Unpaired lines fall out as added/removed by multiset difference.
    """
    handle_token_re = re.compile(r"\(@e\d+[^)]*\)")
    bare_handle_re = re.compile(r"(?<!\S)@e\d+\b")

    def _normalized(line: str, *, for_key: bool) -> str:
        # Bare standalone `@eN` token lines are handle-bearing too, so
        # their trailing `= "value"` is stripped for the key exactly like
        # the parenthesized form; lines with no handle token keep any
        # trailing `= "..."` as body text.
        had_handle = bool(handle_token_re.search(line) or bare_handle_re.search(line))
        text = handle_token_re.sub(" ", str(line))
        text = bare_handle_re.sub(" ", text)
        text = re.sub(r"\s+", " ", text).strip()
        if for_key:
            text = text.replace("[x]", "[{checked}]").replace("[ ]", "[{checked}]")
            text = text.replace("[X]", "[{checked}]")
            if had_handle:
                text = re.sub(r'\s*=\s*"[^"]*"\s*$', "", text)
        return text

    def _key(line: str) -> str:
        return _normalized(line, for_key=True)

    def _content(line: str) -> str:
        return _normalized(line, for_key=False)

    # Base lines queued by match key in appearance order.
    base_by_key: dict[str, collections.deque[tuple[str, str]]] = collections.defaultdict(
        collections.deque
    )
    for _line in base_lines:
        base_by_key[_key(_line)].append((_line, _content(_line)))

    added: list[str] = []
    changed: list[tuple[str, str]] = []
    for new_line in current_lines:
        queue = base_by_key.get(_key(new_line))
        if not queue:
            added.append(new_line)
            continue
        old_line, old_content = queue.popleft()
        if old_content != _content(new_line):
            changed.append((old_line, new_line))
    removed = [old_line for queue in base_by_key.values() for old_line, _c in queue]
    # `removed` must stay in base appearance order, not grouped by key.
    if removed:
        _removed_counts: collections.Counter[str] = collections.Counter(removed)
        ordered_removed: list[str] = []
        for _line in base_lines:
            if _removed_counts.get(_line, 0) > 0:
                ordered_removed.append(_line)
                _removed_counts[_line] -= 1
        removed = ordered_removed
    payload = {
        "added": added,
        "changed": [{"before": old, "after": new} for old, new in changed],
        "removed": removed,
        "counts": {"added": len(added), "changed": len(changed), "removed": len(removed)},
    }
    out = [f"+ {ln}" for ln in added] + [f"~ {new}" for _old, new in changed] + [
        f"- {ln}" for ln in removed
    ]
    return (payload, out)
