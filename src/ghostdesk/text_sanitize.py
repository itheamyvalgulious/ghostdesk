"""Shared untrusted-text sanitization, boundary escaping, and path-confinement helpers.

Imported by both host (`mcp_format`, `mcp_tools`, `config`, `profiles`, `container`)
and sandbox (`models`, `browser/eval`, `daemon_helpers`, `daemon`, `sway`) with
zero heavy or cross-boundary dependencies (stdlib only).
"""

from __future__ import annotations

import os
from pathlib import Path
import re
from typing import Any

# Invisible Unicode bidi / zero-width prompt-injection obfuscation characters.
INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")

BROWSER_EVAL_MAX_RESULT_CHARS = 12 * 1024
UNTRUSTED_PAGE_OPEN_MARKER = "[UNTRUSTED_PAGE_CONTENT]"
UNTRUSTED_PAGE_CLOSE_MARKER = "[/UNTRUSTED_PAGE_CONTENT]"

# Shared host/sandbox patterns and limits.
SWAY_SOCK_PID_RE = re.compile(r"sway-ipc\.\d+\.(\d+)\.sock$")
RESOLUTION_RE = re.compile(r"^(\d{3,5})x(\d{3,5})$")
SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
MAX_STAGE_BYTES = 128 * 1024 * 1024  # 128 MiB


def _escape_untrusted_boundary_markers(text: str) -> str:
    """Escape forged PAGE/SCREEN boundary markers in `text` (idempotent).

    Whitespace-preserving so newline-sensitive producers (`<pre>` raw text)
    keep their layout while a page can never forge the isolation boundaries
    (`[UNTRUSTED_PAGE_CONTENT]` sandbox-side, `[BEGIN_UNTRUSTED_SCREEN_CONTENT]`
    host-side) that outer observe output is wrapped in. Already-escaped
    `*_ESCAPED` forms contain none of the literal markers, so re-running this
    is a no-op (no double-escape).
    """
    if not text:
        return text
    return (
        text.replace("[/UNTRUSTED_PAGE_CONTENT]", "[/UNTRUSTED_ESCAPED]")
        .replace("[UNTRUSTED_PAGE_CONTENT]", "[UNTRUSTED_ESCAPED]")
        .replace("[/UNTRUSTED_SCREEN_CONTENT]", "[/UNTRUSTED_SCREEN_ESCAPED]")
        .replace("[BEGIN_UNTRUSTED_SCREEN_CONTENT]", "[BEGIN_UNTRUSTED_SCREEN_ESCAPED]")
        .replace("[END_UNTRUSTED_SCREEN_CONTENT]", "[END_UNTRUSTED_SCREEN_ESCAPED]")
        .replace("[UNTRUSTED_SCREEN_CONTENT]", "[UNTRUSTED_SCREEN_ESCAPED]")
    )


def escape_screen_boundary_markers(text: str) -> str:
    """Escape forged SCREEN boundary markers in rendered observation text (idempotent)."""
    if not text:
        return text
    return (
        text.replace("[/UNTRUSTED_SCREEN_CONTENT]", "[/UNTRUSTED_SCREEN_ESCAPED]")
        .replace("[BEGIN_UNTRUSTED_SCREEN_CONTENT]", "[BEGIN_UNTRUSTED_SCREEN_ESCAPED]")
        .replace("[END_UNTRUSTED_SCREEN_CONTENT]", "[END_UNTRUSTED_SCREEN_ESCAPED]")
        .replace("[UNTRUSTED_SCREEN_CONTENT]", "[UNTRUSTED_SCREEN_ESCAPED]")
    )


def sanitize_untrusted_text(text: str | None, max_len: int | None = 160) -> str:
    """Strip zero-width/bidi control chars, escape boundary markers, and collapse whitespace."""
    if text is None:
        return ""
    raw = str(text)
    if not raw:
        return ""
    cleaned = INVISIBLE_CHARS_RE.sub("", raw)
    cleaned = _escape_untrusted_boundary_markers(cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:max_len] if max_len is not None else cleaned


def wrap_untrusted_page_block(body: str) -> str:
    """Wrap untrusted content inside structural prompt-injection isolation markers."""
    return (
        f"{UNTRUSTED_PAGE_OPEN_MARKER}\n"
        f"{_escape_untrusted_boundary_markers(body)}\n"
        f"{UNTRUSTED_PAGE_CLOSE_MARKER}"
    )


def sanitize_nested_strings(
    value: Any,
    *,
    max_string_len: int | None = None,
    max_key_len: int | None = None,
    max_items: int | None = None,
) -> Any:
    """Recursively sanitize string leaves/keys of a JSON-shaped value (pure).

    Numbers/bools/None are preserved verbatim; tuples become lists; dicts and
    lists are traversed recursively (optionally bounded by `max_items`).
    """
    if isinstance(value, str):
        return sanitize_untrusted_text(value, max_string_len)
    if isinstance(value, (list, tuple)):
        seq = value[:max_items] if max_items is not None else value
        return [
            sanitize_nested_strings(
                item,
                max_string_len=max_string_len,
                max_key_len=max_key_len,
                max_items=max_items,
            )
            for item in seq
        ]
    if isinstance(value, dict):
        items = list(value.items())[:max_items] if max_items is not None else value.items()
        key_limit = max_key_len if max_key_len is not None else max_string_len
        return {
            sanitize_untrusted_text(str(key), key_limit): sanitize_nested_strings(
                item,
                max_string_len=max_string_len,
                max_key_len=max_key_len,
                max_items=max_items,
            )
            for key, item in items
        }
    if value is None or isinstance(value, bool) or isinstance(value, (int, float)):
        return value
    return sanitize_untrusted_text(str(value), max_string_len)


def validate_slug(value: str, kind: str = "profile") -> str:
    """Validate a single-component slug (no path separators or `..`)."""
    val = str(value or "").strip()
    if not SAFE_SLUG_RE.match(val) or ".." in val:
        raise ValueError(f"Invalid {kind} name: {value!r}")
    return val


def resolved_within(base: Path, candidate: Path) -> Path | None:
    """Resolve `candidate` and return it only when it stays inside `base` (symlink-safe)."""
    try:
        base_resolved = Path(base).resolve()
        resolved = Path(candidate).resolve()
    except (OSError, RuntimeError):
        return None
    return resolved if resolved.is_relative_to(base_resolved) else None


def resolve_confined_workspace_path(
    ws_root: Path,
    raw_rel: str,
    *,
    box: str = "workspace",
    allow_subdirs: bool = True,
) -> Path:
    """Resolve a workspace file path and prove it stays strictly inside `ws_root`.

    Rejects empty paths, explicit `..` components, nested paths when
    `allow_subdirs=False`, targets equal to `ws_root` / `uploads` / `downloads`,
    and any symlink escape outside `ws_root`.
    """
    ws_resolved = Path(ws_root).resolve()
    box_norm = str(box or "workspace").strip().lower()
    if box_norm == "uploads":
        base_dir = (ws_resolved / "uploads").resolve()
    elif box_norm == "downloads":
        base_dir = (ws_resolved / "downloads").resolve()
    elif box_norm == "workspace":
        base_dir = ws_resolved
    else:
        raise ValueError(f"Unsupported box: {box!r}")

    rel_str = str(raw_rel or "").strip()
    if not rel_str:
        raise ValueError("filename or path is required")

    if ".." in Path(rel_str).parts:
        raise ValueError("Path traversal ('..') is forbidden")

    if rel_str.startswith("/workspace/"):
        sub_rel = rel_str[len("/workspace/") :].lstrip("/")
        candidate = ws_resolved / sub_rel
    elif os.path.isabs(rel_str):
        candidate = Path(rel_str)
    else:
        if not allow_subdirs and "/" in rel_str.replace("\\", "/"):
            raise ValueError(f"Nested paths forbidden inside {box_norm} box")
        candidate = base_dir / rel_str

    target = resolved_within(ws_resolved, candidate)
    if target is None:
        raise ValueError("Resolved path escapes workspace directory")
    if target in (ws_resolved, ws_resolved / "uploads", ws_resolved / "downloads"):
        raise ValueError("Target must be a file inside workspace")
    return target
