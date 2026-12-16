"""Rotating subprocess log helpers for GhostDesk sandbox runtime children."""

from __future__ import annotations

from datetime import datetime
import logging
import os
from pathlib import Path
import re
import subprocess
from typing import Any, BinaryIO

logger = logging.getLogger(__name__)

DEFAULT_MAX_LOG_BYTES = 5 * 1024 * 1024
_SAFE_LOG_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _sanitize_log_name(name: str) -> str:
    cleaned = _SAFE_LOG_NAME_RE.sub("-", str(name or "").strip()).strip(".-")
    return cleaned or "subproc"


def get_subprocess_log_dir() -> Path:
    """Return and ensure the runtime directory for sandbox subprocess logs."""
    raw = os.environ.get("GHOSTDESK_LOG_DIR", "").strip()
    if raw:
        log_dir = Path(raw).expanduser()
    else:
        xdg = os.environ.get("XDG_RUNTIME_DIR", "").strip() or "/tmp"
        log_dir = Path(xdg) / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    return log_dir


def open_subprocess_log(
    name: str,
    *,
    max_bytes: int = DEFAULT_MAX_LOG_BYTES,
) -> tuple[BinaryIO | int, Path | None]:
    """Open a rotating append-mode log file for a spawned subprocess.

    Returns ``(file_obj, log_path)`` or falls back to ``(subprocess.DEVNULL, None)``
    with a warning if the log directory/file cannot be opened.
    """
    safe = _sanitize_log_name(name)
    try:
        log_dir = get_subprocess_log_dir()
        log_path = log_dir / f"{safe}.log"
        if max_bytes > 0 and log_path.is_file():
            try:
                if log_path.stat().st_size > max_bytes:
                    os.replace(log_path, log_dir / f"{safe}.log.1")
            except OSError:
                pass
        fp = log_path.open("ab")
        stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        fp.write(f"=== [{stamp}] spawn {safe} ===\n".encode("utf-8", errors="replace"))
        fp.flush()
        return fp, log_path
    except OSError as exc:
        logger.warning("Failed to open subprocess log for %s: %s", safe, exc)
        return subprocess.DEVNULL, None


def close_subprocess_log(handle: Any) -> None:
    """Close a parent-side log file handle safely after subprocess spawn."""
    if handle is None or isinstance(handle, int):
        return
    try:
        handle.close()
    except OSError:
        pass


def tail_subprocess_log(name: str, *, max_bytes: int = 4096) -> str:
    """Read the trailing ``max_bytes`` of ``<name>.log`` for error diagnostics."""
    safe = _sanitize_log_name(name)
    try:
        log_path = get_subprocess_log_dir() / f"{safe}.log"
        if not log_path.is_file():
            return ""
        size = log_path.stat().st_size
        with log_path.open("rb") as fh:
            if max_bytes > 0 and size > max_bytes:
                fh.seek(-max_bytes, os.SEEK_END)
            data = fh.read()
        return data.decode("utf-8", errors="replace").strip()
    except OSError:
        return ""
