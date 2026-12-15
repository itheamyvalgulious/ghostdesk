"""Shared host-side SQLite connection & one-time WAL/schema initialization helpers."""

from __future__ import annotations

from pathlib import Path
import sqlite3
import threading
from typing import Any, Callable


def run_wal_and_immediate(
    conn: sqlite3.Connection,
    body_fn: Callable[[sqlite3.Connection], None],
) -> None:
    """Switch to WAL (best-effort) and run `body_fn(conn)` inside `BEGIN IMMEDIATE`."""
    try:
        conn.execute("PRAGMA journal_mode=WAL")
    except sqlite3.OperationalError:
        pass
    conn.execute("BEGIN IMMEDIATE")
    try:
        body_fn(conn)
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def open_sqlite_db(
    db_path: Path,
    init_schema_fn: Callable[[sqlite3.Connection], None],
    inited_set: set[str],
    init_lock: threading.Lock,
    *,
    row_factory: Any = sqlite3.Row,
    timeout: float = 15.0,
) -> sqlite3.Connection:
    """Open an autocommit SQLite connection with 0600 permissions, pragmas, and one-time schema init."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    is_new = not db_path.exists()
    conn = sqlite3.connect(db_path, timeout=timeout, isolation_level=None)
    if is_new:
        try:
            db_path.chmod(0o600)
        except OSError:
            pass
    if row_factory is not None:
        conn.row_factory = row_factory
    conn.execute("PRAGMA busy_timeout=15000")
    conn.execute("PRAGMA synchronous=NORMAL")
    key = str(db_path.expanduser().resolve())
    if key not in inited_set:
        with init_lock:
            if key not in inited_set:
                try:
                    init_schema_fn(conn)
                except BaseException:
                    conn.close()
                    raise
                inited_set.add(key)
    return conn
