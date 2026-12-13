"""Scan generation counter.

Incremental scanning keys on path + size + mtime, which is what makes a repeat
scan cheap. The catch: a new threat feed or a new YARA pack must be applied to
files that have not changed, or the new intelligence is inert.

Whenever the intelligence changes, :func:`bump` increments a counter. Cache rows
carry the generation they were produced under, and a scan re-inspects anything
older. One full scan after a feed update, then back to incremental.
"""

from __future__ import annotations

import sqlite3
from typing import Any

KEY = "scan_generation"


def generation(conn: Any) -> int:
    try:
        row = conn.execute("SELECT value FROM app_meta WHERE key = ?", (KEY,)).fetchone()
    except sqlite3.Error:
        return 0
    if row is None:
        return 0
    try:
        return int(row["value"])
    except (TypeError, ValueError):
        return 0


def bump(conn: Any) -> int:
    """Increment and return the new generation."""
    current = generation(conn) + 1
    conn.execute(
        "INSERT INTO app_meta (key, value) VALUES (?, ?)"
        " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (KEY, str(current)),
    )
    return current
