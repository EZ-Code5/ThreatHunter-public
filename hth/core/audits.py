"""Audit history shared by setup, dashboard, digest and local explanations."""

from __future__ import annotations

import sqlite3


def latest(conn: sqlite3.Connection, *, elevated: bool = False, complete: bool = True):
    """A successful audit step counts even if the rest of the refresh failed."""
    return conn.execute(
        "SELECT * FROM audit_history WHERE (? = 0 OR elevated = 1)"
        " AND (? = 0 OR state = 'done') AND state NOT IN ('pending','queued')"
        " ORDER BY COALESCE(finished_at, started_at) DESC, job_id DESC LIMIT 1",
        (elevated, complete),
    ).fetchone()


def components(conn: sqlite3.Connection, attempt: sqlite3.Row | None):
    if attempt is None:
        return []
    return conn.execute(
        "SELECT * FROM audit_components WHERE job_id=? ORDER BY rowid", (attempt["job_id"],)
    ).fetchall()


def last_collection(conn: sqlite3.Connection, kind: str):
    """Successful standalone or nested run, including a successful part of a partial audit."""
    return conn.execute(
        "SELECT finished_at FROM jobs WHERE kind=? AND state='done'"
        " UNION ALL SELECT a.finished_at FROM audit_history a"
        " LEFT JOIN audit_components c ON c.job_id=a.job_id AND c.kind=?"
        " WHERE a.state IN ('done','partial') AND COALESCE(c.state, a.state)='done'"
        " ORDER BY finished_at DESC LIMIT 1",
        (kind, kind),
    ).fetchone()
