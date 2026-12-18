"""Freshness of each source at its latest recorded update attempt."""

from __future__ import annotations

import sqlite3
from typing import Any

from . import humanize


def summary(conn: sqlite3.Connection, *, stale_hours: int = 24) -> dict[str, Any]:
    sources = list(conn.execute(
        "SELECT name, status, last_ok FROM sources WHERE status IN ('ok','error') ORDER BY name"
    ))
    problems = {}
    for row in sources:
        age = humanize.hours_since(row["last_ok"])
        if row["status"] == "error":
            problems[row["name"]] = "failed"
        elif age is None or age > stale_hours:
            problems[row["name"]] = "stale"
    latest = max((row["last_ok"] for row in sources if row["last_ok"]), default=None)
    return {
        "current": len(sources) - len(problems),
        "enabled": len(sources),
        "configured": bool(sources),
        "problems": problems,
        "stale": bool(problems) or not sources,
        "last_ok": latest,
        "age": humanize.age(latest),
        "age_hours": humanize.hours_since(latest),
    }
