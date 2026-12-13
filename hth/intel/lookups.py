"""Cache for direct intel lookups (one answer per IP or domain).

The map and the domains page call these lookups only when the user asks, so the
cache is what keeps a repeat click free and a provider quota intact. A finding
stays fresh for a day; a clean answer for a week; an error is retried after an
hour.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

from .otx import PulseLookup

TTL = {
    "found": timedelta(days=1),
    "clean": timedelta(days=7),
    "error": timedelta(hours=1),
    "rate_limited": timedelta(hours=1),
    "not_configured": timedelta(0),
}


def _now(now: datetime | None = None) -> datetime:
    moment = now or datetime.now(UTC)
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def is_fresh(row: Any, *, now: datetime | None = None) -> bool:
    if row is None:
        return False
    try:
        checked = datetime.fromisoformat(str(row["checked_at"]))
    except (KeyError, TypeError, ValueError):
        return False
    if checked.tzinfo is None:
        checked = checked.replace(tzinfo=UTC)
    status = str(row["status"] or "error")
    return _now(now) - checked < TTL.get(status, timedelta(hours=1))


def get(conn: Any, kind: str, value: str, *, source: str = "otx") -> Any | None:
    return conn.execute(
        "SELECT * FROM intel_lookups WHERE kind = ? AND value = ? AND source = ?",
        (kind, value, source),
    ).fetchone()


def fresh(conn: Any, kind: str, value: str, *, source: str = "otx") -> Any | None:
    row = get(conn, kind, value, source=source)
    return row if is_fresh(row) else None


def save(
    conn: Any,
    kind: str,
    value: str,
    lookup: PulseLookup,
    *,
    source: str = "otx",
    now: str | None = None,
) -> None:
    checked_at = now or datetime.now(UTC).isoformat(timespec="seconds")
    summary = lookup.error or (
        f"{lookup.count} pulse(s)" if lookup.found else "no pulses"
    )
    conn.execute(
        "INSERT INTO intel_lookups (kind, value, source, status, score, summary, detail, checked_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
        " ON CONFLICT(kind, value, source) DO UPDATE SET status = excluded.status,"
        " score = excluded.score, summary = excluded.summary, detail = excluded.detail,"
        " checked_at = excluded.checked_at",
        (
            kind,
            value,
            source,
            lookup.status,
            lookup.count,
            summary,
            json.dumps(lookup.detail(), sort_keys=True),
            checked_at,
        ),
    )


def for_values(
    conn: Any, kind: str, values: list[str], *, source: str = "otx"
) -> dict[str, Any]:
    """Rows for a batch of values, fresh or stale, for display."""
    if not values:
        return {}
    placeholders = ",".join("?" * len(values))
    rows = conn.execute(
        f"SELECT * FROM intel_lookups WHERE kind = ? AND source = ?"
        f" AND value IN ({placeholders})",  # noqa: S608 - placeholders only
        [kind, source, *values],
    )
    return {str(row["value"]): row for row in rows}


def decorate(rows: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Turn cached rows into template-friendly dicts (names/tags parsed)."""
    out: dict[str, dict[str, Any]] = {}
    for value, row in rows.items():
        try:
            detail = json.loads(row["detail"] or "{}")
        except (TypeError, ValueError):
            detail = {}
        out[value] = {
            "status": row["status"],
            "score": int(row["score"] or 0),
            "summary": row["summary"],
            "names": detail.get("names") if isinstance(detail, dict) else [],
            "tags": detail.get("tags") if isinstance(detail, dict) else [],
            "checked_at": row["checked_at"],
        }
        if not isinstance(out[value]["names"], list):
            out[value]["names"] = []
        if not isinstance(out[value]["tags"], list):
            out[value]["tags"] = []
    return out


def known_peers(conn: Any) -> int:
    return conn.execute(
        "SELECT COUNT(*) FROM intel_lookups WHERE kind = 'ip' AND source = 'otx'"
        " AND status = 'found'"
    ).fetchone()[0]
