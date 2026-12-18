"""The "since yesterday" digest.

One build answers what changed in the last 24 hours: new findings, auto-starts,
devices, listening sockets, outbound destinations and DNS names, plus feed
freshness. The dashboard renders it and an audit completion shows the same
summary as one toast, so a scheduled run actually reports back.

Older open findings seen again are counted separately. A recorded automatic
reopening takes precedence over a repeat. Counts refer to rows, not events.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from . import audits

WINDOW_HOURS = 24
MAX_ITEMS = 6

_SEVERITY_RANK = {"high": 4, "medium": 3, "low": 2, "info": 1}


def _since(hours: int, *, now: datetime | None = None) -> str:
    reference = now or datetime.now(UTC)
    return (reference - timedelta(hours=max(1, hours))).isoformat(timespec="seconds")


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def build(
    conn: Any, *, hours: int = WINDOW_HOURS, now: datetime | None = None
) -> dict[str, Any]:
    since = _since(hours, now=now)

    severity_rows = conn.execute(
        "SELECT severity, COUNT(*) AS n FROM findings"
        " WHERE first_seen >= ? AND status = 'new' GROUP BY severity",
        (since,),
    )
    by_severity = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for row in severity_rows:
        by_severity[str(row["severity"])] = int(row["n"])
    findings_total = sum(by_severity.values())
    recent = conn.execute(
        "SELECT COUNT(*) AS seen, COUNT(CASE WHEN reopened_at >= ? THEN 1 END) AS reopened"
        " FROM findings WHERE status IN ('new','acknowledged')"
        " AND first_seen < ? AND last_seen >= ?", (since, since, since)
    ).fetchone()
    reopened = recent["reopened"]
    repeated = recent["seen"] - reopened

    finding_items = list(
        conn.execute(
            "SELECT id, severity, module, title FROM findings"
            " WHERE first_seen >= ? AND status = 'new'"
            " ORDER BY CASE severity WHEN 'high' THEN 4 WHEN 'medium' THEN 3"
            " WHEN 'low' THEN 2 ELSE 1 END DESC, last_seen DESC LIMIT ?",
            (since, MAX_ITEMS),
        )
    )

    persistence_rows = list(
        conn.execute(
            "SELECT location, COUNT(*) AS n, GROUP_CONCAT(name) AS names"
            " FROM persistence_entries WHERE first_seen >= ?"
            " GROUP BY location ORDER BY n DESC",
            (since,),
        )
    )
    persistence_total = sum(int(row["n"]) for row in persistence_rows)

    device_rows = list(
        conn.execute(
            "SELECT hostname, ip, vendor, first_seen FROM devices"
            " WHERE first_seen >= ? ORDER BY first_seen DESC LIMIT ?",
            (since, MAX_ITEMS),
        )
    )
    devices_total = conn.execute(
        "SELECT COUNT(*) FROM devices WHERE first_seen >= ?", (since,)
    ).fetchone()[0]

    listener_rows = list(
        conn.execute(
            "SELECT process, port, address, scope FROM listeners"
            " WHERE first_seen >= ? ORDER BY scope DESC, port LIMIT ?",
            (since, MAX_ITEMS),
        )
    )
    listeners_total = conn.execute(
        "SELECT COUNT(*) FROM listeners WHERE first_seen >= ?", (since,)
    ).fetchone()[0]

    endpoint_total = conn.execute(
        "SELECT COUNT(*) FROM net_endpoints WHERE first_seen >= ?", (since,)
    ).fetchone()[0]

    domain_total = conn.execute(
        "SELECT COUNT(*) FROM (SELECT name, MIN(first_seen) AS first_seen"
        " FROM dns_history GROUP BY name) WHERE first_seen >= ?",
        (since,),
    ).fetchone()[0]

    feeds_updated = conn.execute(
        "SELECT COUNT(*) FROM sources WHERE status = 'ok' AND last_ok >= ?", (since,)
    ).fetchone()[0]
    feeds = list(
        conn.execute("SELECT name, status, last_ok FROM sources ORDER BY name")
    )

    last_audit = audits.latest(conn)

    parts = []
    if findings_total:
        parts.append(_plural(findings_total, "new finding"))
    if reopened:
        parts.append(_plural(reopened, "reopened finding"))
    if persistence_total:
        parts.append(_plural(persistence_total, "new auto-start"))
    if devices_total:
        parts.append(_plural(int(devices_total), "new device"))
    if listeners_total:
        parts.append(_plural(int(listeners_total), "new listening socket"))
    if endpoint_total:
        parts.append(_plural(int(endpoint_total), "new outbound destination"))
    if domain_total:
        parts.append(_plural(int(domain_total), "new domain"))
    if feeds_updated:
        parts.append(
            f"{feeds_updated} feed{'s' if feeds_updated != 1 else ''} refreshed"
        )

    total = (
        findings_total
        + reopened
        + persistence_total
        + int(devices_total)
        + int(listeners_total)
        + int(endpoint_total)
        + int(domain_total)
    )
    summary = "  ·  ".join(parts) if parts else "Nothing new since yesterday."

    return {
        "since": since,
        "hours": hours,
        "findings": {
            "total": findings_total,
            "reopened": reopened,
            "repeated": repeated,
            "by_severity": by_severity,
            "items": [dict(row) for row in finding_items],
        },
        "persistence": {
            "total": persistence_total,
            "items": [
                {
                    "location": row["location"],
                    "count": int(row["n"]),
                    "names": str(row["names"] or "").split(",")[:3],
                }
                for row in persistence_rows
            ],
        },
        "devices": {
            "total": int(devices_total),
            "items": [dict(row) for row in device_rows],
        },
        "listeners": {
            "total": int(listeners_total),
            "items": [dict(row) for row in listener_rows],
        },
        "endpoints": int(endpoint_total),
        "domains": int(domain_total),
        "feeds": {
            "updated": int(feeds_updated),
            "items": [dict(row) for row in feeds],
        },
        "last_audit": last_audit["finished_at"] if last_audit else None,
        "summary": summary,
        "total": total,
        "has_news": bool(parts),
        "by_severity_rank": _SEVERITY_RANK,
    }
