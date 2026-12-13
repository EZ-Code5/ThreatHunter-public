"""Observed domains: what this PC resolved, when it first did so, and whether
the local indicator store already knows the name.

This is deliberately *not* called passive DNS: it is only the resolver cache
history collected on this machine by the threat scan. It is still useful - a
domain seen for the first time today, or one that matches an OTX/ThreatFox
indicator, is exactly the kind of thing worth a second look.
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime, timedelta
from typing import Any

from ..intel import geoip, lookups
from ..intel.indicators import is_shared_hosting

MODULE = "domains"

MAX_ROWS = 200
MAX_IPS_PER_DOMAIN = 6


def _cutoff(days: int | None) -> str | None:
    if days is None or days <= 0:
        return None
    return (datetime.now(UTC) - timedelta(days=days)).isoformat(timespec="seconds")


def _candidates(name: str) -> list[str]:
    """The name plus parent windows, matching IndicatorMatcher's rules."""
    labels = name.lower().rstrip(".").split(".")
    out = [".".join(labels)]
    for index in range(1, min(4, len(labels) - 1)):
        out.append(".".join(labels[index:]))
    return out


def _indicator_hits(conn: Any, names: list[str]) -> dict[str, list[dict[str, Any]]]:
    wanted: set[str] = set()
    for name in names:
        wanted.update(_candidates(name))
    if not wanted:
        return {}
    values = sorted(wanted)
    placeholders = ",".join("?" * len(values))
    rows = conn.execute(
        f"SELECT value, source, context, confidence FROM indicators"
        f" WHERE type = 'domain' AND value IN ({placeholders})",  # noqa: S608
        values,
    )
    by_value: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        by_value.setdefault(str(row["value"]), []).append(
            {
                "source": row["source"],
                "context": row["context"],
                "confidence": int(row["confidence"] or 0),
            }
        )
    result: dict[str, list[dict[str, Any]]] = {}
    for name in names:
        hits: list[dict[str, Any]] = []
        for candidate in _candidates(name):
            if is_shared_hosting(candidate):
                continue
            if candidate in by_value:
                hits = by_value[candidate]
                break
        if hits:
            result[name] = hits
    return result


def observed(
    conn: Any,
    *,
    days: int | None = 7,
    query: str | None = None,
    limit: int = MAX_ROWS,
) -> list[dict[str, Any]]:
    """Domains grouped by name, newest first, with IPs and feed matches."""
    cutoff = _cutoff(days)
    search = (query or "").strip().lower()
    rows = list(
        conn.execute(
            "SELECT name, MIN(first_seen) AS first_seen, MAX(last_seen) AS last_seen,"
            " COUNT(DISTINCT resolved_ip) AS ip_count,"
            " GROUP_CONCAT(DISTINCT resolved_ip) AS ips"
            " FROM dns_history"
            " WHERE instr(name, '.') > 0"
            " AND (? IS NULL OR first_seen >= ?)"
            " AND (? = '' OR name LIKE ?)"
            " GROUP BY name ORDER BY first_seen DESC LIMIT ?",
            (cutoff, cutoff, search, f"%{search}%", max(1, min(limit, MAX_ROWS))),
        )
    )
    if not rows:
        return []

    names = [str(row["name"]) for row in rows]
    hits = _indicator_hits(conn, names)
    otx_rows = lookups.decorate(lookups.for_values(conn, "domain", names))

    out: list[dict[str, Any]] = []
    for row in rows:
        name = str(row["name"])
        addresses = [part for part in str(row["ips"] or "").split(",") if part][
            :MAX_IPS_PER_DOMAIN
        ]
        located: list[dict[str, Any]] = []
        for address in addresses:
            try:
                ipaddress.ip_address(address)
            except ValueError:
                continue
            point = geoip.lookup(conn, address)
            located.append(
                {
                    "ip": address,
                    "country": point.country_name if point else None,
                }
            )
        out.append(
            {
                "name": name,
                "first_seen": row["first_seen"],
                "last_seen": row["last_seen"],
                "ip_count": int(row["ip_count"] or 0),
                "ips": located,
                "intel": hits.get(name, []),
                "otx": otx_rows.get(name),
            }
        )
    return out


def domains_for_ips(conn: Any, ips: list[str]) -> dict[str, str]:
    """Most recently seen domain for each IP, for the map's peer table."""
    values = [ip for ip in dict.fromkeys(ips) if ip]
    if not values:
        return {}
    placeholders = ",".join("?" * len(values))
    rows = conn.execute(
        f"SELECT resolved_ip, name FROM dns_history"
        f" WHERE resolved_ip IN ({placeholders})"
        f" ORDER BY last_seen DESC",  # noqa: S608 - placeholders only
        values,
    )
    found: dict[str, str] = {}
    for row in rows:
        found.setdefault(str(row["resolved_ip"]), str(row["name"]))
    return found


def stats(conn: Any) -> dict[str, Any]:
    total = conn.execute("SELECT COUNT(DISTINCT name) FROM dns_history").fetchone()[0]
    day = _cutoff(1)
    week = _cutoff(7)
    new_day = conn.execute(
        "SELECT COUNT(*) FROM (SELECT name, MIN(first_seen) AS first_seen"
        " FROM dns_history GROUP BY name) WHERE first_seen >= ?",
        (day,),
    ).fetchone()[0]
    new_week = conn.execute(
        "SELECT COUNT(*) FROM (SELECT name, MIN(first_seen) AS first_seen"
        " FROM dns_history GROUP BY name) WHERE first_seen >= ?",
        (week,),
    ).fetchone()[0]
    otx_checked = conn.execute(
        "SELECT COUNT(*) FROM intel_lookups WHERE kind = 'domain' AND source = 'otx'"
    ).fetchone()[0]
    last_scan = conn.execute(
        "SELECT finished_at FROM jobs WHERE kind = 'threatscan' AND state = 'done'"
        " ORDER BY id DESC LIMIT 1"
    ).fetchone()
    return {
        "domains": total,
        "new_24h": new_day,
        "new_7d": new_week,
        "otx_checked": otx_checked,
        "last_scan": last_scan["finished_at"] if last_scan else None,
    }
