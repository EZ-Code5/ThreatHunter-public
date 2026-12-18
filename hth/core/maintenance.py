"""Housekeeping: apply the configured retention window.

``retention_days`` existed in Settings but nothing read it. This module makes the
setting real. It only ever removes *derived* data - findings the user already
closed, DNS history, endpoint history, scan bookkeeping. User files are never
touched, and open findings are kept regardless of age.
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta
from typing import Any

#: Machine-generated telemetry keeps a shorter window than findings.
TELEMETRY_DAYS = 30


def _iso(days: int, *, now: datetime | None = None) -> str:
    reference = now or datetime.now(UTC)
    return (reference - timedelta(days=max(1, days))).isoformat(timespec="seconds")


def prune(
    conn: sqlite3.Connection, settings: dict[str, Any], *, now: datetime | None = None
) -> dict[str, int]:
    """Delete expired rows. Returns the number removed per table."""
    retention = int(settings.get("retention_days", 180))
    finding_cutoff = _iso(retention, now=now)
    telemetry_cutoff = _iso(min(TELEMETRY_DAYS, retention), now=now)
    removed: dict[str, int] = {}

    statements: tuple[tuple[str, str, str], ...] = (
        # Only closed findings expire: anything the user still has to look at stays.
        (
            "findings",
            "DELETE FROM findings WHERE status IN ('resolved','false_positive')"
            " AND last_seen < ?",
            finding_cutoff,
        ),
        ("dns_history", "DELETE FROM dns_history WHERE last_seen < ?", finding_cutoff),
        ("dns_requests", "DELETE FROM dns_requests WHERE requested_at < ?", telemetry_cutoff),
        ("intel_lookups", "DELETE FROM intel_lookups WHERE checked_at < ?", finding_cutoff),
        ("cis_history", "DELETE FROM cis_history WHERE checked_at < ?", finding_cutoff),
        ("net_endpoints", "DELETE FROM net_endpoints WHERE last_seen < ?", finding_cutoff),
        ("scan_cache", "DELETE FROM scan_cache WHERE scanned_at < ?", telemetry_cutoff),
        (
            "scan_runs",
            "DELETE FROM scan_runs WHERE finished_at IS NOT NULL AND finished_at < ?",
            telemetry_cutoff,
        ),
        (
            "jobs",
            "DELETE FROM jobs WHERE state IN ('done','partial','failed','cancelled')"
            " AND finished_at IS NOT NULL AND finished_at < ?",
            telemetry_cutoff,
        ),
    )
    for name, sql, cutoff in statements:
        cursor = conn.execute(sql, (cutoff,))
        removed[name] = int(cursor.rowcount or 0)
    removed["dns_signatures"] = conn.execute(
        "DELETE FROM dns_signatures WHERE NOT EXISTS"
        " (SELECT 1 FROM dns_requests WHERE image = dns_signatures.image)"
    ).rowcount
    orphan_steps = conn.execute(
        "DELETE FROM job_steps WHERE job_id NOT IN (SELECT id FROM jobs)"
    )
    if orphan_steps.rowcount:
        removed["job_steps"] = int(orphan_steps.rowcount or 0)
    return removed
