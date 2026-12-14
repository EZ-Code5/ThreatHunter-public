"""Compact deterministic facts for the dashboard posture question box.

The model only explains this object. It never queries SQLite, runs tools or
changes a finding; every number here comes from an existing local table.
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta
from typing import Any

from . import anomaly, findings, incidents


def facts(conn: sqlite3.Connection) -> dict[str, Any]:
    counts = findings.severity_counts(conn)
    open_total = sum(counts.values())
    groups = [
        {
            "title": group["title"],
            "count": group["count"],
            "severity": group["severity"],
            "module": group["module"],
        }
        for group in findings.triage_groups(conn, limit=5)
    ]
    newest = [
        {
            "title": row["title"],
            "severity": row["severity"],
            "module": row["module"],
        }
        for row in conn.execute(
            "SELECT title, severity, module FROM findings"
            " WHERE status NOT IN ('resolved', 'false_positive')"
            " ORDER BY last_seen DESC, id DESC LIMIT 5"
        )
    ]

    clusters = incidents.build(conn, limit=50)
    top_incidents = [
        {
            "title": item["title"],
            "count": item["count"],
            "severity": item["severity"],
            "modules": item["modules"],
        }
        for item in clusters[:3]
    ]

    last_scan = conn.execute(
        "SELECT kind, state, finished_at FROM scan_runs ORDER BY id DESC LIMIT 1"
    ).fetchone()
    last_audit = conn.execute(
        "SELECT finished_at FROM jobs WHERE kind = 'audit' AND state = 'done'"
        " ORDER BY id DESC LIMIT 1"
    ).fetchone()

    failing = [
        {"check": row["check_name"], "area": row["area"], "status": row["status"]}
        for row in conn.execute(
            "SELECT check_name, area, status FROM security_state"
            " WHERE status IN ('fail', 'warn') ORDER BY area, check_name LIMIT 10"
        )
    ]

    domains_total = conn.execute("SELECT COUNT(DISTINCT name) FROM dns_history").fetchone()[0]
    new_domains = conn.execute(
        "SELECT COUNT(*) FROM (SELECT name, MIN(first_seen) AS first_seen"
        " FROM dns_history GROUP BY name) WHERE first_seen >= ?",
        ((datetime.now(UTC) - timedelta(hours=24)).isoformat(timespec="seconds"),),
    ).fetchone()[0]
    updates = conn.execute(
        "SELECT COUNT(DISTINCT package_id) FROM software"
        " WHERE available IS NOT NULL AND available != '' AND available != installed"
    ).fetchone()[0]

    return {
        "findings": {
            "open": int(open_total),
            "by_severity": {key: int(value) for key, value in counts.items()},
            "top_groups": groups,
            "newest": newest,
        },
        "incidents": {"count": len(clusters), "top": top_incidents},
        "scans": {
            "last": dict(last_scan) if last_scan is not None else None,
            "last_audit": last_audit["finished_at"] if last_audit is not None else None,
        },
        "security": {"failing": failing},
        "domains": {"total": int(domains_total), "new_24h": int(new_domains)},
        "software": {"updates": int(updates)},
        "anomalies": [
            {
                "label": item["label"],
                "today": item["today"],
                "baseline_mean": item["baseline_mean"],
                "ratio": item["ratio"],
            }
            for item in anomaly.detect(conn)
        ],
    }
