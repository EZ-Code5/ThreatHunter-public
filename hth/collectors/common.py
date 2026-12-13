"""Shared helpers for collectors: security-posture state with drift detection."""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from ..core.findings import make_dedupe_key, utcnow
from ..core.models import RawFinding

STATUS_RANK = {"unavailable": -1, "ok": 0, "info": 0, "warn": 1, "fail": 2}

SEVERITY_FOR_STATUS = {
    "ok": "info",
    "info": "info",
    "warn": "low",
    "fail": "medium",
    "unavailable": "info",
}


def upsert_state(
    conn: sqlite3.Connection,
    check: str,
    area: str,
    status: str,
    detail: dict[str, Any],
    *,
    now: str | None = None,
) -> str | None:
    """Record one posture check and return the previous status (or ``None``)."""
    timestamp = now or utcnow()
    row = conn.execute(
        "SELECT status FROM security_state WHERE check_name = ?", (check,)
    ).fetchone()
    previous = row["status"] if row is not None else None
    conn.execute(
        "INSERT INTO security_state (check_name, area, status, detail, first_seen, last_seen)"
        " VALUES (?, ?, ?, ?, ?, ?)"
        " ON CONFLICT(check_name) DO UPDATE SET status = excluded.status, detail = excluded.detail,"
        " area = excluded.area, last_seen = excluded.last_seen",
        (check, area, status, json.dumps(detail, default=str), timestamp, timestamp),
    )
    return previous


def state_finding(
    check: str,
    area: str,
    title: str,
    description: str,
    severity: str,
    evidence: dict[str, Any],
    *,
    escalate: bool = False,
) -> RawFinding:
    """Build a finding for a failed/warned posture check."""
    return RawFinding(
        module=area,
        title=title,
        description=description,
        severity=severity,  # type: ignore[arg-type]
        dedupe_key=make_dedupe_key(area, check, "state"),
        evidence=evidence,
        entity_ref=check,
        escalate=escalate,
        guidance_key=check,
    )


def drift_finding(
    check: str,
    area: str,
    previous: str,
    current: str,
    detail: dict[str, Any],
) -> RawFinding | None:
    """Report a check that got worse since the previous scan.

    A setting moving from ok to warn/fail is one of the highest-signal events a
    home threat hunter can surface: it is exactly what malware does first.
    """
    if previous is None or not previous:
        return None
    if previous == "unavailable":
        # Gaining the ability to read a check is not a security change.
        return None
    if STATUS_RANK.get(current, 0) <= STATUS_RANK.get(previous, 0):
        return None
    return RawFinding(
        module=area,
        title=f"Security setting changed: {check}",
        description=(
            f"This check was '{previous}' during the previous scan and is now '{current}'. "
            "Something modified a security setting on this machine."
        ),
        severity="medium",
        dedupe_key=make_dedupe_key(area, check, f"drift:{previous}->{current}"),
        evidence={"check": check, "previous": previous, "current": current, **detail},
        entity_ref=check,
        guidance_key=check,
        escalate=True,
    )
