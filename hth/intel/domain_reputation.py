"""Domain reputation intel (VirusTotal domain lookups)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from . import lookups
from .indicators import normalize_value
from .virustotal import DomainIntel, VirusTotal


def _row_dict(row: Any) -> dict:
    """Build a domain reputation dict from an intel_lookups row."""
    detail = row["detail"]
    if isinstance(detail, str):
        try:
            detail = json.loads(detail)
        except (TypeError, ValueError):
            detail = {}
    if not isinstance(detail, dict):
        detail = {}
    return {
        "status": row["status"],
        "positives": int(detail.get("positives") or 0),
        "total": int(detail.get("total") or 0),
        "categories": detail.get("categories") or [],
        "reputation": detail.get("reputation"),
        "report_url": detail.get("report_url"),
        "summary": row["summary"],
        "checked_at": row["checked_at"],
        "error": detail.get("error"),
    }


def decorate(row: Any) -> dict:
    return _row_dict(row)


def lookup(conn, domain: str, vt: VirusTotal, *, now: str | None = None) -> dict:
    """Look up a domain's reputation; fresh cache rows skip the API call."""
    value = normalize_value("domain", domain)
    if not value:
        raise ValueError("not a domain")

    row = lookups.fresh(conn, "domain", value, source="virustotal")
    if row is not None:
        return _row_dict(row)

    intel: DomainIntel = vt.lookup_domain(value)

    if intel.status == "ok" and intel.positives > 0:
        status = "found"
        summary = f"{intel.positives}/{intel.total} engines"
    elif intel.status == "ok":
        status = "clean"
        summary = f"0/{intel.total} engines"
    elif intel.status == "not_found":
        status = "clean"
        summary = "not in VirusTotal"
    else:
        status = intel.status
        summary = intel.error or intel.status

    checked_at = now or datetime.now(UTC).isoformat(timespec="seconds")
    detail = {
        "provider_status": intel.status,
        "positives": intel.positives,
        "total": intel.total,
        "categories": intel.categories,
        "reputation": intel.reputation,
        "report_url": intel.report_url,
        "error": intel.error,
    }
    detail_json = json.dumps(detail, sort_keys=True)

    conn.execute(
        "INSERT INTO intel_lookups "
        "(kind, value, source, status, score, summary, detail, checked_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(kind, value, source) DO UPDATE SET "
        "status=excluded.status, score=excluded.score, summary=excluded.summary, "
        "detail=excluded.detail, checked_at=excluded.checked_at",
        ("domain", value, "virustotal", status, intel.positives, summary, detail_json, checked_at),
    )

    return {
        "status": status,
        "positives": intel.positives,
        "total": intel.total,
        "categories": intel.categories,
        "reputation": intel.reputation,
        "report_url": intel.report_url,
        "summary": summary,
        "checked_at": checked_at,
        "error": intel.error,
    }


def for_domains(conn, names: list[str]) -> dict[str, dict]:
    """Fetch cached domain intel for many domains at once."""
    rows = lookups.for_values(conn, "domain", names, source="virustotal")
    return {name: decorate(row) for name, row in rows.items()}
