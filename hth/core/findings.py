"""The findings engine.

Single place that decides:

* how a collector's raw observation becomes a stable finding (``dedupe_key``),
* whether a repeat observation creates a new row or bumps an existing one,
* how severity is capped so a single noisy feed cannot scream "High".

Rule enforced here (from the review of the PRD): severity can only reach
``high`` when the caller supplies an explicit escalation reason. Collectors that
merely observe "this is unsigned" stay at medium or below.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from .models import SEVERITY_ORDER, RawFinding, severity_rank


def utcnow() -> str:
    """ISO-8601 UTC timestamp with second precision."""
    return datetime.now(UTC).isoformat(timespec="seconds")


def make_dedupe_key(module: str, entity: str, reason: str) -> str:
    """Stable identity for "this specific problem with this specific thing"."""
    digest = hashlib.sha256(f"{module}|{entity}|{reason}".encode()).hexdigest()[:32]
    return f"{module}:{digest}"


def clamp_severity(severity: str, *, allow_high: bool = False) -> str:
    """Cap severity at medium unless the collector explicitly justifies high."""
    if severity_rank(severity) >= severity_rank("high") and not allow_high:
        return "medium"
    return severity if severity in SEVERITY_ORDER else "info"


def ingest(
    conn: sqlite3.Connection,
    findings: Iterable[RawFinding],
    *,
    now: str | None = None,
) -> int:
    """Upsert findings by ``dedupe_key``. Returns the number of rows touched.

    A finding the user already triaged (acknowledged / false positive /
    resolved) keeps its status but still refreshes ``last_seen`` and the
    occurrence counter, so a re-appearing problem is visible without losing the
    user's decision.
    """
    timestamp = now or utcnow()
    touched = 0
    for finding in findings:
        key = finding.dedupe_key or make_dedupe_key(
            finding.module, finding.entity_ref or finding.title, "default"
        )
        severity = clamp_severity(finding.severity, allow_high=finding.escalate)
        evidence = json.dumps(finding.evidence, ensure_ascii=False, sort_keys=True, default=str)

        row = conn.execute("SELECT id, severity FROM findings WHERE dedupe_key = ?", (key,)).fetchone()
        if row is None:
            conn.execute(
                "INSERT INTO findings (dedupe_key, module, severity, title, description, evidence,"
                " entity_ref, status, first_seen, last_seen, occurrences, guidance_key, scan_id)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, 'new', ?, ?, 1, ?, ?)",
                (
                    key,
                    finding.module,
                    severity,
                    finding.title,
                    finding.description,
                    evidence,
                    finding.entity_ref,
                    timestamp,
                    timestamp,
                    finding.guidance_key,
                    finding.scan_ref,
                ),
            )
        else:
            # Keep the highest severity ever observed for this same problem,
            # unless the collector explicitly reclassified it.
            previous = row["severity"] if isinstance(row, sqlite3.Row) else row[1]
            if finding.allow_downgrade or severity_rank(severity) > severity_rank(previous):
                effective = severity
            else:
                effective = previous
            conn.execute(
                "UPDATE findings SET last_seen = ?, occurrences = occurrences + 1, severity = ?,"
                " title = ?, description = ?, evidence = ?,"
                " guidance_key = COALESCE(?, guidance_key),"
                " scan_id = COALESCE(?, scan_id),"
                " reopened_at = CASE WHEN auto_resolved = 1 THEN ? ELSE reopened_at END,"
                " status = CASE WHEN auto_resolved = 1 THEN 'new' ELSE status END,"
                " auto_resolved = 0 WHERE id = ?",
                (
                    timestamp,
                    effective,
                    finding.title,
                    finding.description,
                    evidence,
                    finding.guidance_key,
                    finding.scan_ref,
                    timestamp,
                    row["id"] if isinstance(row, sqlite3.Row) else row[0],
                ),
            )
        # Keep what this run observed, including its own severity and evidence.
        # The inbox row above can change many times during the retention window.
        if finding.scan_ref is not None:
            conn.execute(
                "INSERT INTO scan_observations"
                " (scan_id, dedupe_key, severity, title, description, evidence, last_seen)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (finding.scan_ref, key, severity, finding.title, finding.description, evidence, timestamp),
            )
        touched += 1
    return touched


def list_findings(
    conn: sqlite3.Connection,
    *,
    severity: str | None = None,
    module: str | None = None,
    status: str | None = None,
    query: str | None = None,
    days: int | str | None = None,
    limit: int = 200,
    offset: int = 0,
) -> list[sqlite3.Row]:
    """Newest-first findings with optional filters and a free-text search."""
    clauses: list[str] = []
    params: list[Any] = []
    if severity:
        clauses.append("severity = ?")
        params.append(severity)
    if module:
        clauses.append("module = ?")
        params.append(module)
    if status == "open":
        clauses.append("status IN ('new','acknowledged')")
    elif status == "new_24h":
        clauses.append("status = 'new' AND first_seen >= ?")
        params.append((datetime.now(UTC) - timedelta(hours=24)).isoformat(timespec="seconds"))
    elif status:
        clauses.append("status = ?")
        params.append(status)
    if days is not None:
        try:
            window = int(days)
        except (TypeError, ValueError) as exc:
            raise ValueError("days must be a whole number between 1 and 365") from exc
        if not 1 <= window <= 365:
            raise ValueError("days must be between 1 and 365")
        cutoff = (datetime.now(UTC) - timedelta(days=window)).isoformat(timespec="seconds")
        clauses.append("last_seen >= ?")
        params.append(cutoff)
    if query:
        like = f"%{query.strip()}%"
        clauses.append(
            "(title LIKE ? OR description LIKE ? OR evidence LIKE ? OR entity_ref LIKE ?)"
        )
        params.extend([like, like, like, like])
    where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
    params.extend([limit, offset])
    return list(
        conn.execute(
            f"SELECT * FROM findings{where} ORDER BY last_seen DESC, id DESC LIMIT ? OFFSET ?", params
        )
    )


def review_counts(conn: sqlite3.Connection) -> dict[str, Any]:
    """The open inbox includes both outstanding and acknowledged findings."""
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    awaiting = counts.copy()
    for row in conn.execute(
        "SELECT severity, COUNT(*) AS n, SUM(status = 'new') AS waiting FROM findings"
        " WHERE status IN ('new','acknowledged') GROUP BY severity"
    ):
        counts[row["severity"]] = row["n"]
        awaiting[row["severity"]] = row["waiting"]
    return {
        "by_severity": counts, "awaiting_by_severity": awaiting,
        "open": sum(counts.values()), "awaiting_review": sum(awaiting.values()),
        "acknowledged": sum(counts.values()) - sum(awaiting.values()),
    }


def severity_counts(conn: sqlite3.Connection) -> dict[str, int]:
    return review_counts(conn)["by_severity"]


def set_status(conn: sqlite3.Connection, finding_id: int, new_status: str) -> bool:
    """Update a finding's triage status; validates the value."""
    if new_status not in {"new", "acknowledged", "false_positive", "resolved"}:
        raise ValueError(f"invalid status: {new_status}")
    cur = conn.execute(
        "UPDATE findings SET status = ?, auto_resolved = 0, decision_at = ? WHERE id = ?",
        (new_status, utcnow() if new_status != "new" else None, finding_id),
    )
    return cur.rowcount > 0


def set_status_many(conn: sqlite3.Connection, ids: list[int], new_status: str) -> int:
    """Triage a batch, returning how many rows changed."""
    if new_status not in {"acknowledged", "false_positive", "resolved"}:
        raise ValueError(f"invalid triage status: {new_status}")
    wanted = [int(item) for item in ids if int(item) > 0]
    if not wanted:
        return 0
    placeholders = ",".join("?" * len(wanted))
    cur = conn.execute(
        f"UPDATE findings SET status = ?, auto_resolved = 0, decision_at = ? WHERE status = 'new' AND id IN ({placeholders})",  # noqa: S608
        [new_status, utcnow(), *wanted],
    )
    return int(cur.rowcount or 0)


def resolve_clean_check(conn: sqlite3.Connection, module: str, check: str) -> int:
    """Auto-close the state finding for a check that a complete scan found clean.

    Only the ``state`` finding is touched; drift-history rows with the same
    entity are kept. ``false_positive`` and user-resolved rows are left alone.
    The ``auto_resolved`` flag lets ingest() reopen this exact row if the state
    problem comes back, without reopening a user's decision.
    """
    return auto_close(conn, make_dedupe_key(module, check, "state"))


def auto_close(conn: sqlite3.Connection, key: str) -> int:
    """Close a clean state until it recurs. Manual closures stay closed."""
    cur = conn.execute(
        "UPDATE findings SET status = 'resolved', auto_resolved = 1, decision_at = NULL"
        " WHERE dedupe_key = ? AND status IN ('new', 'acknowledged')",
        (key,),
    )
    return int(cur.rowcount or 0)


def triage_groups(conn: sqlite3.Connection, *, limit: int | None = None) -> list[dict[str, Any]]:
    """New findings grouped by module and guidance key, worst first.

    The six "new device" rows become one group; the user sees one decision point
    with a count and can triage every member at once.
    """
    rank = (
        "MAX(CASE severity WHEN 'high' THEN 4 WHEN 'medium' THEN 3"
        " WHEN 'low' THEN 2 ELSE 1 END)"
    )
    rows = conn.execute(
        "SELECT module,"
        " COALESCE(NULLIF(guidance_key, ''),"
        "   CASE WHEN instr(title, ':') > 0"
        "     THEN substr(title, 1, instr(title, ':') - 1)"
        "     ELSE title END) AS group_key,"
        f" COUNT(*) AS n, {rank} AS rank, MIN(first_seen) AS first_seen,"
        " MAX(last_seen) AS last_seen, GROUP_CONCAT(id) AS ids,"
        " json_group_array(title) AS titles"
        " FROM findings WHERE status = 'new'"
        " GROUP BY module, group_key"
        " ORDER BY rank DESC, last_seen DESC LIMIT ?",
        (-1 if limit is None else max(1, limit),),
    )
    severities = {4: "high", 3: "medium", 2: "low", 1: "info"}
    groups: list[dict[str, Any]] = []
    for row in rows:
        titles = json.loads(row["titles"])
        ids = [int(part) for part in str(row["ids"] or "").split(",") if part.isdigit()]
        groups.append(
            {
                "module": row["module"],
                "key": row["group_key"],
                "count": int(row["n"]),
                "severity": severities.get(int(row["rank"] or 1), "info"),
                "first_seen": row["first_seen"],
                "last_seen": row["last_seen"],
                "ids": ids,
                "id_text": ",".join(str(item) for item in ids),
                "title": titles[0] if titles else row["group_key"],
                "titles": titles,
            }
        )
    return groups


def triage(
    conn: sqlite3.Connection, finding_id: int, new_status: str
) -> list[tuple[str, str]]:
    """Change a finding's status, recording an allow-list entry for false positives.

    Returns the allow-list entries that were added (empty for other statuses).
    """
    row = get_finding(conn, finding_id)
    if row is None:
        raise ValueError(f"unknown finding: {finding_id}")
    if not set_status(conn, finding_id, new_status):
        return []
    if new_status != "false_positive":
        return []

    from . import allowlist

    return allowlist.add_for_finding(conn, row)


def get_finding(conn: sqlite3.Connection, finding_id: int) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
