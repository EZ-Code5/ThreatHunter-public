"""Diff, persist and flag auto-start entries.

A scan produces a fresh set of :class:`PersistenceEntry` objects. This module
reconciles them with the ``persistence_entries`` table:

* rows that did not exist before are flagged ``is_new`` and raise a finding,
* rows that already existed keep their ``first_seen`` and bump ``last_seen``,
* rows that vanished are reported once at info level (a disappearing auto-start
  entry is itself interesting, e.g. malware cleaning up after itself).
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from ...core import hashing
from ...core.findings import make_dedupe_key, utcnow
from ...core.models import RawFinding
from . import rules
from .models import PersistenceEntry

MODULE = "persistence"

#: Kept as a module-level re-export for existing callers.
file_sha256 = hashing.file_sha256


def sync(
    conn: sqlite3.Connection,
    entries: list[PersistenceEntry],
    *,
    scan_id: int | None = None,
    now: str | None = None,
    baseline: bool = False,
) -> tuple[int, list[RawFinding]]:
    """Upsert entries, detect new/removed ones and return findings.

    ``baseline=True`` is used for the very first scan: every entry is technically
    "new", and reporting 600 new-entry findings would train the user to ignore
    the page. The baseline is recorded silently; only later changes raise
    findings.
    """
    timestamp = now or utcnow()
    findings: list[RawFinding] = []
    seen_keys: set[str] = set()
    known_locations = {
        row["location"]
        for row in conn.execute("SELECT DISTINCT location FROM persistence_entries")
    }

    from ...core.allowlist import Allowlist

    allow = Allowlist.load(conn)

    for entry in entries:
        key = entry.compute_entry_key()
        seen_keys.add(key)
        previous = conn.execute(
            "SELECT id, first_seen, disabled_action_id, raw FROM persistence_entries"
            " WHERE entry_key = ?",
            (key,),
        ).fetchone()
        is_new = previous is None
        # The first scan that covers a newly added source records its initial
        # population silently. Otherwise adding a source (Print Monitors, LSA
        # packages) would report every stock Windows entry as a new auto-start.
        first_for_location = is_new and entry.location not in known_locations

        # Track whether the target file exists so a *disappearance* can be
        # reported on the next scan instead of re-reporting old broken entries.
        missing_now = bool(entry.resolved_path) and not Path(entry.resolved_path).exists()
        entry.raw["file_missing"] = missing_now
        was_missing: bool | None = None
        if previous is not None:
            try:
                was_missing = json.loads(previous["raw"] or "{}").get("file_missing")
            except ValueError:
                was_missing = None
        report_orphan = bool(
            missing_now
            and not baseline
            and not first_for_location
            and (is_new or was_missing is False)
        )

        conn.execute(
            """
            INSERT INTO persistence_entries
                (entry_key, location, key_path, name, command, resolved_path, sha256,
                 signer, sig_status, enabled, raw, first_seen, last_seen, scan_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(entry_key) DO UPDATE SET
                location = excluded.location,
                key_path = excluded.key_path,
                name = excluded.name,
                command = excluded.command,
                resolved_path = excluded.resolved_path,
                sha256 = excluded.sha256,
                signer = excluded.signer,
                sig_status = excluded.sig_status,
                enabled = excluded.enabled,
                raw = excluded.raw,
                last_seen = excluded.last_seen,
                scan_id = excluded.scan_id
            """,
            (
                key,
                entry.location,
                entry.key_path,
                entry.name,
                entry.command,
                entry.resolved_path,
                entry.sha256,
                entry.signer,
                entry.sig_status,
                int(entry.enabled),
                json.dumps(entry.raw, default=str),
                timestamp,
                timestamp,
                scan_id,
            ),
        )

        # Do not re-raise findings for entries the user has already disabled or
        # allow-listed (a false positive records the path or hash).
        if previous is not None and previous["disabled_action_id"]:
            continue
        if allow.blocks_hit(sha256=entry.sha256, path=entry.resolved_path):
            continue
        findings.extend(
            rules.evaluate(
                entry,
                is_new=is_new and not baseline and not first_for_location,
                report_orphan=report_orphan,
            )
        )

    _report_removed(conn, seen_keys, timestamp, findings)
    return len(entries), findings


def _report_removed(
    conn: sqlite3.Connection,
    seen_keys: set[str],
    timestamp: str,
    findings: list[RawFinding],
) -> None:
    """Report entries that existed before this scan and are now gone."""
    known = conn.execute(
        "SELECT entry_key, location, key_path, name, command FROM persistence_entries"
        " WHERE enabled = 1 AND disabled_action_id IS NULL"
    ).fetchall()
    for row in known:
        if row["entry_key"] in seen_keys:
            continue
        # Only report once: mark it by clearing enabled after reporting.
        conn.execute(
            "UPDATE persistence_entries SET enabled = 0, last_seen = ? WHERE entry_key = ?",
            (timestamp, row["entry_key"]),
        )
        findings.append(
            RawFinding(
                module=MODULE,
                title=f"Auto-start entry disappeared: {row['name']}",
                description=(
                    "This entry was present during the previous scan and is gone now. "
                    "Normal after uninstalling software, but worth checking when unexpected."
                ),
                severity="info",
                dedupe_key=make_dedupe_key(MODULE, row["entry_key"], "removed"),
                evidence={
                    "location": row["location"],
                    "key_path": row["key_path"],
                    "name": row["name"],
                    "command": row["command"],
                },
                entity_ref=row["entry_key"],
            )
        )


def list_entries(
    conn: sqlite3.Connection,
    *,
    location: str | None = None,
    only_flagged: bool = False,
    limit: int = 500,
) -> list[sqlite3.Row]:
    """Stored entries for the UI, newest scan first."""
    clauses = ["enabled = 1 OR disabled_action_id IS NOT NULL"]
    params: list[Any] = []
    if location:
        clauses.append("location = ?")
        params.append(location)
    params.append(limit)
    sql = (
        "SELECT * FROM persistence_entries WHERE "
        + " AND ".join(clauses)
        + " ORDER BY first_seen DESC, name COLLATE NOCASE LIMIT ?"
    )
    rows = list(conn.execute(sql, params))
    if not only_flagged:
        return rows

    flagged: list[Any] = []
    for row in rows:
        entry = _row_to_entry(row)
        if rules.evaluate(entry, is_new=False):
            flagged.append(row)
    return flagged


def _row_to_entry(row: sqlite3.Row) -> PersistenceEntry:
    return PersistenceEntry(
        location=row["location"],
        name=row["name"],
        command=row["command"] or "",
        key_path=row["key_path"],
        resolved_path=row["resolved_path"],
        enabled=bool(row["enabled"]),
        raw=json.loads(row["raw"] or "{}"),
        entry_key=row["entry_key"],
        sha256=row["sha256"],
        signer=row["signer"],
        sig_status=row["sig_status"],
    )


def stats(conn: sqlite3.Connection) -> dict[str, int]:
    total = conn.execute(
        "SELECT COUNT(*) FROM persistence_entries WHERE enabled = 1"
    ).fetchone()[0]
    unsigned = conn.execute(
        "SELECT COUNT(*) FROM persistence_entries WHERE enabled = 1 AND sig_status IN ('unsigned','invalid')"
    ).fetchone()[0]
    return {"total": total, "unsigned": unsigned}
