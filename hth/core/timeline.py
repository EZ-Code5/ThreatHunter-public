"""One reverse-chronological view over data the app already stores.

No new collection: findings, scan runs, CIS history, actions and certificate
changes are joined in Python, sorted by timestamp and capped. This is the
narrative companion to the triage inbox.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

MAX_EVENTS = 300


def _cutoff(days: int | None) -> str | None:
    if not days or days <= 0:
        return None
    return (datetime.now(UTC) - timedelta(days=days)).isoformat(timespec="seconds")


def events(conn: Any, *, days: int | None = 30, limit: int = 200) -> list[dict[str, Any]]:
    cutoff = _cutoff(days)
    cap = max(1, min(limit, MAX_EVENTS))
    out: list[dict[str, Any]] = []

    def add(
        ts: str | None,
        kind: str,
        title: str,
        detail: str,
        href: str,
        tone: str = "info",
        ref: str | None = None,
    ) -> None:
        if not ts or (cutoff is not None and ts < cutoff):
            return
        out.append(
            {
                "ts": ts,
                "kind": kind,
                "title": title,
                "detail": detail,
                "href": href,
                "tone": tone,
                "ref": ref,
            }
        )

    for row in conn.execute(
        "SELECT id, module, severity, title, status, last_seen FROM findings"
        " WHERE last_seen IS NOT NULL AND module != 'watchlist'"
    ):
        add(
            str(row["last_seen"]),
            "finding",
            str(row["title"]),
            f"{row['module']} · {row['severity']} · {row['status']}",
            f"/findings?q={quote(str(row['title'])[:80])}",
            str(row["severity"]),
            f"finding:{row['id']}",
        )

    for row in conn.execute(
        "SELECT id, kind, state, started_at, finished_at, files_seen FROM scan_runs"
    ):
        add(
            str(row["finished_at"] or row["started_at"]),
            "scan",
            f"{row['kind']} {row['state']}",
            f"{int(row['files_seen'] or 0)} file(s) seen",
            "/threat-scan",
            "ok" if row["state"] == "done" else "warn",
            f"scan:{row['id']}",
        )

    for row in conn.execute(
        "SELECT id, checked_at, score, grade, passed, failed FROM cis_history"
    ):
        add(
            str(row["checked_at"]),
            "cis",
            f"CIS assessment: {row['score']}% ({row['grade']})",
            f"{row['passed']} pass · {row['failed']} fail",
            "/cis",
            "ok" if int(row["score"] or 0) >= 70 else "warn",
            f"cis:{row['id']}",
        )

    for row in conn.execute("SELECT id, ts, kind, target FROM actions"):
        add(
            str(row["ts"]),
            "action",
            str(row["kind"]).replace("_", " "),
            str(row["target"]),
            "/audit",
            "info",
            f"action:{row['id']}",
        )

    for row in conn.execute(
        "SELECT store, thumbprint, subject, first_seen, last_seen, present FROM certificates"
        " WHERE baseline = 0"
    ):
        ref = f"certificate:{row['store']}|{row['thumbprint']}"
        if row["present"]:
            add(
                str(row["first_seen"]),
                "certificate",
                f"Certificate added: {row['subject'] or 'unknown'}",
                f"{row['store']}",
                "/certificates",
                "warn",
                ref,
            )
        else:
            add(
                str(row["last_seen"]),
                "certificate",
                f"Certificate removed: {row['subject'] or 'unknown'}",
                f"{row['store']}",
                "/certificates",
                "info",
                ref,
            )

    for row in conn.execute(
        "SELECT id, value, kind, note, last_matched, match_count FROM watchlist"
        " WHERE last_matched IS NOT NULL AND match_count > 0"
    ):
        add(
            str(row["last_matched"]),
            "watchlist",
            f"Watchlist hit: {row['value']}",
            f"{row['kind']} · {int(row['match_count'] or 0)} match(es)"
            + (f" · {row['note']}" if row["note"] else ""),
            "/watchlist",
            "medium",
            f"watchlist:{row['id']}",
        )

    for row in conn.execute(
        "SELECT id, kind, state, created_at, started_at, finished_at, message FROM jobs"
        " WHERE state IN ('done','partial','failed','cancelled')"
    ):
        add(
            str(row["finished_at"] or row["started_at"] or row["created_at"]),
            "job",
            f"{str(row['kind']).replace('_', ' ')}: {row['state']}",
            str(row["message"] or ""),
            "/",
            "ok" if row["state"] == "done" else "warn",
            f"job:{row['id']}",
        )

    out.sort(key=lambda item: item["ts"], reverse=True)
    return out[:cap]
