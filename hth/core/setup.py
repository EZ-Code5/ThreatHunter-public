"""Guided setup checklist.

The README lists everything in order, but on a fresh install the useful question
is "what is still missing *here*?". This module answers it from the database:
each step is a query, never a guess, and an unavailable credential store or
scheduler simply makes that step incomplete rather than breaking the page.

Order matters. The audit comes first because every later judgement (triage,
feeds, scheduling) depends on there being something to look at.
"""

from __future__ import annotations

from typing import Any

from . import humanize


def _action(url: str, label: str, *, method: str = "get", fields: dict[str, str] | None = None) -> dict[str, Any]:
    return {"url": url, "label": label, "method": method, "fields": fields or {}}


def checklist(conn: Any, *, include_optional: bool = True) -> list[dict[str, Any]]:
    """Every setup step with its current state.

    ``include_optional=False`` skips the steps that need the credential store or
    the task scheduler, so the dashboard can call this cheaply.
    """
    steps: list[dict[str, Any]] = []

    audit = conn.execute(
        "SELECT finished_at FROM jobs WHERE kind = 'audit' AND state = 'done'"
        " ORDER BY id DESC LIMIT 1"
    ).fetchone()
    steps.append(
        {
            "key": "audit",
            "core": True,
            "title": "Run the first full audit",
            "what": "Persistence, Defender posture, changes, listening ports and the event log "
            "in one pass. Everything else builds on its results.",
            "done": audit is not None,
            "detail": f"Last finished {humanize.age(audit['finished_at'])}" if audit else "Never run.",
            "action": None
            if audit
            else _action("/jobs/audit", "Run audit", method="post"),
        }
    )

    elevated = conn.execute(
        "SELECT finished_at FROM jobs WHERE kind = 'audit' AND elevated = 1"
        " AND state = 'done' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    steps.append(
        {
            "key": "elevated",
            "core": False,
            "title": "Run one audit elevated",
            "what": "Reads the Security log, Amcache, audit policy and Secure Boot/BitLocker "
            "state, which Windows hides from a normal process.",
            "done": elevated is not None,
            "detail": (
                f"Last elevated audit {humanize.age(elevated['finished_at'])}"
                if elevated
                else "Not done yet - those sources show as unknown on the CIS page."
            ),
            "action": None
            if elevated
            else _action("/jobs/audit", "Run elevated audit", method="post", fields={"elevated": "1"}),
        }
    )

    waiting = conn.execute("SELECT COUNT(*) FROM findings WHERE status = 'new'").fetchone()[0]
    steps.append(
        {
            "key": "triage",
            "core": True,
            "title": "Review the findings",
            "what": "Mark each one real, false positive or resolved. An empty queue is the "
            "normal state of a healthy PC.",
            "done": waiting == 0,
            "detail": f"{waiting} finding(s) waiting" if waiting else "Nothing waiting.",
            "action": None if waiting == 0 else _action("/findings?status=new", "Review findings"),
        }
    )

    if not include_optional:
        return steps

    indicators = conn.execute("SELECT COUNT(*) FROM indicators").fetchone()[0]
    last_ok = conn.execute("SELECT MAX(last_ok) FROM sources").fetchone()[0]
    steps.append(
        {
            "key": "feeds",
            "core": False,
            "title": "Update threat feeds",
            "what": "Downloads the IOC lists and the YARA Forge pack, so scans match something.",
            "done": bool(indicators),
            "detail": (
                f"{indicators:,} indicators, last success {humanize.age(last_ok)}"
                if indicators
                else "No indicators yet - downloads need an OTX or abuse.ch key."
            ),
            "action": _action("/jobs/feeds", "Update feeds", method="post"),
        }
    )

    from ..security import secrets

    secrets_status = secrets.describe_all()
    configured = [info for info in secrets_status.values() if info["status"] == "set"]
    steps.append(
        {
            "key": "keys",
            "core": False,
            "title": "Add an API key (optional)",
            "what": "VirusTotal, MalwareBazaar or AlienVault make file verdicts stronger. "
            "Without keys everything else still works.",
            "done": bool(configured),
            "detail": (
                f"{len(configured)} of {len(secrets_status)} keys set"
                if configured
                else "No keys set - hash lookups report \"not configured\"."
            ),
            "action": _action("/settings", "Open settings"),
        }
    )

    from ..integration import taskscheduler

    installed = taskscheduler.installed(conn)
    steps.append(
        {
            "key": "schedule",
            "core": False,
            "title": "Schedule background runs",
            "what": "Feeds, an audit and a report on a timer, so you do not have to remember.",
            "done": bool(installed),
            "detail": (
                f"{len(installed)} task(s) installed"
                if installed
                else "Not installed - everything runs only when you press a button."
            ),
            "action": None
            if installed
            else _action(
                "/settings/schedule", "Install tasks", method="post", fields={"enable": "1"}
            ),
        }
    )
    return steps


def summary(steps: list[dict[str, Any]]) -> dict[str, Any]:
    done = sum(1 for step in steps if step["done"])
    core_pending = [step for step in steps if step["core"] and not step["done"]]
    return {
        "done": done,
        "total": len(steps),
        "complete": done == len(steps),
        "percent": round(100 * done / len(steps)) if steps else 100,
        "core_pending": core_pending,
    }
