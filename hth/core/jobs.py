"""Job queue: every long task runs in its own process.

Rationale (from the architecture review): a web server that stays unelevated
forever can still offer "elevated scan" by spawning a short-lived worker through
UAC. The worker writes to the same SQLite database, so the UI can follow
progress from the ``jobs`` table and survive a browser refresh or a worker
crash.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .. import config, db
from .findings import ingest, utcnow
from .models import CollectorContext, CollectorResult
from .winapi.runner import is_elevated, python_worker_argv, spawn_detached

PROJECT_ROOT = Path(__file__).resolve().parents[2]

TERMINAL_STATES = {"done", "partial", "failed", "cancelled"}


class JobCancelled(Exception):
    """Raised inside a handler when the user asked to cancel the job."""


def load_handlers() -> dict[str, Callable[..., CollectorResult]]:
    """Import the collector registry lazily to avoid an import cycle."""
    from ..collectors import COLLECTORS

    return COLLECTORS


def create_job(
    conn: sqlite3.Connection,
    kind: str,
    params: dict[str, Any] | None = None,
    *,
    elevated: bool = False,
    scheduled: bool = False,
) -> int:
    """Insert a queued job and return its id."""
    cursor = conn.execute(
        "INSERT INTO jobs (kind, params, state, elevated, created_at, scheduled)"
        " VALUES (?, ?, 'queued', ?, ?, ?)",
        (kind, json.dumps(params or {}), int(elevated), utcnow(), int(scheduled)),
    )
    return int(cursor.lastrowid or 0)


def spawn(job_id: int, *, elevated: bool = False) -> int:
    """Start the worker process for a job. Returns the child PID (0 if UAC)."""
    return spawn_detached(
        python_worker_argv(job_id),
        cwd=str(PROJECT_ROOT),
        elevated=elevated,
    )


def queue_and_spawn(
    kind: str,
    params: dict[str, Any] | None = None,
    *,
    elevated: bool = False,
) -> int:
    """Convenience for the web layer: create the row, then start the worker."""
    handlers = load_handlers()
    if kind not in handlers:
        raise ValueError(f"unknown job kind: {kind}")
    with db.session() as conn:
        if kind == "domain_update":
            # Two tabs must not start duplicate workers or concurrent UAC prompts.
            conn.execute("BEGIN IMMEDIATE")
            active = active_job(conn, kind)
            if active is not None:
                return int(active["id"])
            params = {"sysmon": elevated}
        job_id = create_job(conn, kind, params, elevated=elevated)
    try:
        spawn(job_id, elevated=elevated)
    except OSError as exc:  # pragma: no cover - environment specific
        with db.session() as conn:
            conn.execute(
                "UPDATE jobs SET state='failed', error=?, finished_at=? WHERE id=?",
                (f"could not start worker: {exc}", utcnow(), job_id),
            )
    return job_id


# --------------------------------------------------------------------------
# Composite-job steps
# --------------------------------------------------------------------------


def create_steps(conn: sqlite3.Connection, job_id: int, steps: list[tuple[str, str]]) -> None:
    """Create the ordered step list for a composite job."""
    for index, (key, label) in enumerate(steps, start=1):
        conn.execute(
            "INSERT OR REPLACE INTO job_steps (job_id, step, key, label, state)"
            " VALUES (?, ?, ?, ?, 'pending')",
            (job_id, index, key, label),
        )


def start_step(conn: sqlite3.Connection, job_id: int, key: str) -> None:
    conn.execute(
        "UPDATE job_steps SET state = 'running', started_at = ?, message = ''"
        " WHERE job_id = ? AND key = ?",
        (utcnow(), job_id, key),
    )


def step_message(conn: sqlite3.Connection, job_id: int, key: str, message: str) -> None:
    conn.execute(
        "UPDATE job_steps SET message = ? WHERE job_id = ? AND key = ?",
        (message[:300], job_id, key),
    )


def finish_step(
    conn: sqlite3.Connection,
    job_id: int,
    key: str,
    *,
    state: str = "done",
    message: str = "",
) -> None:
    conn.execute(
        "UPDATE job_steps SET state = ?, message = ?, finished_at = ?"
        " WHERE job_id = ? AND key = ?",
        (state, message[:300], utcnow(), job_id, key),
    )


def skip_pending_steps(
    conn: sqlite3.Connection, job_id: int, *, message: str = "not run"
) -> None:
    conn.execute(
        "UPDATE job_steps SET state = 'skipped', message = ?, finished_at = ?"
        " WHERE job_id = ? AND state IN ('pending', 'running')",
        (message, utcnow(), job_id),
    )


def steps_for(conn: sqlite3.Connection, job_id: int) -> list[Any]:
    return list(
        conn.execute(
            "SELECT * FROM job_steps WHERE job_id = ? ORDER BY step", (job_id,)
        )
    )


class Progress:
    """Throttled progress/cancel reporter bound to one worker connection."""

    def __init__(self, conn: sqlite3.Connection, job_id: int) -> None:
        self.conn = conn
        self.job_id = job_id
        self._last_commit = 0

    def update(self, current: int, total: int, message: str = "") -> None:
        self.conn.execute(
            "UPDATE jobs SET progress = ?, total = ?, message = ? WHERE id = ?",
            (int(current), int(total), message[:400], self.job_id),
        )

    def cancel_requested(self) -> bool:
        row = self.conn.execute("SELECT state FROM jobs WHERE id = ?", (self.job_id,)).fetchone()
        return row is not None and row["state"] == "cancel_requested"


def run_job(job_id: int) -> int:
    """Worker entry point. Returns a process exit code."""
    config.PATHS.ensure()
    handlers = load_handlers()

    with db.session(autocommit=True) as conn:
        job = conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
        if job is None:
            return 2
        if job["state"] in TERMINAL_STATES:
            return 0

        elevated = is_elevated()
        conn.execute(
            "UPDATE jobs SET state = 'running', started_at = ?, pid = ?, message = ?, elevated = ? WHERE id = ?",
            (utcnow(), _current_pid(), f"{job['kind']}: starting", int(elevated), job_id),
        )

        handler = handlers.get(job["kind"])
        if handler is None:
            conn.execute(
                "UPDATE jobs SET state = 'failed', error = ?, finished_at = ? WHERE id = ?",
                (f"no handler registered for {job['kind']}", utcnow(), job_id),
            )
            return 2

        progress = Progress(conn, job_id)
        params = json.loads(job["params"] or "{}")
        ctx = CollectorContext(
            conn=conn,
            paths=config.PATHS,
            settings=config.all_settings(conn),
            is_elevated=elevated,
            publish_stage=(lambda items: ingest(conn, items)) if job["kind"] == "refresh" else None,
            run_powershell=None,  # filled below to keep imports local
            run_command=None,
            log=lambda message: _append_message(conn, job_id, message),
            progress=progress.update,
            cancel_requested=progress.cancel_requested,
            job_id=job_id,
        )

        from .winapi.runner import run_command as _run_command
        from .winapi.runner import run_powershell as _run_powershell

        ctx.run_powershell = _run_powershell
        ctx.run_command = _run_command

        try:
            result = handler(ctx, params)
            if not isinstance(result, CollectorResult):
                result = CollectorResult()
            if ctx.publish_stage is None:
                ingest(conn, result.findings)
            notified = _notify_high_signal(ctx.settings, job["kind"], result.findings)
            if not notified:
                _notify_digest(conn, job["kind"])
            state = "cancelled" if progress.cancel_requested() else "done"
            message = f"{job['kind']}: {result.items} item(s), {len(result.findings)} finding(s)"
            if job["kind"] == "domain_update" and result.notes:
                message = result.notes[0]
            if result.unavailable and job["kind"] in {
                "audit", "refresh", "feeds", "threatscan", "software", "domain_update",
                "forensics",
            }:
                if state == "done":
                    state = "partial"
                message += " · " + " · ".join(result.unavailable)[:1200]
            conn.execute(
                "UPDATE jobs SET state = ?, finished_at = ?, progress = total, message = ? WHERE id = ?",
                (
                    state,
                    utcnow(),
                    message,
                    job_id,
                ),
            )
            return 3 if job["scheduled"] and state == "partial" else 0
        except JobCancelled:
            skip_pending_steps(conn, job_id, message="job cancelled")
            conn.execute(
                "UPDATE jobs SET state = 'cancelled', finished_at = ?, message = ? WHERE id = ?",
                (utcnow(), f"{job['kind']}: cancelled", job_id),
            )
            return 0
        except Exception as exc:  # noqa: BLE001 - a broken collector must not wedge the app
            conn.execute(
                "UPDATE job_steps SET state = 'failed', message = ?, finished_at = ?"
                " WHERE job_id = ? AND state = 'running'",
                (f"{type(exc).__name__}: {exc}"[:300], utcnow(), job_id),
            )
            skip_pending_steps(conn, job_id, message="not run after failure")
            conn.execute(
                "UPDATE jobs SET state = 'failed', error = ?, finished_at = ?, message = ? WHERE id = ?",
                (f"{type(exc).__name__}: {exc}", utcnow(), f"{job['kind']}: failed", job_id),
            )
            return 1


def _current_pid() -> int:
    import os

    return os.getpid()


def _notify_high_signal(settings: dict[str, Any], kind: str, findings: list[Any]) -> bool:
    """Show a toast when a run produced findings at or above the threshold."""
    from .models import severity_rank

    threshold = str(settings.get("notify_min_severity") or "high")
    notable = [f for f in findings if severity_rank(str(getattr(f, "severity", "info"))) >= severity_rank(threshold)]
    if not notable:
        return False
    try:
        from ..integration import toast

        toast.notify(
            "Home Threat Hunter",
            f"{len(notable)} finding(s) at {threshold} or above from the {kind} run.",
        )
        return True
    except Exception:  # noqa: BLE001 - a notification must never break a job
        return False


def _notify_digest(conn: sqlite3.Connection, kind: str) -> None:
    """A scheduled audit ending with a 'since yesterday' toast."""
    if kind != "audit":
        return
    try:
        from ..integration import toast
        from .digest import build

        data = build(conn)
        if not data["has_news"]:
            return
        toast.notify("Since yesterday", str(data["summary"])[:240])
    except Exception:  # noqa: BLE001 - a notification must never break a job
        return


def _append_message(conn: sqlite3.Connection, job_id: int, message: str) -> None:
    conn.execute(
        "UPDATE jobs SET message = ? WHERE id = ?",
        (message[:400], job_id),
    )


def request_cancel(conn: sqlite3.Connection, job_id: int) -> bool:
    """Ask a running worker to stop at the next safe point."""
    cur = conn.execute(
        "UPDATE jobs SET state = 'cancel_requested' WHERE id = ? AND state IN ('queued', 'running')",
        (job_id,),
    )
    return cur.rowcount > 0


def recent_jobs(conn: sqlite3.Connection, limit: int = 20) -> list[sqlite3.Row]:
    return list(
        conn.execute("SELECT * FROM jobs ORDER BY id DESC LIMIT ?", (limit,))
    )


def get_job(conn: sqlite3.Connection, job_id: int) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()


def active_job(conn: sqlite3.Connection, kind: str | None = None) -> sqlite3.Row | None:
    """Oldest non-terminal job, optionally filtered by kind."""
    if kind:
        return conn.execute(
            "SELECT * FROM jobs WHERE state IN ('queued','running','cancel_requested')"
            " AND kind = ? ORDER BY id LIMIT 1",
            (kind,),
        ).fetchone()
    return conn.execute(
        "SELECT * FROM jobs WHERE state IN ('queued','running','cancel_requested')"
        " ORDER BY id LIMIT 1"
    ).fetchone()


def reap_stale_jobs(conn: sqlite3.Connection) -> int:
    """Mark jobs left 'running' by a dead worker (e.g. after a reboot) as failed."""
    import psutil

    stale = 0
    for row in conn.execute("SELECT id, pid FROM jobs WHERE state IN ('running', 'cancel_requested')"):
        pid = row["pid"]
        alive = False
        if pid:
            try:
                alive = psutil.pid_exists(int(pid))
            except Exception:
                alive = False
        if not alive:
            conn.execute(
                "UPDATE job_steps SET state='failed', finished_at=?, message='worker disappeared'"
                " WHERE job_id=? AND state='running'", (utcnow(), row["id"]),
            )
            skip_pending_steps(conn, row["id"])
            conn.execute(
                "UPDATE jobs SET state = 'failed', error = ?, finished_at = ? WHERE id = ?",
                ("worker process disappeared", utcnow(), row["id"]),
            )
            stale += 1
    return stale
