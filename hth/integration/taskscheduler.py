"""Scheduled tasks: register, inspect and adjust the app's own background runs.

Two tasks, both under a dedicated folder so they are easy to find and to remove:

    \\HomeThreatHunter\\Nightly audit   daily at HH:MM   hth.cli audit
    \\HomeThreatHunter\\Feed update     every N hours    hth.cli feeds

Only ``schtasks`` is used, so no admin rights and no PowerShell policy changes.
Each task is created, disabled, re-timed and removed on its own; removal deletes
exactly its own task name.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..core.findings import utcnow
from ..core.winapi.runner import run_command

FOLDER = "\\HomeThreatHunter\\"

DEFAULT_AUDIT_TIME = "02:00"
DEFAULT_SCAN_TIME = "04:00"
DEFAULT_FEED_HOURS = 6
DEFAULT_FEED_START = "03:00"
FEED_INTERVALS = (1, 2, 3, 4, 6, 8, 12, 24)

_TIME_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")


@dataclass(frozen=True, slots=True)
class TaskSpec:
    """One background job definition."""

    name: str          # task name inside the folder
    kind: str
    schedule: dict[str, list[str]]
    args: tuple[str, ...]
    description: str

    @property
    def full_name(self) -> str:
        return f"{FOLDER}{self.name}"

    @property
    def schedule_text(self) -> str:
        if self.kind in {"audit", "threatscan"}:
            return f"daily at {self.schedule.get('st', ['02:00'])[0]}"
        hours = (self.schedule.get("mo") or ["6"])[0]
        start = (self.schedule.get("st") or ["03:00"])[0]
        return f"every {hours} hour{'s' if str(hours) != '1' else ''} from {start}"


def specs(settings: dict[str, Any] | None = None) -> tuple[TaskSpec, ...]:
    """The two definitions, built from the current schedule settings."""
    values = settings or {}
    audit_time = _valid_time(str(values.get("schedule_audit_time") or ""), DEFAULT_AUDIT_TIME)
    scan_time = _valid_time(str(values.get("schedule_scan_time") or ""), DEFAULT_SCAN_TIME)
    feed_hours = _valid_interval(values.get("schedule_feed_hours", DEFAULT_FEED_HOURS))
    feed_start = _valid_time(str(values.get("schedule_feed_start") or ""), DEFAULT_FEED_START)
    return (
        TaskSpec(
            name="Nightly audit",
            kind="audit",
            schedule={"sc": ["daily"], "st": [audit_time]},
            args=("audit",),
            description=(
                "Defender, posture, persistence and change checks daily. "
                "This does not run the file/YARA threat scan."
            ),
        ),
        TaskSpec(
            name="Quick threat scan",
            kind="threatscan",
            schedule={"sc": ["daily"], "st": [scan_time]},
            args=("scan",),
            description=(
                "Quick file/YARA/IOC scan, process and network check, and a DNS cache "
                "snapshot. This is the task that fills Observed domains."
            ),
        ),
        TaskSpec(
            name="Feed update",
            kind="feeds",
            schedule={"sc": ["hourly"], "mo": [str(feed_hours)], "st": [feed_start]},
            args=("feeds",),
            description="Refresh threat-intel indicators on an interval.",
        ),
    )


SPECS: tuple[TaskSpec, ...] = ()


def _valid_time(value: str, default: str) -> str:
    return value if _TIME_RE.match(value or "") else default


def _valid_interval(value: Any) -> int:
    try:
        hours = int(value)
    except (TypeError, ValueError):
        return DEFAULT_FEED_HOURS
    return hours if hours in FEED_INTERVALS else DEFAULT_FEED_HOURS


def is_valid_time(value: str | None) -> bool:
    return bool(_TIME_RE.match(value or ""))


def is_valid_interval(value: Any) -> bool:
    try:
        return int(value) in FEED_INTERVALS
    except (TypeError, ValueError):
        return False


SPECS: tuple[TaskSpec, ...] = specs({})


def _interpreter() -> str:
    executable = Path(sys.executable)
    windowless = executable.with_name("pythonw.exe")
    return str(windowless if windowless.exists() else executable)


def build_command(spec: TaskSpec) -> str:
    """Full command line the task runs (windowless so no console flashes)."""
    return f'"{_interpreter()}" -m hth.cli ' + " ".join(spec.args)


def _create_args(spec: TaskSpec) -> list[str]:
    argv = ["schtasks", "/create", "/tn", spec.full_name, "/tr", build_command(spec), "/f"]
    for key, values in spec.schedule.items():
        argv.append(f"/{key}")
        argv.extend(values)
    return argv


def _record(conn: Any, spec: TaskSpec) -> None:
    conn.execute(
        "INSERT INTO scheduled_tasks (name, kind, schedule, command, created_at)"
        " VALUES (?, ?, ?, ?, ?)"
        " ON CONFLICT(name) DO UPDATE SET created_at = excluded.created_at,"
        " removed_at = NULL, command = excluded.command, schedule = excluded.schedule",
        (spec.full_name, spec.kind, spec.schedule_text, build_command(spec), utcnow()),
    )


def create_one(conn: Any, spec: TaskSpec) -> tuple[bool, str | None]:
    """Create or replace one task. Returns ``(ok, error)``."""
    output = run_command(_create_args(spec), timeout=30)
    if output is None:
        return False, f"{spec.name}: schtasks refused the task"
    if "SUCCESS" not in output.upper() and "成功" not in output:
        return False, f"{spec.name}: {output.strip()[:160]}"
    _record(conn, spec)
    return True, None


def remove_one(conn: Any, spec: TaskSpec) -> tuple[bool, str | None]:
    """Delete one task. Returns ``(ok, error)``."""
    output = run_command(["schtasks", "/delete", "/tn", spec.full_name, "/f"], timeout=30)
    if output is None:
        return False, f"{spec.name}: schtasks could not delete the task"
    if "SUCCESS" not in output.upper() and "成功" not in output:
        return False, f"{spec.name}: {output.strip()[:160]}"
    conn.execute(
        "UPDATE scheduled_tasks SET removed_at = ? WHERE name = ?", (utcnow(), spec.full_name)
    )
    return True, None


def create_all(
    conn: Any, settings: dict[str, Any] | None = None
) -> tuple[list[str], list[str]]:
    """Create both tasks. Returns ``(created, errors)``."""
    created: list[str] = []
    errors: list[str] = []
    for spec in specs(settings):
        ok, error = create_one(conn, spec)
        if ok:
            created.append(spec.full_name)
        elif error:
            errors.append(error)
    return created, errors


def remove_all(
    conn: Any, settings: dict[str, Any] | None = None
) -> tuple[list[str], list[str]]:
    """Delete both tasks. Returns ``(removed, errors)``."""
    removed: list[str] = []
    errors: list[str] = []
    for spec in specs(settings):
        ok, error = remove_one(conn, spec)
        if ok:
            removed.append(spec.full_name)
        elif error:
            errors.append(error)
    return removed, errors


def installed(conn: Any) -> list[Any]:
    return list(
        conn.execute(
            "SELECT * FROM scheduled_tasks WHERE removed_at IS NULL ORDER BY name"
        )
    )


def installed_kinds(conn: Any) -> set[str]:
    return {
        str(row["kind"])
        for row in conn.execute(
            "SELECT kind FROM scheduled_tasks WHERE removed_at IS NULL"
        )
    }


def rows(conn: Any, settings: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Everything the Settings page needs, one entry per task."""
    active = installed_kinds(conn)
    out: list[dict[str, Any]] = []
    for spec in specs(settings):
        last = conn.execute(
            "SELECT finished_at, state FROM jobs WHERE kind = ? AND state = 'done'"
            " ORDER BY id DESC LIMIT 1",
            (spec.kind,),
        ).fetchone()
        out.append(
            {
                "kind": spec.kind,
                "name": spec.name,
                "full_name": spec.full_name,
                "description": spec.description,
                "command": build_command(spec),
                "schedule": spec.schedule_text,
                "installed": spec.kind in active,
                "audit_time": (spec.schedule.get("st") or [DEFAULT_AUDIT_TIME])[0]
                if spec.kind == "audit"
                else None,
                "scan_time": (spec.schedule.get("st") or [DEFAULT_SCAN_TIME])[0]
                if spec.kind == "threatscan"
                else None,
                "feed_hours": int((spec.schedule.get("mo") or [DEFAULT_FEED_HOURS])[0])
                if spec.kind == "feeds"
                else None,
                "feed_start": (spec.schedule.get("st") or [DEFAULT_FEED_START])[0]
                if spec.kind == "feeds"
                else None,
                "last_run": last["finished_at"] if last else None,
            }
        )
    return out


def find_spec(kind: str, settings: dict[str, Any] | None = None) -> TaskSpec:
    for spec in specs(settings):
        if spec.kind == kind:
            return spec
    raise ValueError(f"unknown scheduled task: {kind}")


def set_enabled(
    conn: Any,
    kind: str,
    enabled: bool,
    settings: dict[str, Any] | None = None,
) -> tuple[bool, str | None]:
    spec = find_spec(kind, settings)
    active = kind in installed_kinds(conn)
    if enabled and not active:
        return create_one(conn, spec)
    if not enabled and active:
        return remove_one(conn, spec)
    return True, None


def update_schedule(
    conn: Any,
    kind: str,
    settings: dict[str, Any],
    *,
    time: str | None = None,
    interval: int | None = None,
    start: str | None = None,
) -> tuple[dict[str, Any], str | None]:
    """Return updated settings and recreate the task when installed.

    The caller stores the returned settings. If recreation fails, the old task is
    put back and the original settings are returned.
    """
    updated = dict(settings)
    old_spec = find_spec(kind, settings)
    if kind == "audit":
        candidate = _valid_time(
            time or str(updated.get("schedule_audit_time") or ""), DEFAULT_AUDIT_TIME
        )
        updated["schedule_audit_time"] = candidate
    elif kind == "threatscan":
        updated["schedule_scan_time"] = _valid_time(
            time or str(updated.get("schedule_scan_time") or ""), DEFAULT_SCAN_TIME
        )
    else:
        updated["schedule_feed_hours"] = _valid_interval(
            interval if interval is not None else updated.get("schedule_feed_hours")
        )
        updated["schedule_feed_start"] = _valid_time(
            start or str(updated.get("schedule_feed_start") or ""),
            DEFAULT_FEED_START,
        )

    active = kind in installed_kinds(conn)
    if not active:
        return updated, None

    new_spec = find_spec(kind, updated)
    remove_one(conn, old_spec)
    ok, error = create_one(conn, new_spec)
    if not ok:
        # Put the previous definition back rather than leaving no task behind.
        create_one(conn, old_spec)
        return dict(settings), error
    return updated, None


def describe(settings: dict[str, Any] | None = None) -> list[dict[str, str]]:
    return [
        {
            "name": spec.full_name,
            "schedule": spec.schedule_text,
            "command": build_command(spec),
            "description": spec.description,
        }
        for spec in specs(settings)
    ]
