"""Reversible response actions and their audit trail.

Hard rule: nothing in this module deletes user data. Every mutation

1. writes a JSON backup *before* changing anything,
2. records an ``actions`` row with a machine-readable undo payload,
3. can be undone from the UI with :func:`undo_action`.

Registry Run values cannot be "disabled" - Windows has no such concept. The
honest implementation is to export the value to a JSON backup, remove it, and
keep the exact type and data needed to put it back. The UI wording says
"disable", the audit log records precisely what happened.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .. import config
from .findings import utcnow
from .winapi import registry
from .winapi.runner import is_elevated, run_command


def _backup_dir(kind: str) -> Path:
    path = config.PATHS.backup_dir / kind
    path.mkdir(parents=True, exist_ok=True)
    return path


def _record(
    conn: sqlite3.Connection,
    kind: str,
    target: str,
    detail: dict[str, Any],
    undo: dict[str, Any],
) -> int:
    cursor = conn.execute(
        "INSERT INTO actions (ts, kind, target, detail, undo, elevated) VALUES (?, ?, ?, ?, ?, ?)",
        (
            utcnow(),
            kind,
            target,
            json.dumps(detail, default=str),
            json.dumps(undo, default=str),
            int(is_elevated()),
        ),
    )
    return int(cursor.lastrowid or 0)


# --------------------------------------------------------------------------
# Registry values (Run / RunOnce and friends)
# --------------------------------------------------------------------------


def disable_registry_value(
    conn: sqlite3.Connection,
    hive: str,
    key_path: str,
    name: str,
    *,
    reason: str = "",
) -> int:
    """Move one registry value into the app's backup hive. Returns action id."""
    current = registry.read_value(hive, key_path, name)
    if current is None:
        raise ValueError(f"registry value not found: {hive}\\{key_path}\\{name}")

    digest = hashlib.sha256(f"{hive}|{key_path}|{name}|{utcnow()}".encode()).hexdigest()[:16]
    backup_file = _backup_dir("registry") / f"{digest}.json"
    backup_payload = {
        "hive": hive,
        "key_path": key_path,
        "name": name,
        "value": _jsonable_value(current.value),
        "type_code": current.type_code,
        "type_name": current.type_name,
        "reason": reason,
        "captured_at": utcnow(),
    }
    backup_file.write_text(json.dumps(backup_payload, indent=2), encoding="utf-8")

    if not registry.delete_value(hive, key_path, name):
        raise PermissionError(
            f"could not remove {hive}\\{key_path}\\{name} (needs administrator rights?)"
        )

    target = f"{hive}\\{key_path}\\{name}"
    action_id = _record(
        conn,
        "disable_registry_value",
        target,
        {"backup_file": str(backup_file), "reason": reason},
        {
            "operation": "restore_registry_value",
            "hive": hive,
            "key_path": key_path,
            "name": name,
            "value": _jsonable_value(current.value),
            "type_code": current.type_code,
            "backup_file": str(backup_file),
        },
    )
    return action_id


def restore_registry_value(conn: sqlite3.Connection, action_id: int) -> None:
    payload = _undo_payload(conn, action_id)
    ok = registry.write_value(
        payload["hive"],
        payload["key_path"],
        payload["name"],
        _from_jsonable_value(payload["value"], payload["type_code"]),
        payload["type_code"],
    )
    if not ok:
        raise PermissionError(f"could not restore {payload['hive']}\\{payload['key_path']}")


# --------------------------------------------------------------------------
# Startup folder shortcuts
# --------------------------------------------------------------------------


def disable_startup_file(conn: sqlite3.Connection, path: str | Path, *, reason: str = "") -> int:
    """Move a Startup-folder artefact into the backup folder."""
    source = Path(path)
    if not source.is_file():
        raise FileNotFoundError(str(source))
    destination = _backup_dir("startup") / f"{utcnow().replace(':', '')}_{source.name}"
    shutil.move(str(source), str(destination))
    return _record(
        conn,
        "disable_startup_file",
        str(source),
        {"moved_to": str(destination), "reason": reason},
        {"operation": "restore_startup_file", "source": str(source), "moved_to": str(destination)},
    )


def restore_startup_file(conn: sqlite3.Connection, action_id: int) -> None:
    payload = _undo_payload(conn, action_id)
    moved = Path(payload["moved_to"])
    if not moved.exists():
        raise FileNotFoundError(str(moved))
    target = Path(payload["source"])
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(moved), str(target))


# --------------------------------------------------------------------------
# Scheduled tasks
# --------------------------------------------------------------------------


def disable_scheduled_task(conn: sqlite3.Connection, task_name: str) -> int:
    output = run_command(["schtasks", "/change", "/tn", task_name, "/disable"], timeout=30)
    if output is None:
        raise PermissionError(f"schtasks could not disable {task_name!r}")
    return _record(
        conn,
        "disable_scheduled_task",
        task_name,
        {"output": output.strip()},
        {"operation": "enable_scheduled_task", "task_name": task_name},
    )


def enable_scheduled_task(conn: sqlite3.Connection, action_id: int) -> None:
    payload = _undo_payload(conn, action_id)
    output = run_command(
        ["schtasks", "/change", "/tn", payload["task_name"], "/enable"], timeout=30
    )
    if output is None:
        raise PermissionError(f"schtasks could not enable {payload['task_name']!r}")


# --------------------------------------------------------------------------
# Undo dispatcher
# --------------------------------------------------------------------------


def enable_shell_verb(conn: sqlite3.Connection) -> int:
    """Add the right-click "Check with ThreatHunter" entry (HKCU, reversible)."""
    from ..integration import shellmenu

    verb = shellmenu.install()
    return _record(
        conn,
        "install_shell_verb",
        shellmenu.MENU_KEY,
        {"command": verb.command},
        {"operation": "remove_shell_verb"},
    )


def disable_shell_verb(conn: sqlite3.Connection) -> int:
    """Remove the right-click entry."""
    from ..integration import shellmenu

    shellmenu.uninstall()
    return _record(
        conn,
        "remove_shell_verb",
        shellmenu.MENU_KEY,
        {},
        {"operation": "install_shell_verb"},
    )


def _undo_remove_shell_verb(conn: sqlite3.Connection, action_id: int) -> None:
    from ..integration import shellmenu

    shellmenu.uninstall()


def _undo_install_shell_verb(conn: sqlite3.Connection, action_id: int) -> None:
    from ..integration import shellmenu

    shellmenu.install()


def _undo_restore_quarantine(conn: sqlite3.Connection, action_id: int) -> None:
    from .quarantine import restore

    payload = _undo_payload(conn, action_id)
    restore(conn, int(payload["quarantine_id"]))


def record_action(
    conn: sqlite3.Connection,
    *,
    kind: str,
    target: str,
    detail: dict[str, Any],
    undo: dict[str, Any],
) -> int:
    """Public wrapper used by modules that own their own domain tables."""
    return _record(conn, kind, target, detail, undo)


def _undo_remove_scheduled_tasks(conn: sqlite3.Connection, action_id: int) -> None:
    from ..integration import taskscheduler

    taskscheduler.remove_all(conn)


def _undo_install_scheduled_tasks(conn: sqlite3.Connection, action_id: int) -> None:
    from ..integration import taskscheduler

    created, errors = taskscheduler.create_all(conn, config.all_settings(conn))
    if errors:
        raise PermissionError("; ".join(errors))


def _undo_disable_app_scheduled_task(conn: sqlite3.Connection, action_id: int) -> None:
    from ..integration import taskscheduler

    payload = _undo_payload(conn, action_id)
    ok, error = taskscheduler.set_enabled(
        conn, str(payload.get("kind")), False, config.all_settings(conn)
    )
    if not ok:
        raise PermissionError(error or "could not disable the background task")


def _undo_enable_app_scheduled_task(conn: sqlite3.Connection, action_id: int) -> None:
    from ..integration import taskscheduler

    payload = _undo_payload(conn, action_id)
    ok, error = taskscheduler.set_enabled(
        conn, str(payload.get("kind")), True, config.all_settings(conn)
    )
    if not ok:
        raise PermissionError(error or "could not enable the background task")


def _undo_restore_app_schedule(conn: sqlite3.Connection, action_id: int) -> None:
    from ..integration import taskscheduler

    payload = _undo_payload(conn, action_id)
    kind = str(payload.get("kind"))
    previous = payload.get("previous") or {}
    for key, value in previous.items():
        config.set_setting(conn, key, value)
    settings = config.all_settings(conn)
    if kind in taskscheduler.installed_kinds(conn):
        previous_time = (
            previous.get("schedule_audit_time")
            if kind == "audit"
            else previous.get("schedule_scan_time")
            if kind == "threatscan"
            else None
        )
        _updated, error = taskscheduler.update_schedule(
            conn,
            kind,
            settings,
            time=previous_time,
            interval=previous.get("schedule_feed_hours"),
            start=previous.get("schedule_feed_start"),
        )
        if error:
            raise PermissionError(error)


_UNDO_HANDLERS = {
    "restore_registry_value": restore_registry_value,
    "restore_startup_file": restore_startup_file,
    "enable_scheduled_task": enable_scheduled_task,
    "remove_shell_verb": _undo_remove_shell_verb,
    "install_shell_verb": _undo_install_shell_verb,
    "restore_quarantine": _undo_restore_quarantine,
    "remove_scheduled_tasks": _undo_remove_scheduled_tasks,
    "install_scheduled_tasks": _undo_install_scheduled_tasks,
    "disable_app_scheduled_task": _undo_disable_app_scheduled_task,
    "enable_app_scheduled_task": _undo_enable_app_scheduled_task,
    "restore_app_schedule": _undo_restore_app_schedule,
}


def undo_action(conn: sqlite3.Connection, action_id: int) -> None:
    """Replay the recorded inverse of an action."""
    row = conn.execute("SELECT * FROM actions WHERE id = ?", (action_id,)).fetchone()
    if row is None:
        raise ValueError(f"unknown action: {action_id}")
    if row["undone_at"]:
        return
    payload = json.loads(row["undo"] or "{}")
    operation = payload.get("operation")
    handler = _UNDO_HANDLERS.get(str(operation))
    if handler is None:
        raise ValueError(f"action {action_id} cannot be undone automatically")
    handler(conn, action_id)
    conn.execute(
        "UPDATE actions SET undone_at = ? WHERE id = ?",
        (datetime.now(UTC).isoformat(timespec="seconds"), action_id),
    )


def list_actions(conn: sqlite3.Connection, limit: int = 200) -> list[sqlite3.Row]:
    return list(conn.execute("SELECT * FROM actions ORDER BY id DESC LIMIT ?", (limit,)))


def _undo_payload(conn: sqlite3.Connection, action_id: int) -> dict[str, Any]:
    row = conn.execute("SELECT undo FROM actions WHERE id = ?", (action_id,)).fetchone()
    if row is None:
        raise ValueError(f"unknown action: {action_id}")
    return json.loads(row["undo"] or "{}")


# --------------------------------------------------------------------------
# Allowlist (mark as false positive / trusted)
# --------------------------------------------------------------------------

def add_allowlist_entry(
    conn: sqlite3.Connection, kind: str, value: str, reason: str = ""
) -> None:
    if kind not in {"path", "hash", "rule", "indicator"}:
        raise ValueError(f"invalid allowlist kind: {kind}")
    conn.execute(
        "INSERT INTO allowlist (kind, value, reason, created_at) VALUES (?, ?, ?, ?)"
        " ON CONFLICT(kind, value) DO UPDATE SET reason = excluded.reason",
        (kind, value.strip(), reason, utcnow()),
    )


def remove_allowlist_entry(conn: sqlite3.Connection, entry_id: int) -> None:
    from . import scanstate

    if conn.execute(
        "SELECT 1 FROM allowlist WHERE id=? AND kind IN ('hash','path','rule')", (entry_id,)
    ).fetchone():
        scanstate.bump(conn)
    conn.execute("DELETE FROM allowlist WHERE id = ?", (entry_id,))


def is_allowlisted(conn: sqlite3.Connection, kind: str, value: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM allowlist WHERE kind = ? AND value = ?", (kind, value.strip())
    ).fetchone()
    return row is not None


def list_allowlist(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return list(conn.execute("SELECT * FROM allowlist ORDER BY id DESC"))


# --------------------------------------------------------------------------
# JSON round-tripping of registry values (bytes are not JSON-serialisable)
# --------------------------------------------------------------------------


def _jsonable_value(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray)):
        return {"__bytes_hex__": bytes(value).hex()}
    if isinstance(value, list):
        return [_jsonable_value(item) for item in value]
    return value


def _from_jsonable_value(value: Any, type_code: int) -> Any:
    if isinstance(value, dict) and "__bytes_hex__" in value:
        return bytes.fromhex(value["__bytes_hex__"])
    if type_code == registry.winreg.REG_MULTI_SZ and isinstance(value, list):
        return value
    return value
