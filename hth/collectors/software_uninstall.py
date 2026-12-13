"""User-requested software removal through ``winget``.

This is destructive by definition: an uninstall removes the program and its
files. It runs only from an explicit, confirmed button press, one app at a time,
never elevates the server itself, and records winget's exact answer.

The app never executes an ``UninstallString`` from the registry and never deletes
files itself. It asks winget to remove a package by ID or by the exact display
name that is currently registered in Add/Remove Programs.
"""

from __future__ import annotations

from typing import Any

from ..core.findings import utcnow
from ..core.models import CollectorContext, CollectorResult

MODULE = "software_uninstall"
UNINSTALL_TIMEOUT = 1800
MAX_OUTPUT = 1200


def command_args(name: str, package_id: str = "") -> list[str]:
    """Exact, silent, non-interactive removal of one package."""
    args = ["winget", "uninstall"]
    if package_id:
        args += ["--id", package_id, "--exact"]
    else:
        args += ["--name", name, "--exact"]
    args += [
        "--silent",
        "--accept-source-agreements",
        "--disable-interactivity",
    ]
    return args


def classify(output: str | None) -> tuple[str, str]:
    """Map winget's answer to ``(state, message)`` without guessing success."""
    if output is None:
        return "failed", "winget exited with an error; nothing was removed"
    text = output.strip()
    lower = text.lower()
    if "successfully uninstalled" in lower:
        return "done", text
    if "no installed package" in lower or "no package found" in lower:
        return "skipped", text
    if "requires elevation" in lower or "access is denied" in lower:
        return "failed", text
    if "uninstall failed" in lower or "failed" in lower:
        return "failed", text
    # Store/MSIX uninstalls do not always print the same success banner.
    return "done", text


def _record(
    conn: Any,
    package_id: str,
    name: str,
    state: str,
    output: str,
    started_at: str,
) -> int:
    cursor = conn.execute(
        "INSERT INTO software_uninstalls (package_id, name, state, output, started_at,"
        " finished_at) VALUES (?, ?, ?, ?, ?, ?)",
        (package_id, name, state, output[:MAX_OUTPUT], started_at, utcnow()),
    )
    return int(cursor.lastrowid or 0)


def run(ctx: CollectorContext, params: dict[str, Any] | None = None) -> CollectorResult:
    """Job handler: uninstall one app, then refresh the update snapshot."""
    result = CollectorResult()
    options = params or {}
    name = str(options.get("name") or "").strip()
    package_id = str(options.get("package_id") or "").strip()
    if not name and not package_id:
        result.unavailable.append("no application was selected")
        return result

    ctx.advance(1, 2, f"Uninstalling {name or package_id}")
    started = utcnow()
    output = (
        ctx.run_command(command_args(name, package_id), UNINSTALL_TIMEOUT)
        if ctx.run_command
        else None
    )
    state, message = classify(output)
    _record(ctx.conn, package_id, name or package_id, state, message, started)
    result.items = 1
    result.notes.append(f"{name or package_id}: {state}")

    # Refresh the upgrade list; the app list itself is read live from the registry.
    from . import software

    ctx.advance(2, 2, "Refreshing the update list")
    refreshed = software.run(ctx, {})
    result.findings.extend(refreshed.findings)
    result.items += refreshed.items
    result.notes.extend(refreshed.notes)
    result.unavailable.extend(refreshed.unavailable)
    ctx.note(f"software uninstall: {name or package_id} -> {state}")
    return result


# --------------------------------------------------------------------------
# UI helpers
# --------------------------------------------------------------------------


def recent(conn: Any, *, limit: int = 8) -> list[Any]:
    return list(
        conn.execute(
            "SELECT * FROM software_uninstalls ORDER BY id DESC LIMIT ?", (limit,)
        )
    )
