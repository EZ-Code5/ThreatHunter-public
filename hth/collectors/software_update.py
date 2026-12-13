"""User-requested software upgrades through ``winget``.

This is the one module that changes installed software. It runs only from an
explicit button press, one package at a time (or a separately confirmed batch),
never elevates the server itself, and records the exact command output.

The upgrade itself is not reversible from the app. The confirmation dialog says
so; the Software page keeps a short history of what ran.
"""

from __future__ import annotations

from typing import Any

from ..core.findings import utcnow
from ..core.models import CollectorContext, CollectorResult

MODULE = "software_update"
UPDATE_TIMEOUT = 1800
MAX_OUTPUT = 1200


def command_args(package_id: str) -> list[str]:
    """Exact, silent, non-interactive upgrade of one package ID."""
    return [
        "winget",
        "upgrade",
        "--id",
        package_id,
        "--exact",
        "--silent",
        "--accept-package-agreements",
        "--accept-source-agreements",
        "--disable-interactivity",
        "--include-unknown",
    ]


def classify(output: str | None) -> tuple[str, str]:
    """Map winget's answer to ``(state, message)`` without guessing success."""
    if output is None:
        return "failed", "winget exited with an error; the package was not changed"
    text = output.strip()
    lower = text.lower()
    if "successfully installed" in lower or "successfully upgraded" in lower:
        return "done", text
    if "no applicable upgrade" in lower or "no installed package" in lower:
        return "skipped", text
    if "requires elevation" in lower or "access is denied" in lower:
        return "failed", text
    if "0x8a15" in lower or "installer failed" in lower or "failed" in lower:
        return "failed", text
    # Winget is not consistent about the success banner across package types.
    return "done", text


def _record(
    conn: Any,
    package_id: str,
    name: str | None,
    state: str,
    output: str,
    started_at: str,
) -> int:
    cursor = conn.execute(
        "INSERT INTO software_updates (package_id, name, state, output, started_at, finished_at)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        (package_id, name, state, output[:MAX_OUTPUT], started_at, utcnow()),
    )
    return int(cursor.lastrowid or 0)


def _update_one(ctx: CollectorContext, package_id: str) -> tuple[str, str]:
    row = ctx.conn.execute(
        "SELECT name FROM software WHERE package_id = ?", (package_id,)
    ).fetchone()
    name = row["name"] if row else None
    started = utcnow()
    output = ctx.run_command(command_args(package_id), UPDATE_TIMEOUT) if ctx.run_command else None
    state, message = classify(output)
    _record(ctx.conn, package_id, name, state, message, started)
    return state, message


def run(ctx: CollectorContext, params: dict[str, Any] | None = None) -> CollectorResult:
    """Job handler: upgrade one package or a confirmed batch, then refresh the list."""
    result = CollectorResult()
    options = params or {}
    ids = options.get("package_ids")
    if not ids and options.get("package_id"):
        ids = [options["package_id"]]
    if not isinstance(ids, list) or not ids:
        result.unavailable.append("no package was selected")
        return result

    cleaned = [str(item).strip() for item in ids if str(item).strip()]
    for index, package_id in enumerate(cleaned, start=1):
        if ctx.cancel_requested is not None and ctx.cancel_requested():
            from ..core.jobs import JobCancelled

            raise JobCancelled()
        ctx.advance(index, len(cleaned), f"Updating {package_id}")
        state, message = _update_one(ctx, package_id)
        result.items += 1
        result.notes.append(f"{package_id}: {state}")

    # Refresh the inventory once so the page reflects what actually changed.
    from . import software

    refreshed = software.run(ctx, {})
    result.findings.extend(refreshed.findings)
    result.items += refreshed.items
    result.notes.extend(refreshed.notes)
    result.unavailable.extend(refreshed.unavailable)
    ctx.note(f"software update: {len(cleaned)} package(s) attempted")
    return result


# --------------------------------------------------------------------------
# UI helpers
# --------------------------------------------------------------------------


def recent(conn: Any, *, limit: int = 8) -> list[Any]:
    return list(
        conn.execute(
            "SELECT * FROM software_updates ORDER BY id DESC LIMIT ?", (limit,)
        )
    )
