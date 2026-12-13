"""Scheduled tasks.

``Get-ScheduledTask`` gives structured actions, triggers and authorship without
parsing ``schtasks`` text output. One PowerShell call returns everything.
"""

from __future__ import annotations

import json
from typing import Any

from .commandline import resolve_executable
from .models import LOC_TASK, PersistenceEntry

_TASK_SCRIPT = """
$out = @()
try {
    Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
        $task = $_
        $execute = $null
        $argstr = $null
        try {
            if ($task.Actions -and $task.Actions.Count -gt 0) {
                $execute = [string]$task.Actions[0].Execute
                $argstr = [string]$task.Actions[0].Arguments
            }
        } catch { }
        $hidden = $false
        try { $hidden = [bool]$task.Settings.Hidden } catch { }
        $author = $null
        try { $author = [string]$task.Author } catch { }
        $triggers = @()
        try { $triggers = @($task.Triggers | ForEach-Object { [string]$_.CimClass.CimClassName }) } catch { }
        $out += [pscustomobject]@{
            name      = [string]$task.TaskName
            path      = [string]$task.TaskPath
            full      = [string]($task.TaskPath + $task.TaskName)
            state     = [string]$task.State
            author    = $author
            execute   = $execute
            arguments = $argstr
            hidden    = $hidden
            user      = [string]$task.Principal.UserId
            triggers  = $triggers
        }
    }
} catch { }
ConvertTo-Json -InputObject $out -Compress -Depth 4
"""


def enumerate_entries(ctx: Any) -> list[PersistenceEntry]:
    """One entry per scheduled task that has a command action."""
    raw = ctx.run_powershell(_TASK_SCRIPT)
    if not raw or not raw.strip():
        ctx.note("scheduled tasks unavailable (Get-ScheduledTask returned nothing)")
        return []
    try:
        parsed = json.loads(raw.strip())
    except ValueError:
        ctx.note("scheduled tasks unavailable (unparseable output)")
        return []
    if isinstance(parsed, dict):
        parsed = [parsed]

    entries: list[PersistenceEntry] = []
    for item in parsed:
        if not isinstance(item, dict):
            continue
        execute = str(item.get("execute") or "")
        arguments = str(item.get("arguments") or "")
        full_name = str(item.get("full") or item.get("name") or "").strip()
        if not full_name:
            continue
        command = f"{execute} {arguments}".strip()
        entries.append(
            PersistenceEntry(
                location=LOC_TASK,
                key_path=str(item.get("path") or "\\"),
                name=full_name.lstrip("\\") or full_name,
                command=command,
                resolved_path=resolve_executable(command) if execute else None,
                enabled=str(item.get("state") or "").lower() != "disabled",
                raw={
                    "task_name": full_name,
                    "task_path": item.get("path"),
                    "state": item.get("state"),
                    "author": item.get("author"),
                    "hidden": bool(item.get("hidden")),
                    "execute": execute,
                    "arguments": arguments,
                    "user": item.get("user"),
                    "triggers": item.get("triggers"),
                },
            )
        )
    return entries


def disable(ctx: Any, row: Any) -> int:
    """Disable a task with schtasks (reversible with /enable)."""
    from ...core import actions

    payload = json.loads(row["raw"] or "{}")
    task_name = payload.get("task_name") or row["name"]
    return actions.disable_scheduled_task(ctx.conn, task_name)
