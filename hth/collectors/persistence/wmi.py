"""WMI permanent event subscriptions.

A WMI subscription can run a command whenever a trigger fires, survives reboots
and is almost never legitimate on a home PC. Standard users usually cannot read
``root\\subscription``; when that happens the source simply reports itself as
unavailable.
"""

from __future__ import annotations

import json
from typing import Any

from .commandline import resolve_executable
from .models import LOC_WMI, PersistenceEntry

_WMI_SCRIPT = """
$out = [pscustomobject]@{ filters = @(); consumers = @(); bindings = @() }
try {
    $out.filters = @(Get-CimInstance -Namespace root/subscription -ClassName __EventFilter `
        -ErrorAction Stop | Select-Object Name, Query, EventNamespace)
} catch { }
try {
    $cmd = @(Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer `
        -ErrorAction SilentlyContinue | Select-Object Name, CommandLineTemplate, ExecutablePath)
    $scr = @(Get-CimInstance -Namespace root/subscription -ClassName ActiveScriptEventConsumer `
        -ErrorAction SilentlyContinue | Select-Object Name, ScriptText, ScriptingEngine)
    $out.consumers = @($cmd + $scr)
} catch { }
try {
    $out.bindings = @(Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding `
        -ErrorAction Stop | Select-Object Filter, Consumer)
} catch { }
ConvertTo-Json -InputObject $out -Compress -Depth 5
"""


def enumerate_entries(ctx: Any) -> list[PersistenceEntry]:
    """One entry per event filter and per consumer."""
    raw = ctx.run_powershell(_WMI_SCRIPT)
    if not raw or not raw.strip():
        ctx.note("WMI subscriptions unavailable (access denied?)")
        return []
    try:
        parsed = json.loads(raw.strip())
    except ValueError:
        ctx.note("WMI subscriptions unavailable (unparseable output)")
        return []
    if not isinstance(parsed, dict):
        return []

    filters = parsed.get("filters") or []
    consumers = parsed.get("consumers") or []
    bindings = parsed.get("bindings") or []
    if isinstance(filters, dict):
        filters = [filters]
    if isinstance(consumers, dict):
        consumers = [consumers]
    if isinstance(bindings, dict):
        bindings = [bindings]

    entries: list[PersistenceEntry] = []
    for item in filters:
        if not isinstance(item, dict):
            continue
        entries.append(
            PersistenceEntry(
                location=LOC_WMI,
                key_path="root\\subscription",
                name=str(item.get("Name") or "unnamed filter"),
                command=str(item.get("Query") or ""),
                resolved_path=None,
                raw={"kind": "filter", **item, "bindings": bindings},
            )
        )

    for item in consumers:
        if not isinstance(item, dict):
            continue
        command = str(item.get("CommandLineTemplate") or item.get("ScriptText") or "")
        entries.append(
            PersistenceEntry(
                location=LOC_WMI,
                key_path="root\\subscription",
                name=str(item.get("Name") or "unnamed consumer"),
                command=command,
                resolved_path=resolve_executable(command) if command else None,
                raw={"kind": "consumer", **item, "bindings": bindings},
            )
        )

    if not entries and (filters or consumers or bindings):
        ctx.note("WMI objects found but could not be read in detail")
    return entries
