"""Registry auto-start locations: Run, RunOnce and the policy variant."""

from __future__ import annotations

from typing import Any

from ...core.winapi import registry
from .commandline import resolve_executable
from .models import LOC_RUN, LOC_SHELLRUN, PersistenceEntry

RUN_LOCATIONS: list[dict[str, Any]] = [
    {"hive": "HKCU", "path": r"Software\Microsoft\Windows\CurrentVersion\Run", "label": "HKCU Run"},
    {"hive": "HKCU", "path": r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "label": "HKCU RunOnce"},
    {"hive": "HKLM", "path": r"Software\Microsoft\Windows\CurrentVersion\Run", "label": "HKLM Run"},
    {"hive": "HKLM", "path": r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "label": "HKLM RunOnce"},
    {
        "hive": "HKLM",
        "path": r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
        "label": "HKLM Run (32-bit)",
    },
    {
        "hive": "HKLM",
        "path": r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        "label": "HKLM RunOnce (32-bit)",
    },
    {
        "hive": "HKCU",
        "path": r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        "label": "HKCU Policy Run",
        "location": LOC_SHELLRUN,
    },
    {
        "hive": "HKLM",
        "path": r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        "label": "HKLM Policy Run",
        "location": LOC_SHELLRUN,
    },
]


def enumerate_entries(ctx: Any) -> list[PersistenceEntry]:
    """Read every configured Run-style key."""
    entries: list[PersistenceEntry] = []
    for spec in RUN_LOCATIONS:
        hive = spec["hive"]
        key_path = spec["path"]
        for value in registry.read_values(hive, key_path):
            if not isinstance(value.value, str):
                continue
            command = value.value
            entries.append(
                PersistenceEntry(
                    location=spec.get("location", LOC_RUN),
                    key_path=f"{hive}\\{key_path}",
                    name=value.name,
                    command=command,
                    resolved_path=resolve_executable(command),
                    enabled=True,
                    raw={
                        "hive": hive,
                        "key_path": key_path,
                        "value_name": value.name,
                        "value_type": value.type_name,
                        "label": spec["label"],
                        "kind": "run_once" if "RunOnce" in key_path else "run",
                    },
                )
            )
    return entries


def disable(ctx: Any, row: Any) -> int:
    """Reversibly disable a stored Run-style entry. Returns the action id."""
    import json

    from ...core import actions

    raw = json.loads(row["raw"] or "{}")
    hive = raw.get("hive")
    key_path = raw.get("key_path")
    value_name = raw.get("value_name")
    if not (hive and key_path and value_name):
        raise ValueError("entry is missing the registry location needed to disable it")
    return actions.disable_registry_value(
        ctx.conn, hive, key_path, value_name, reason=f"persistence entry {row['name']}"
    )
