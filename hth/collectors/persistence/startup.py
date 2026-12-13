"""Startup folder artefacts (per-user and all-users)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .models import LOC_STARTUP, PersistenceEntry

_IGNORED_NAMES = {"desktop.ini", "thumbs.db"}


def startup_folders() -> list[Path]:
    """Both Startup folders that exist on this machine."""
    appdata = os.environ.get("APPDATA")
    programdata = os.environ.get("PROGRAMDATA")
    candidates: list[Path] = []
    if appdata:
        candidates.append(
            Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
        )
    if programdata:
        candidates.append(
            Path(programdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
        )
    return [path for path in candidates if path.is_dir()]


def _resolve_shortcuts(ctx: Any, shortcuts: list[Path]) -> dict[str, str]:
    """Resolve every .lnk target in ONE PowerShell call."""
    if not shortcuts:
        return {}
    quoted = ", ".join("'" + str(path).replace("'", "''") + "'" for path in shortcuts)
    script = f"""
$paths = @({quoted})
$shell = New-Object -ComObject WScript.Shell
$out = @()
foreach ($p in $paths) {{
    $target = $null
    try {{ $target = $shell.CreateShortcut($p).TargetPath }} catch {{ }}
    $out += [pscustomobject]@{{ path = $p; target = $target }}
}}
ConvertTo-Json -InputObject $out -Compress -Depth 3
"""
    raw = ctx.run_powershell(script)
    if not raw:
        return {}
    try:
        parsed = json.loads(raw.strip())
    except ValueError:
        return {}
    if isinstance(parsed, dict):
        parsed = [parsed]
    resolved: dict[str, str] = {}
    for item in parsed:
        if isinstance(item, dict) and item.get("path") and item.get("target"):
            resolved[str(item["path"])] = str(item["target"])
    return resolved


def enumerate_entries(ctx: Any) -> list[PersistenceEntry]:
    """One entry per file in either Startup folder."""
    files: list[Path] = []
    folder_of: dict[str, Path] = {}
    for folder in startup_folders():
        try:
            for child in folder.iterdir():
                if not child.is_file():
                    continue
                if child.name.lower() in _IGNORED_NAMES:
                    continue
                files.append(child)
                folder_of[str(child)] = folder
        except OSError as exc:
            ctx.note(f"startup folder unreadable: {folder} ({exc})")

    shortcuts = [path for path in files if path.suffix.lower() == ".lnk"]
    targets = _resolve_shortcuts(ctx, shortcuts)

    entries: list[PersistenceEntry] = []
    for path in files:
        is_shortcut = path.suffix.lower() == ".lnk"
        target = targets.get(str(path))
        entries.append(
            PersistenceEntry(
                location=LOC_STARTUP,
                key_path=str(folder_of.get(str(path), path.parent)),
                name=path.name,
                command=str(path),
                resolved_path=target or str(path),
                enabled=True,
                raw={
                    "folder": str(folder_of.get(str(path), path.parent)),
                    "shortcut": is_shortcut,
                    "target": target,
                },
            )
        )
    return entries


def disable(ctx: Any, row: Any) -> int:
    """Move the startup artefact into the app's backup folder (reversible)."""
    from ...core import actions

    return actions.disable_startup_file(
        ctx.conn,
        row["resolved_path"] or row["command"],
        reason=f"startup entry {row['name']}",
    )
