"""Right-click "Check with ThreatHunter" shell verb (HKCU only).

The verb is written under ``HKCU\\Software\\Classes\\*\\shell`` so it needs no
administrator rights and applies to files only. Installation is fully reversible
from Settings, and the exact command line is stored so it can be removed even if
the project moves.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path

from ..core.winapi import registry

MENU_KEY = r"Software\Classes\*\shell\HomeThreatHunter"
MENU_LABEL = "Check with ThreatHunter"


@dataclass(frozen=True, slots=True)
class ShellVerb:
    """Everything needed to describe the current registration."""

    installed: bool
    command: str | None = None


def _interpreter() -> str:
    """Prefer pythonw.exe so right-clicking does not flash a console window."""
    executable = Path(sys.executable)
    windowless = executable.with_name("pythonw.exe")
    return str(windowless if windowless.exists() else executable)


def build_command() -> str:
    """Command line Windows will run, with ``%1`` as the file placeholder."""
    return f'"{_interpreter()}" -m hth.cli check --path "%1" --open'


def current() -> ShellVerb:
    """Inspect the registry for the current registration."""
    value = registry.read_value("HKCU", MENU_KEY + r"\command", "")
    if value is None or not isinstance(value.value, str):
        return ShellVerb(installed=False)
    return ShellVerb(installed=True, command=value.value)


def install() -> ShellVerb:
    """Create (or refresh) the context-menu entry."""
    command = build_command()
    ok = registry.write_value("HKCU", MENU_KEY, "", MENU_LABEL, registry.winreg.REG_SZ)
    ok = ok and registry.write_value(
        "HKCU", MENU_KEY, "Icon", _interpreter(), registry.winreg.REG_SZ
    )
    ok = ok and registry.write_value(
        "HKCU", MENU_KEY + r"\command", "", command, registry.winreg.REG_SZ
    )
    if not ok:
        raise PermissionError("could not write the context-menu registry key")
    return ShellVerb(installed=True, command=command)


def uninstall() -> ShellVerb:
    """Remove the context-menu entry (and only that entry)."""
    for path in (MENU_KEY + r"\command", MENU_KEY):
        key = registry.open_key("HKCU", path, writable=True)
        if key is None:
            continue
        key.Close()
        try:
            import winreg

            winreg.DeleteKey(registry.HIVES["HKCU"], path)
        except OSError:
            # A non-empty key (unexpected leftover) must not hide the real error.
            continue
    return current()
