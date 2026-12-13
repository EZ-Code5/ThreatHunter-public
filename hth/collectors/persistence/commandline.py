"""Extract the executable a command line actually launches.

Auto-start entries store command lines, not paths. Getting this wrong creates
false "missing file" findings, so the rules are explicit and tested:

* a quoted first token wins (``"C:\\Program Files\\x\\y.exe" -arg``)
* ``%VAR%`` and ``\\SystemRoot\\`` prefixes are expanded
* a bare name is resolved through ``PATH`` (``powershell.exe``)
* interpreter shims are followed one level (``rundll32 x.dll,Entry``)
* URLs are never treated as paths
"""

from __future__ import annotations

import os
import re
import shutil
from pathlib import Path

_URL_RE = re.compile(r"^(https?|ftp)://", re.IGNORECASE)
_EXECUTABLE_SUFFIXES = {
    ".exe",
    ".com",
    ".bat",
    ".cmd",
    ".scr",
    ".cpl",
    ".dll",
    ".ps1",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".hta",
    ".msi",
    ".lnk",
}

# Interpreters whose first argument (or the switch value) is the real payload.
_SHIMS = {
    "rundll32.exe": ("", 1),
    "regsvr32.exe": ("", 1),
    "wscript.exe": ("", 1),
    "cscript.exe": ("", 1),
    "mshta.exe": ("", 1),
    "cmd.exe": ("/c", 1),
    "powershell.exe": ("-file", 1),
    "pwsh.exe": ("-file", 1),
}


def expand(path: str) -> str:
    path = path.strip().strip('"').strip("'")
    # Winlogon's Userinit value is canonically "C:\Windows\system32\userinit.exe,"
    # - the trailing comma is part of the data, not the path.
    path = path.rstrip(",;").strip()
    if path.lower().startswith("\\systemroot\\"):
        path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), path[12:])
    expanded = os.path.expandvars(path)
    return expanded


def split_command(command: str) -> list[str]:
    """Split a Windows command line into arguments (quote aware)."""
    return [part.strip('"') for part in re.findall(r'"[^"]*"|\S+', command or "")]


def _locate_bare(name: str) -> str | None:
    """Resolve a bare file name that is not on PATH.

    Registry entries frequently store just ``authfwcfg.dll`` or ``proxy.exe``;
    the real file lives in System32. Returning the bare name would produce a
    false "orphaned entry" finding on every stock Windows install.
    """
    found = shutil.which(name)
    if found:
        return found
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    for subdir in ("System32", "SysWOW64", "System32\\drivers"):
        candidate = Path(system_root) / subdir / name
        try:
            if candidate.is_file():
                return str(candidate)
        except OSError:
            continue
    return None


def resolve_executable(command: str) -> str | None:
    """Best-effort absolute path of the binary a command line starts."""
    if not command:
        return None
    text = command.strip()
    if not text or _URL_RE.match(text):
        return None

    parts = split_command(text)
    if not parts:
        return None

    candidate = expand(parts[0])
    if not candidate:
        return None

    # A bare name must actually be findable (PATH or System32); otherwise we
    # would report a bogus "orphaned entry" for every unqualified name.
    if os.path.dirname(candidate) == "":
        located = _locate_bare(candidate)
        if located is None:
            return None
        candidate = located

    # Follow one level of interpreter shims: rundll32 payload.dll,Entry
    name = os.path.basename(candidate).lower()
    shim = _SHIMS.get(name)
    if shim is not None and len(parts) > 1:
        switch, index = shim
        payload_parts = parts[1:]
        if switch:
            lowered = [p.lower() for p in payload_parts]
            if switch in lowered:
                position = lowered.index(switch)
                payload_parts = payload_parts[position + 1 :]
        if payload_parts:
            payload = expand(payload_parts[index - 1].split(",")[0])
            if payload and not _URL_RE.match(payload):
                if os.path.dirname(payload):
                    return payload
                located = _locate_bare(payload)
                if located:
                    return located

    # A path with a directory component is returned even when the file is
    # missing: the "orphaned auto-start entry" rule needs that path to flag it.
    return candidate


def command_uses_url(command: str) -> str | None:
    """Return the first URL in a command line, if any."""
    if not command:
        return None
    match = re.search(r"(https?|ftp)://[^\s\"']+", command, re.IGNORECASE)
    return match.group(0) if match else None
