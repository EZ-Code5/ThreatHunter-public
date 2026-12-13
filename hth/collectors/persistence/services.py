"""Windows services.

Read-only by design: a stopped service can break Windows, so this app never
disables one. Services are listed because a malicious service is a common
persistence mechanism and because the account and start mode matter.
"""

from __future__ import annotations

import json
from typing import Any

from .commandline import resolve_executable
from .models import LOC_SERVICE, PersistenceEntry

_SERVICE_SCRIPT = """
$out = @()
try {
    Get-CimInstance -ClassName Win32_Service -ErrorAction Stop | ForEach-Object {
        $out += [pscustomobject]@{
            name    = [string]$_.Name
            display = [string]$_.DisplayName
            path    = [string]$_.PathName
            mode    = [string]$_.StartMode
            account = [string]$_.StartName
            state   = [string]$_.State
            delayed = [bool]$_.DelayedAutoStart
        }
    }
} catch { }
ConvertTo-Json -InputObject $out -Compress -Depth 3
"""


def enumerate_entries(ctx: Any) -> list[PersistenceEntry]:
    """One entry per installed service."""
    raw = ctx.run_powershell(_SERVICE_SCRIPT)
    if not raw or not raw.strip():
        ctx.note("service list unavailable (Get-CimInstance returned nothing)")
        return []
    try:
        parsed = json.loads(raw.strip())
    except ValueError:
        ctx.note("service list unavailable (unparseable output)")
        return []
    if isinstance(parsed, dict):
        parsed = [parsed]

    entries: list[PersistenceEntry] = []
    for item in parsed:
        if not isinstance(item, dict):
            continue
        service_name = str(item.get("name") or "")
        if not service_name:
            continue
        path_name = str(item.get("path") or "")
        entries.append(
            PersistenceEntry(
                location=LOC_SERVICE,
                key_path=f"HKLM\\SYSTEM\\CurrentControlSet\\Services\\{service_name}",
                name=str(item.get("display") or service_name),
                command=path_name,
                resolved_path=resolve_executable(path_name) if path_name else None,
                enabled=str(item.get("mode") or "").lower() != "disabled",
                raw={
                    "service_name": service_name,
                    "display_name": item.get("display"),
                    "start_mode": item.get("mode"),
                    "account": item.get("account"),
                    "state": item.get("state"),
                    "path": path_name,
                    "delayed": bool(item.get("delayed")),
                },
            )
        )
    return entries
