"""Read-only System Restore, VSS and shadow-copy health.

This collector is informational only: it never changes a restore setting,
creates or deletes a shadow copy, and never raises a finding. Values that need
administrator rights are recorded as ``unavailable`` so the tile can say so
without turning red or making the audit partial.
"""

from __future__ import annotations

import json
from typing import Any

from ..core import humanize
from ..core.models import CollectorContext, CollectorResult
from .common import upsert_state

MODULE = "restore_health"

CHECK_ENABLED = "system_restore_enabled"
CHECK_VSS = "vss_service"
CHECK_STORAGE = "shadow_storage"
CHECK_POINT = "latest_restore_point"
CHECKS = (CHECK_ENABLED, CHECK_VSS, CHECK_STORAGE, CHECK_POINT)

# Every section is isolated with its own try/catch so one admin-only read does
# not hide the values Windows allows a standard user to see.
_SCRIPT = r"""
$out = [ordered]@{
    system_restore = @{
        enabled = $null
        disable_sr = $null
        policy_disable_sr = $null
        error = $null
    }
    vss = @{ status = $null; start_type = $null; error = $null }
    shadow_storage = @{ used = $null; max = $null; count = $null; error = $null }
    restore_point = @{
        sequence = $null
        created_at = $null
        description = $null
        error = $null
    }
}
try {
    $disable = $null
    $policyDisable = $null
    $config = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore' -ErrorAction Stop
    if ($null -ne $config.DisableSR) { $disable = [int]$config.DisableSR }
    $policyPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore'
    if (Test-Path -Path $policyPath) {
        $policy = Get-ItemProperty -Path $policyPath -ErrorAction SilentlyContinue
        if ($null -ne $policy.DisableSR) { $policyDisable = [int]$policy.DisableSR }
    }
    $out.system_restore.disable_sr = $disable
    $out.system_restore.policy_disable_sr = $policyDisable
    $out.system_restore.enabled = -not (($disable -eq 1) -or ($policyDisable -eq 1))
} catch {
    $out.system_restore.error = "{0}: {1}" -f $_.Exception.GetType().Name, $_.Exception.Message
}
try {
    $svc = Get-Service -Name 'VSS' -ErrorAction Stop
    $out.vss.status = [string]$svc.Status
    $out.vss.start_type = [string]$svc.StartType
} catch {
    $out.vss.error = "{0}: {1}" -f $_.Exception.GetType().Name, $_.Exception.Message
}
try {
    $volumes = @(Get-CimInstance -ClassName Win32_ShadowStorage -ErrorAction Stop)
    $used = [int64]0
    $max = [int64]0
    foreach ($vol in $volumes) {
        if ($null -ne $vol.UsedSpace) { $used += [int64]$vol.UsedSpace }
        if ($null -ne $vol.MaxSpace) { $max += [int64]$vol.MaxSpace }
    }
    $out.shadow_storage.count = [int]$volumes.Count
    $out.shadow_storage.used = $used
    $out.shadow_storage.max = $max
} catch {
    $out.shadow_storage.error = "{0}: {1}" -f $_.Exception.GetType().Name, $_.Exception.Message
}
try {
    $points = @(Get-ComputerRestorePoint -ErrorAction Stop)
    if ($points.Count -gt 0) {
        $latest = $points | Sort-Object -Property SequenceNumber -Descending | Select-Object -First 1
        $out.restore_point.sequence = [int]$latest.SequenceNumber
        if ($null -ne $latest.Description) {
            $out.restore_point.description = [string]$latest.Description
        }
        try {
            $out.restore_point.created_at = [Management.ManagementDateTimeConverter]::ToDateTime($latest.CreationTime).ToString('o')
        } catch {
            $out.restore_point.created_at = [string]$latest.CreationTime
        }
    }
} catch {
    $out.restore_point.error = "{0}: {1}" -f $_.Exception.GetType().Name, $_.Exception.Message
}
ConvertTo-Json -InputObject $out -Depth 6 -Compress
"""


def _section(payload: dict[str, Any], key: str) -> dict[str, Any]:
    value = payload.get(key)
    return value if isinstance(value, dict) else {}


def _error(value: Any) -> str:
    return str(value or "").strip()


def _friendly_error(error: str, fallback: str) -> str:
    lowered = error.lower()
    if "access denied" in lowered or "not allowed" in lowered or "permissions" in lowered:
        return "needs administrator rights (access denied)"
    if "initialization failure" in lowered:
        return "unavailable (VSS/shadow storage query failed)"
    if error:
        clean = " ".join(error.split())[:100]
        return f"unavailable ({clean})"
    return fallback


def _format_bytes(value: Any) -> str:
    try:
        size = float(int(value))
    except (TypeError, ValueError):
        return "unknown"
    if size < 1024:
        return f"{int(size)} B"
    for unit in ("KiB", "MiB", "GiB", "TiB"):
        size /= 1024.0
        if size < 1024.0 or unit == "TiB":
            return f"{size:.1f} {unit}"
    return f"{size:.1f} TiB"


def _parse(raw: str | None) -> dict[str, Any] | None:
    if not raw or not raw.strip():
        return None
    try:
        payload = json.loads(raw.strip())
    except ValueError:
        return None
    return payload if isinstance(payload, dict) else None


def _record_unavailable(ctx: CollectorContext, reason: str) -> None:
    for check in CHECKS:
        upsert_state(ctx.conn, check, MODULE, "unavailable", {"note": reason, "error": reason})


def run(ctx: CollectorContext, params: dict[str, Any] | None = None) -> CollectorResult:
    """Record System Restore, VSS, shadow-storage and restore-point health."""
    result = CollectorResult()
    ctx.advance(1, 2, "Reading System Restore and VSS health")
    raw = ctx.run_powershell(_SCRIPT) if ctx.run_powershell else None
    payload = _parse(raw)
    if payload is None:
        reason = "PowerShell probe unavailable"
        _record_unavailable(ctx, reason)
        result.items = len(CHECKS)
        result.unavailable.append(f"System restore health ({reason})")
        return result

    ctx.advance(2, 2, "Recording restore health")
    notes: list[str] = []

    restore = _section(payload, "system_restore")
    restore_error = _error(restore.get("error"))
    enabled = restore.get("enabled")
    if restore_error:
        status = "unavailable"
        note = _friendly_error(restore_error, "System Restore state unavailable")
    elif enabled is True:
        status = "ok"
        note = "System Restore is enabled (registry)"
    elif enabled is False:
        status = "info"
        note = "System Restore is disabled (registry)"
    else:
        status = "unavailable"
        note = "System Restore state unavailable"
    upsert_state(
        ctx.conn,
        CHECK_ENABLED,
        MODULE,
        status,
        {
            "enabled": enabled if isinstance(enabled, bool) else None,
            "disable_sr": restore.get("disable_sr"),
            "policy_disable_sr": restore.get("policy_disable_sr"),
            "error": restore_error or None,
            "note": note,
        },
    )
    notes.append(note)

    vss = _section(payload, "vss")
    vss_error = _error(vss.get("error"))
    state = str(vss.get("status") or "").strip()
    start_type = str(vss.get("start_type") or "").strip()
    if vss_error or not state:
        status = "unavailable"
        note = _friendly_error(vss_error, "VSS service state unavailable")
    else:
        status = "ok"
        note = f"VSS service {state}" + (f" ({start_type})" if start_type else "")
    upsert_state(
        ctx.conn,
        CHECK_VSS,
        MODULE,
        status,
        {"state": state or None, "start_type": start_type or None, "error": vss_error or None, "note": note},
    )
    notes.append(note)

    storage = _section(payload, "shadow_storage")
    storage_error = _error(storage.get("error"))
    used = storage.get("used")
    maximum = storage.get("max")
    count = storage.get("count")
    if storage_error:
        status = "unavailable"
        note = _friendly_error(storage_error, "Shadow storage unavailable")
    elif isinstance(count, int) and isinstance(used, int) and isinstance(maximum, int):
        if count == 0:
            status = "info"
            note = "No shadow storage configured"
        else:
            status = "ok"
            note = f"{_format_bytes(used)} used of {_format_bytes(maximum)} across {count} volume(s)"
    else:
        status = "unavailable"
        note = "Shadow storage unavailable"
    upsert_state(
        ctx.conn,
        CHECK_STORAGE,
        MODULE,
        status,
        {
            "used": used if isinstance(used, int) else None,
            "max": maximum if isinstance(maximum, int) else None,
            "count": count if isinstance(count, int) else None,
            "error": storage_error or None,
            "note": note,
        },
    )
    notes.append(note)

    point = _section(payload, "restore_point")
    point_error = _error(point.get("error"))
    sequence = point.get("sequence")
    created_at = str(point.get("created_at") or "").strip()
    description = str(point.get("description") or "").strip()
    if point_error:
        status = "unavailable"
        note = _friendly_error(point_error, "Restore point unavailable")
    elif sequence is None:
        status = "info"
        note = "No restore point recorded"
    else:
        status = "ok"
        when = humanize.when(created_at) if created_at else ""
        label = when or "unknown time"
        suffix = f" - {description[:80]}" if description else ""
        note = f"Latest restore point {label}{suffix}"
    upsert_state(
        ctx.conn,
        CHECK_POINT,
        MODULE,
        status,
        {
            "sequence": sequence if isinstance(sequence, int) else None,
            "created_at": created_at or None,
            "description": description or None,
            "error": point_error or None,
            "note": note,
        },
    )
    notes.append(note)

    result.items = len(CHECKS)
    result.notes.extend(notes)
    return result


def _rows(conn: Any) -> dict[str, Any]:
    rows = conn.execute(
        "SELECT check_name, status, detail, last_seen FROM security_state WHERE area = ?",
        (MODULE,),
    )
    return {row["check_name"]: row for row in rows}


def _detail(row: Any) -> dict[str, Any]:
    if row is None:
        return {}
    try:
        value = json.loads(row["detail"] or "{}")
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def summary(conn: Any) -> dict[str, Any]:
    """Return the latest restore-health values for the dashboard tile."""
    rows = _rows(conn)
    details = {name: _detail(rows.get(name)) for name in CHECKS}
    checked_at_values = [row["last_seen"] for row in rows.values() if row["last_seen"]]

    def item(check: str, label: str) -> dict[str, Any]:
        row = rows.get(check)
        detail = details[check]
        return {
            "status": row["status"] if row is not None else "",
            "label": label,
            "note": str(detail.get("note") or ""),
        }

    enabled_detail = details[CHECK_ENABLED]
    if CHECK_ENABLED not in rows:
        enabled_label = "Not checked"
    elif rows[CHECK_ENABLED]["status"] == "unavailable":
        enabled_label = "Unavailable"
    elif enabled_detail.get("enabled") is False:
        enabled_label = "Disabled"
    else:
        enabled_label = "Enabled"

    vss_detail = details[CHECK_VSS]
    if CHECK_VSS not in rows:
        vss_label = "Not checked"
    elif rows[CHECK_VSS]["status"] == "unavailable" or not vss_detail.get("state"):
        vss_label = "Unavailable"
    else:
        vss_label = str(vss_detail["state"])
        if vss_detail.get("start_type"):
            vss_label += f" ({vss_detail['start_type']})"

    storage_detail = details[CHECK_STORAGE]
    if CHECK_STORAGE not in rows:
        storage_label = "Not checked"
    elif rows[CHECK_STORAGE]["status"] == "unavailable":
        storage_label = "Unavailable"
    elif rows[CHECK_STORAGE]["status"] == "info":
        storage_label = "None configured"
    else:
        storage_label = (
            f"{_format_bytes(storage_detail.get('used'))} / "
            f"{_format_bytes(storage_detail.get('max'))}"
        )

    point_detail = details[CHECK_POINT]
    if CHECK_POINT not in rows:
        point_label = "Not checked"
    elif rows[CHECK_POINT]["status"] == "unavailable":
        point_label = "Unavailable"
    elif rows[CHECK_POINT]["status"] == "info":
        point_label = "None recorded"
    else:
        created_at = str(point_detail.get("created_at") or "")
        point_label = humanize.when(created_at) if created_at else "Unknown time"

    return {
        "checked": bool(rows),
        "checked_at": max(checked_at_values) if checked_at_values else None,
        "enabled": item(CHECK_ENABLED, enabled_label),
        "vss": item(CHECK_VSS, vss_label),
        "storage": item(CHECK_STORAGE, storage_label),
        "point": item(CHECK_POINT, point_label),
    }
