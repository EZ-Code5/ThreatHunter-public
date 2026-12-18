"""Read-only Windows build, update and reboot posture.

Informational only: no prompt for UAC, no Windows Update call, no setting change
and no finding. Values Windows denies a standard user are recorded as
``unavailable`` while the sections that remain readable still show.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from ..core.models import CollectorContext, CollectorResult
from .common import upsert_state

MODULE = "patch_posture"

CHECK_BUILD = "windows_build"
CHECK_UPDATE = "latest_update"
CHECK_REBOOT = "pending_reboot"
CHECK_SERVICE = "windows_update_service"
CHECKS = (CHECK_BUILD, CHECK_UPDATE, CHECK_REBOOT, CHECK_SERVICE)

# Each section has its own try/catch so one denied read does not hide the rest.
_SCRIPT = r"""
$out = [ordered]@{
    build = @{ product = $null; display = $null; build = $null; ubr = $null; edition = $null; error = $null }
    hotfix = @{ count = $null; latest_id = $null; latest_installed = $null; latest_description = $null; error = $null }
    pending = @{ pending = $null; reasons = @(); error = $null }
    wuauserv = @{ status = $null; start_type = $null; error = $null }
    pause = @{ pause_until = $null }
}
try {
    $cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
    $out.build.product = [string]$cv.ProductName
    $out.build.display = [string]$cv.DisplayVersion
    $out.build.build = [string]$cv.CurrentBuild
    $out.build.ubr = if ($null -ne $cv.UBR) { [int]$cv.UBR } else { $null }
    $out.build.edition = [string]$cv.EditionID
} catch {
    $out.build.error = "{0}: {1}" -f $_.Exception.GetType().Name, $_.Exception.Message
}
try {
    $items = @(Get-CimInstance -ClassName Win32_QuickFixEngineering -ErrorAction Stop)
    $list = @()
    foreach ($item in $items) {
        $installed = ''
        if ($null -ne $item.InstalledOn) {
            try { $installed = ([datetime]$item.InstalledOn).ToString('o') }
            catch { $installed = [string]$item.InstalledOn }
        }
        $id = [string]$item.HotFixID
        if ($id) {
            $list += [pscustomobject]@{
                id = $id
                installed = $installed
                description = [string]$item.Description
            }
        }
    }
    $out.hotfix.count = $list.Count
    if ($list.Count -gt 0) {
        $latest = $list | Sort-Object -Property installed -Descending | Select-Object -First 1
        $out.hotfix.latest_id = $latest.id
        $out.hotfix.latest_installed = $latest.installed
        $out.hotfix.latest_description = $latest.description
    }
} catch {
    $out.hotfix.error = "{0}: {1}" -f $_.Exception.GetType().Name, $_.Exception.Message
}
try {
    $reasons = @()
    if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
        $reasons += 'CBS RebootPending'
    }
    if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') {
        $reasons += 'Windows Update RebootRequired'
    }
    try {
        $sm = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction Stop
        if ($null -ne $sm.PendingFileRenameOperations -and @($sm.PendingFileRenameOperations).Count -gt 0) {
            $reasons += 'Pending file renames'
        }
    } catch { }
    $out.pending.reasons = @($reasons)
    $out.pending.pending = ($reasons.Count -gt 0)
} catch {
    $out.pending.error = "{0}: {1}" -f $_.Exception.GetType().Name, $_.Exception.Message
}
try {
    $svc = Get-Service -Name 'wuauserv' -ErrorAction Stop
    $out.wuauserv.status = [string]$svc.Status
    $out.wuauserv.start_type = [string]$svc.StartType
} catch {
    $out.wuauserv.error = "{0}: {1}" -f $_.Exception.GetType().Name, $_.Exception.Message
}
try {
    $ux = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' -ErrorAction SilentlyContinue
    if ($null -ne $ux -and $null -ne $ux.PauseUpdatesExpiryTime) {
        $out.pause.pause_until = [string]$ux.PauseUpdatesExpiryTime
    }
} catch { }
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
    if error:
        clean = " ".join(error.split())[:100]
        return f"unavailable ({clean})"
    return fallback


def _as_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _format_date(value: str) -> str:
    raw = value.strip()
    if len(raw) >= 10:
        try:
            moment = datetime.strptime(raw[:10], "%Y-%m-%d")
            return moment.strftime("%d %b %Y").lstrip("0")
        except ValueError:
            pass
    return raw[:40]


def _product_name(product: str, build: int | None) -> str:
    name = product.strip() or "Windows"
    if build is not None and build >= 22000 and name.lower().startswith("windows 10"):
        name = "Windows 11" + name[len("Windows 10"):]
    return name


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
    """Record OS build, latest hotfix, pending reboot and Windows Update service state."""
    result = CollectorResult()
    ctx.advance(1, 2, "Reading Windows build and update posture")
    raw = ctx.run_powershell(_SCRIPT) if ctx.run_powershell else None
    payload = _parse(raw)
    if payload is None:
        reason = "PowerShell probe unavailable"
        _record_unavailable(ctx, reason)
        result.items = len(CHECKS)
        result.unavailable.append(f"Patch posture ({reason})")
        return result

    ctx.advance(2, 2, "Recording patch and reboot posture")
    notes: list[str] = []

    build = _section(payload, "build")
    build_error = _error(build.get("error"))
    product_raw = str(build.get("product") or "").strip()
    display = str(build.get("display") or "").strip()
    build_number = _as_int(build.get("build"))
    ubr = _as_int(build.get("ubr"))
    product = _product_name(product_raw, build_number)
    if build_error:
        status = "unavailable"
        note = _friendly_error(build_error, "Windows build unavailable")
    elif build_number is not None:
        status = "ok"
        version = f"build {build_number}" + (f".{ubr}" if ubr is not None else "")
        note = f"{product}" + (f" {display}" if display else "") + f" ({version})"
    else:
        status = "unavailable"
        note = "Windows build unavailable"
    upsert_state(
        ctx.conn,
        CHECK_BUILD,
        MODULE,
        status,
        {
            "product": product if build_number is not None else None,
            "display": display or None,
            "build": build_number,
            "ubr": ubr,
            "edition": str(build.get("edition") or "").strip() or None,
            "error": build_error or None,
            "note": note,
        },
    )
    notes.append(note)

    hotfix = _section(payload, "hotfix")
    hotfix_error = _error(hotfix.get("error"))
    hotfix_count = _as_int(hotfix.get("count"))
    latest_id = str(hotfix.get("latest_id") or "").strip()
    latest_installed = str(hotfix.get("latest_installed") or "").strip()
    latest_description = str(hotfix.get("latest_description") or "").strip()
    if hotfix_error:
        status = "unavailable"
        note = _friendly_error(hotfix_error, "Installed updates unavailable")
    elif latest_id:
        status = "ok"
        when = _format_date(latest_installed) if latest_installed else ""
        detail = f" ({latest_description})" if latest_description else ""
        note = f"{latest_id}{detail}" + (f" installed {when}" if when else "")
    elif hotfix_count == 0:
        status = "info"
        note = "No installed updates reported"
    else:
        status = "unavailable"
        note = "Installed updates unavailable"
    upsert_state(
        ctx.conn,
        CHECK_UPDATE,
        MODULE,
        status,
        {
            "id": latest_id or None,
            "installed": latest_installed or None,
            "description": latest_description or None,
            "count": hotfix_count,
            "error": hotfix_error or None,
            "note": note,
        },
    )
    notes.append(note)

    pending = _section(payload, "pending")
    pending_error = _error(pending.get("error"))
    pending_value = pending.get("pending")
    raw_reasons = pending.get("reasons")
    reasons: list[str] = []
    if isinstance(raw_reasons, list):
        for reason in raw_reasons:
            clean = str(reason or "").strip()[:80]
            if clean and clean not in reasons:
                reasons.append(clean)
    if pending_error:
        status = "unavailable"
        note = _friendly_error(pending_error, "Pending-reboot state unavailable")
    elif pending_value is True:
        status = "info"
        note = "Pending reboot" + (f" ({', '.join(reasons)})" if reasons else "")
    elif pending_value is False:
        status = "ok"
        note = "No pending reboot detected"
    else:
        status = "unavailable"
        note = "Pending-reboot state unavailable"
    upsert_state(
        ctx.conn,
        CHECK_REBOOT,
        MODULE,
        status,
        {
            "pending": pending_value if isinstance(pending_value, bool) else None,
            "reasons": reasons,
            "error": pending_error or None,
            "note": note,
        },
    )
    notes.append(note)

    service = _section(payload, "wuauserv")
    service_error = _error(service.get("error"))
    state = str(service.get("status") or "").strip()
    start_type = str(service.get("start_type") or "").strip()
    pause = _section(payload, "pause")
    pause_until = str(pause.get("pause_until") or "").strip()
    if service_error or not state:
        status = "unavailable"
        note = _friendly_error(service_error, "Windows Update service state unavailable")
    else:
        status = "ok" if state.lower() == "running" else "info"
        note = f"Windows Update service {state}" + (f" ({start_type})" if start_type else "")
        if start_type.lower() == "disabled":
            status = "info"
        if pause_until:
            when = _format_date(pause_until[:10])
            status = "info"
            note += f", updates paused until {when}"
    upsert_state(
        ctx.conn,
        CHECK_SERVICE,
        MODULE,
        status,
        {
            "state": state or None,
            "start_type": start_type or None,
            "pause_until": pause_until or None,
            "error": service_error or None,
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
    """Return the latest patch-posture values for the dashboard tile."""
    rows = _rows(conn)
    details = {name: _detail(rows.get(name)) for name in CHECKS}
    checked_at_values = [row["last_seen"] for row in rows.values() if row["last_seen"]]

    def item(check: str) -> dict[str, Any]:
        row = rows.get(check)
        detail = details[check]
        return {
            "status": row["status"] if row is not None else "",
            "label": "",
            "note": str(detail.get("note") or ""),
        }

    build_item = item(CHECK_BUILD)
    build_detail = details[CHECK_BUILD]
    if CHECK_BUILD not in rows:
        build_label = "Not checked"
    elif rows[CHECK_BUILD]["status"] == "unavailable":
        build_label = "Unavailable"
    else:
        build_number = _as_int(build_detail.get("build"))
        if build_number is None:
            build_label = "Unavailable"
        else:
            product = _product_name(str(build_detail.get("product") or ""), build_number)
            display = str(build_detail.get("display") or "").strip()
            ubr = _as_int(build_detail.get("ubr"))
            version = str(build_number) + (f".{ubr}" if ubr is not None else "")
            build_label = product + (f" {display}" if display else "") + f" ({version})"

    update_item = item(CHECK_UPDATE)
    update_detail = details[CHECK_UPDATE]
    if CHECK_UPDATE not in rows:
        update_label = "Not checked"
    elif rows[CHECK_UPDATE]["status"] == "unavailable":
        update_label = "Unavailable"
    elif rows[CHECK_UPDATE]["status"] == "info":
        update_label = "None reported"
    else:
        update_id = str(update_detail.get("id") or "").strip()
        if update_id:
            installed = str(update_detail.get("installed") or "").strip()
            when = _format_date(installed) if installed else ""
            update_label = update_id + (f" ({when})" if when else "")
        else:
            update_label = "Unavailable"

    reboot_item = item(CHECK_REBOOT)
    reboot_detail = details[CHECK_REBOOT]
    if CHECK_REBOOT not in rows:
        reboot_label = "Not checked"
    elif rows[CHECK_REBOOT]["status"] == "unavailable":
        reboot_label = "Unavailable"
    elif rows[CHECK_REBOOT]["status"] == "info":
        raw_reasons = reboot_detail.get("reasons")
        reasons = [str(reason).strip() for reason in raw_reasons if str(reason).strip()] if isinstance(raw_reasons, list) else []
        reboot_label = "Pending" + (f" ({', '.join(reasons)})" if reasons else "")
    else:
        reboot_label = "Clear"

    service_item = item(CHECK_SERVICE)
    service_detail = details[CHECK_SERVICE]
    if CHECK_SERVICE not in rows:
        service_label = "Not checked"
    elif rows[CHECK_SERVICE]["status"] == "unavailable":
        service_label = "Unavailable"
    else:
        state = str(service_detail.get("state") or "").strip()
        start_type = str(service_detail.get("start_type") or "").strip()
        if not state:
            service_label = "Unavailable"
        else:
            service_label = state + (f" ({start_type})" if start_type else "")
            pause_until = str(service_detail.get("pause_until") or "").strip()
            if pause_until:
                service_label += f", paused until {_format_date(pause_until[:10])}"

    return {
        "checked": bool(rows),
        "checked_at": max(checked_at_values) if checked_at_values else None,
        "build": {**build_item, "label": build_label},
        "update": {**update_item, "label": update_label},
        "reboot": {**reboot_item, "label": reboot_label},
        "service": {**service_item, "label": service_label},
    }
