"""User-initiated Defender actions: update signatures, run a quick scan.

These are the only two Defender operations the app performs beyond reading:
both use Defender exactly as configured. Nothing is disabled, excluded,
scheduled or reconfigured, and the app never elevates on its own - the worker
runs unelevated and reports "needs administrator" if Windows refuses.

The result is stored in ``app_meta`` rather than as a finding: a successful scan
is not a threat, and a signature update is not a security event.
"""

from __future__ import annotations

import json
from typing import Any

from ..config import get_meta, set_meta
from ..core.models import CollectorContext, CollectorResult

MODULE = "defender_action"
META_KEY = "defender_action"

UPDATE_TIMEOUT = 300
SCAN_TIMEOUT = 1800

_UPDATE_SCRIPT = """
try {
    Update-MpSignature -ErrorAction Stop
    $s = Get-MpComputerStatus -ErrorAction Stop
    [pscustomobject]@{
        ok      = $true
        version = [string]$s.AntivirusSignatureVersion
        updated = if ($s.AntivirusSignatureLastUpdated) {
                      $s.AntivirusSignatureLastUpdated.ToString('o')
                  } else { $null }
    } | ConvertTo-Json -Compress
} catch {
    [pscustomobject]@{ ok = $false; error = [string]$_.Exception.Message } |
        ConvertTo-Json -Compress
}
"""

_SCAN_SCRIPT = """
$start = Get-Date
try {
    Start-MpScan -ScanType QuickScan -ErrorAction Stop
    $found = @(Get-MpThreatDetection -ErrorAction SilentlyContinue |
        Where-Object { $_.InitialDetectionTime -ge $start })
    $items = @()
    foreach ($item in ($found | Sort-Object InitialDetectionTime -Descending |
                       Select-Object -First 5)) {
        $items += [pscustomobject]@{
            threat_id   = [string]$item.ThreatID
            detected_at = if ($item.InitialDetectionTime) {
                              $item.InitialDetectionTime.ToString('o')
                          } else { $null }
        }
    }
    [pscustomobject]@{
        ok         = $true
        count      = $found.Count
        detections = $items
    } | ConvertTo-Json -Compress -Depth 4
} catch {
    [pscustomobject]@{ ok = $false; error = [string]$_.Exception.Message } |
        ConvertTo-Json -Compress
}
"""


def _parse(raw: str | None) -> dict[str, Any] | None:
    if not raw:
        return None
    text = raw.strip()
    start = text.find("{")
    if start > 0:
        text = text[start:]
    try:
        parsed = json.loads(text)
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def status(conn: Any) -> dict[str, Any] | None:
    """The last action's result, for the dashboard."""
    raw = get_meta(conn, META_KEY)
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _record(conn: Any, payload: dict[str, Any], *, now: str) -> dict[str, Any]:
    existing = status(conn) or {}
    existing.update(payload)
    existing["at"] = now
    set_meta(conn, META_KEY, json.dumps(existing, sort_keys=True))
    return existing


def update_signatures(ctx: CollectorContext, *, now: str) -> CollectorResult:
    result = CollectorResult()
    ctx.advance(1, 2, "Asking Defender to update signatures")
    raw = ctx.run_powershell(_UPDATE_SCRIPT, UPDATE_TIMEOUT) if ctx.run_powershell else None
    parsed = _parse(raw) if raw else None
    if parsed is None:
        result.unavailable.append(
            "Defender signature update (no readable answer; it may need administrator rights)"
        )
        return result

    if not parsed.get("ok"):
        message = f"Signature update failed: {parsed.get('error') or 'unknown error'}"
        if "denied" in str(parsed.get("error") or "").lower():
            message += " (this action usually needs administrator rights)"
        _record(
            ctx.conn,
            {
                "last_action": "update",
                "ok": False,
                "message": message,
                "update_at": now,
            },
            now=now,
        )
        result.notes.append(message)
        result.items = 1
        return result

    version = str(parsed.get("version") or "").strip() or "unknown"
    updated = parsed.get("updated")
    message = f"Defender signatures updated to {version}."
    _record(
        ctx.conn,
        {
            "last_action": "update",
            "ok": True,
            "message": message,
            "update_at": now,
            "signature_version": version,
            "signature_updated": updated,
        },
        now=now,
    )
    ctx.advance(2, 2, "Signatures updated")
    result.items = 1
    result.notes.append(message)
    ctx.note(message)
    return result


def quick_scan(ctx: CollectorContext, *, now: str) -> CollectorResult:
    result = CollectorResult()
    ctx.advance(1, 2, "Running a Defender quick scan (this can take several minutes)")
    raw = ctx.run_powershell(_SCAN_SCRIPT, SCAN_TIMEOUT) if ctx.run_powershell else None
    parsed = _parse(raw) if raw else None
    if parsed is None:
        result.unavailable.append(
            "Defender quick scan (no readable answer; it may need administrator rights)"
        )
        return result

    if not parsed.get("ok"):
        message = f"Quick scan failed: {parsed.get('error') or 'unknown error'}"
        if "denied" in str(parsed.get("error") or "").lower():
            message += " (this action usually needs administrator rights)"
        _record(
            ctx.conn,
            {"last_action": "scan", "ok": False, "message": message, "scan_at": now},
            now=now,
        )
        result.notes.append(message)
        result.items = 1
        return result

    try:
        count = int(parsed.get("count") or 0)
    except (TypeError, ValueError):
        count = 0
    if count:
        message = f"Quick scan finished: {count} new detection(s) were recorded."
    else:
        message = "Quick scan finished: no new detections."
    detections = parsed.get("detections") or []
    _record(
        ctx.conn,
        {
            "last_action": "scan",
            "ok": True,
            "message": message,
            "scan_at": now,
            "scan_detections": count,
            "detections": detections if isinstance(detections, list) else [],
        },
        now=now,
    )
    ctx.advance(2, 2, "Quick scan finished")
    result.items = 1
    result.notes.append(message)
    ctx.note(message)
    return result


def run(ctx: CollectorContext, params: dict[str, Any] | None = None) -> CollectorResult:
    """Job handler: ``params['action']`` is ``update`` or ``scan``."""
    from ..core.findings import utcnow

    action = str((params or {}).get("action") or "update").lower()
    now = utcnow()
    if action == "scan":
        return quick_scan(ctx, now=now)
    if action == "update":
        return update_signatures(ctx, now=now)
    result = CollectorResult()
    result.unavailable.append(f"unknown Defender action: {action}")
    return result
