"""Microsoft Defender health, configuration drift and detection history.

This is the highest-value collector on a machine whose only antivirus is
Defender: the first thing commodity malware does is weaken or blind it, and
Defender itself is the only component that can tell you what it has blocked.

Read-only. Some properties (notably the exclusion lists) require administrator
rights; when they are not readable the check is recorded as ``unavailable``
rather than failing, per the project's "never weaken the PC's security" rule.
"""

from __future__ import annotations

import json
from typing import Any

from ..core.findings import resolve_clean_check
from ..core.models import CollectorContext, CollectorResult, RawFinding
from .common import drift_finding, state_finding, upsert_state

MODULE = "defender"

_STATUS_SCRIPT = """
$status = Get-MpComputerStatus -ErrorAction Stop
[pscustomobject]@{
    AMServiceEnabled              = $status.AMServiceEnabled
    AntivirusEnabled              = $status.AntivirusEnabled
    RealTimeProtectionEnabled     = $status.RealTimeProtectionEnabled
    BehaviorMonitorEnabled        = $status.BehaviorMonitorEnabled
    IoavProtectionEnabled         = $status.IoavProtectionEnabled
    OnAccessProtectionEnabled     = $status.OnAccessProtectionEnabled
    AntispywareEnabled            = $status.AntispywareEnabled
    NISEnabled                    = $status.NISEnabled
    IsTamperProtected             = $status.IsTamperProtected
    AntivirusSignatureVersion     = $status.AntivirusSignatureVersion
    AntivirusSignatureAge         = $status.AntivirusSignatureAge
    DefenderSignaturesOutOfDate   = $status.DefenderSignaturesOutOfDate
    AMEngineVersion               = $status.AMEngineVersion
    QuickScanAge                  = $status.QuickScanAge
    FullScanAge                   = $status.FullScanAge
} | ConvertTo-Json -Compress
"""

# Each property is read in its own try/catch: a standard user can read most of
# these but not all, and one denied property must not blank the whole panel.
_PREFERENCE_SCRIPT = """
function Get-Safe($name) {
    try { return (Get-MpPreference -ErrorAction Stop).$name } catch { return $null }
}
$ids = Get-Safe 'AttackSurfaceReductionRules_Ids'
$actions = Get-Safe 'AttackSurfaceReductionRules_Actions'
$asr = @()
if ($ids) {
    for ($i = 0; $i -lt $ids.Count; $i++) {
        $action = $null
        if ($actions -and $i -lt $actions.Count) { $action = [string]$actions[$i] }
        $asr += [pscustomobject]@{ id = [string]$ids[$i]; action = $action }
    }
}
[pscustomobject]@{
    ExclusionsReadable          = $true
    ExclusionPath               = @(Get-Safe 'ExclusionPath')
    ExclusionExtension          = @(Get-Safe 'ExclusionExtension')
    ExclusionProcess            = @(Get-Safe 'ExclusionProcess')
    ExclusionIpAddress          = @(Get-Safe 'ExclusionIpAddress')
    DisableRealtimeMonitoring   = Get-Safe 'DisableRealtimeMonitoring'
    DisableBehaviorMonitoring   = Get-Safe 'DisableBehaviorMonitoring'
    DisableIOAVProtection       = Get-Safe 'DisableIOAVProtection'
    DisableScriptScanning       = Get-Safe 'DisableScriptScanning'
    DisableArchiveScanning      = Get-Safe 'DisableArchiveScanning'
    PUAProtection               = Get-Safe 'PUAProtection'
    MAPSReporting               = Get-Safe 'MAPSReporting'
    SubmitSamplesConsent        = Get-Safe 'SubmitSamplesConsent'
    CloudBlockLevel             = Get-Safe 'CloudBlockLevel'
    EnableControlledFolderAccess = Get-Safe 'EnableControlledFolderAccess'
    SignatureUpdateInterval     = Get-Safe 'SignatureUpdateInterval'
    ASR                         = $asr
    ASRReadable                 = if ($ids -ne $null) { $true } else { $false }
} | ConvertTo-Json -Compress -Depth 4
"""

_DETECTION_SCRIPT = """
$out = @()
try {
    $threats = @{}
    Get-MpThreat -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_.ThreatID) { $threats[[string]$_.ThreatID] = [string]$_.ThreatName }
    }
    Get-MpThreatDetection -ErrorAction Stop | Sort-Object InitialDetectionTime -Descending |
        Select-Object -First 25 | ForEach-Object {
            $id = [string]$_.ThreatID
            $out += [pscustomobject]@{
                threat_id   = $id
                threat_name = if ($threats.ContainsKey($id)) { $threats[$id] } else { $null }
                resources   = @($_.Resources)
                action      = [string]$_.ActionSuccess
                detected_at = if ($_.InitialDetectionTime) { $_.InitialDetectionTime.ToString('o') } else { $null }
                status      = [string]$_.ThreatStatusID
            }
        }
} catch { }
ConvertTo-Json -InputObject $out -Compress -Depth 4
"""


def _as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "1", "yes"}:
            return True
        if lowered in {"false", "0", "no"}:
            return False
    if isinstance(value, (int, float)):
        return bool(value)
    return None


def _as_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _check_flag(
    ctx: CollectorContext,
    findings: list[RawFinding],
    *,
    check: str,
    title: str,
    value: Any,
    description: str,
    good_when: bool = True,
    severity: str = "medium",
    escalate: bool = False,
    unavailable_detail: str = "property not readable",
) -> str:
    """Record a boolean check and emit a finding when it is in the bad state.

    ``good_when=False`` is used for ``Disable*`` preference values, where the
    property being false is the healthy state. (Getting this backwards produced
    a false "real-time protection is off" finding on a healthy machine.)
    """
    flag = _as_bool(value)
    if flag is None:
        status = "unavailable"
        upsert_state(ctx.conn, check, MODULE, status, {"value": value, "note": unavailable_detail})
        return status
    healthy = flag == good_when
    status = "ok" if healthy else ("fail" if severity in {"high", "medium"} else "warn")
    previous = upsert_state(ctx.conn, check, MODULE, status, {"value": flag})
    if not healthy:
        findings.append(
            state_finding(check, MODULE, title, description, severity, {"value": flag}, escalate=escalate)
        )
    else:
        resolve_clean_check(ctx.conn, MODULE, check)
    drift = drift_finding(check, MODULE, previous, status, {"value": flag})
    if drift is not None:
        findings.append(drift)
    return status


def _collect_status(ctx: CollectorContext) -> dict[str, Any] | None:
    raw = ctx.run_powershell(_STATUS_SCRIPT)
    if not raw:
        return None
    try:
        parsed = json.loads(raw.strip())
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _collect_preferences(ctx: CollectorContext) -> dict[str, Any] | None:
    raw = ctx.run_powershell(_PREFERENCE_SCRIPT)
    if not raw:
        return None
    try:
        parsed = json.loads(raw.strip())
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _collect_detections(ctx: CollectorContext) -> list[dict[str, Any]]:
    raw = ctx.run_powershell(_DETECTION_SCRIPT)
    if not raw:
        return []
    try:
        parsed = json.loads(raw.strip())
    except ValueError:
        return []
    if isinstance(parsed, dict):
        parsed = [parsed]
    return [item for item in parsed if isinstance(item, dict)]


def _evaluate_status(ctx: CollectorContext, status: dict[str, Any], findings: list[RawFinding]) -> None:
    _check_flag(
        ctx,
        findings,
        check="defender_realtime",
        title="Real-time protection is disabled",
        value=status.get("RealTimeProtectionEnabled"),
        description="Microsoft Defender is not scanning files as they are used. Malware disables this first.",
        severity="high",
        escalate=True,
    )
    _check_flag(
        ctx,
        findings,
        check="defender_service",
        title="Defender antivirus service is not enabled",
        value=status.get("AMServiceEnabled"),
        description="The Defender antimalware service is off, so the machine has no active antivirus.",
        severity="high",
        escalate=True,
    )
    _check_flag(
        ctx,
        findings,
        check="defender_behaviour_monitor",
        title="Defender behaviour monitoring is disabled",
        value=status.get("BehaviorMonitorEnabled"),
        description="Behaviour monitoring catches malicious actions that signature scanning misses.",
    )
    _check_flag(
        ctx,
        findings,
        check="defender_ioav",
        title="Defender scanning of downloaded files is disabled",
        value=status.get("IoavProtectionEnabled"),
        description="IOAV protection scans email and web downloads; turning it off blinds the browser path.",
    )
    _check_flag(
        ctx,
        findings,
        check="defender_tamper_protection",
        title="Defender tamper protection is off",
        value=status.get("IsTamperProtected"),
        description=(
            "Tamper protection stops other programs from changing Defender settings. "
            "Windows Home/Pro enables it by default; if it is off, check Windows Security."
        ),
        severity="warn",
    )

    age = _as_int(status.get("AntivirusSignatureAge"))
    if age is None:
        upsert_state(ctx.conn, "defender_signature_age", MODULE, "unavailable", {"value": None})
    else:
        check_status = "ok" if age <= 7 else ("warn" if age <= 30 else "fail")
        previous = upsert_state(
            ctx.conn, "defender_signature_age", MODULE, check_status, {"age_days": age}
        )
        if age > 7:
            findings.append(
                state_finding(
                    "defender_signature_age",
                    MODULE,
                    f"Defender signatures are {age} days old",
                    "Out-of-date signatures miss recent malware. Let Windows Update run.",
                    "medium" if age > 30 else "low",
                    {"age_days": age, "version": status.get("AntivirusSignatureVersion")},
                )
            )
        else:
            resolve_clean_check(ctx.conn, MODULE, "defender_signature_age")
        drift = drift_finding("defender_signature_age", MODULE, previous, check_status, {"age_days": age})
        if drift is not None:
            findings.append(drift)


def _parse_exclusions(prefs: dict[str, Any]) -> tuple[dict[str, list[str]], bool]:
    """Split the exclusion lists from the "you are not an admin" placeholders.

    ``Get-MpPreference`` does not throw for a standard user; it fills the arrays
    with the literal text ``N/A: Must be an administrator to view exclusions``.
    Treating that as four real exclusions would be a guaranteed false positive.
    """
    exclusions: dict[str, list[str]] = {}
    readable = True
    for key in ("ExclusionPath", "ExclusionExtension", "ExclusionProcess", "ExclusionIpAddress"):
        value = prefs.get(key)
        if isinstance(value, str):
            value = [value]
        items: list[str] = []
        for item in value or []:
            text = str(item).strip()
            if not text:
                continue
            lowered = text.lower()
            if lowered in {"none", "(none)"}:
                # Get-MpPreference returns the literal string "None" for an
                # empty exclusion list. Counting it would invent four findings.
                continue
            if lowered.startswith("n/a") or "administrator" in lowered or "access is denied" in lowered:
                readable = False
                continue
            items.append(text)
        if items:
            exclusions[key] = items
    return exclusions, readable


def _evaluate_preferences(
    ctx: CollectorContext, prefs: dict[str, Any], findings: list[RawFinding]
) -> None:
    exclusions, exclusions_readable = _parse_exclusions(prefs)
    total = sum(len(items) for items in exclusions.values())

    if not exclusions_readable:
        # Get-MpPreference returns the literal string
        # "N/A: Must be an administrator to view exclusions" inside the array
        # for a standard user. Never report that as a finding.
        upsert_state(
            ctx.conn,
            "defender_exclusions",
            MODULE,
            "unavailable",
            {"note": "exclusion lists require administrator rights"},
        )
    else:
        check_status = "ok" if total == 0 else "warn"
        previous = upsert_state(
            ctx.conn, "defender_exclusions", MODULE, check_status, {"count": total, "lists": exclusions}
        )
        if total:
            findings.append(
                state_finding(
                    "defender_exclusions",
                    MODULE,
                    f"Defender has {total} exclusion(s) configured",
                    (
                        "Exclusions tell Defender to ignore files or folders. Legitimate ones exist, but "
                        "malware adds them so its own files are never scanned. Review each one."
                    ),
                    "medium",
                    {"count": total, "lists": exclusions},
                )
            )
        drift = drift_finding("defender_exclusions", MODULE, previous, check_status, {"count": total})
        if drift is not None:
            findings.append(drift)
        if total == 0:
            # The exclusion finding is no longer true; drift rows stay as history.
            resolve_clean_check(ctx.conn, MODULE, "defender_exclusions")

    _check_flag(
        ctx,
        findings,
        check="defender_disable_realtime_setting",
        title="Defender real-time monitoring is switched off by configuration",
        value=prefs.get("DisableRealtimeMonitoring"),
        description="The policy value DisableRealtimeMonitoring is set to true.",
        good_when=False,
        severity="high",
        escalate=True,
    )
    _check_flag(
        ctx,
        findings,
        check="defender_disable_behaviour_setting",
        title="Defender behaviour monitoring is switched off by configuration",
        value=prefs.get("DisableBehaviorMonitoring"),
        description="The policy value DisableBehaviorMonitoring is set to true.",
        good_when=False,
    )
    _check_flag(
        ctx,
        findings,
        check="defender_disable_script_scanning",
        title="Defender script scanning is switched off",
        value=prefs.get("DisableScriptScanning"),
        description="PowerShell and JavaScript payloads will not be inspected.",
        good_when=False,
    )

    pua = _as_int(prefs.get("PUAProtection"))
    if pua is not None:
        status = "ok" if pua == 1 else "warn"
        previous = upsert_state(ctx.conn, "defender_pua", MODULE, status, {"value": pua})
        if pua != 1:
            findings.append(
                state_finding(
                    "defender_pua",
                    MODULE,
                    "Potentially unwanted application protection is not blocking",
                    "PUA protection blocks adware and bundleware. Set it to 'Block' in Windows Security.",
                    "low",
                    {"value": pua},
                )
            )
        else:
            resolve_clean_check(ctx.conn, MODULE, "defender_pua")
        drift = drift_finding("defender_pua", MODULE, previous, status, {"value": pua})
        if drift is not None:
            findings.append(drift)

    maps = _as_int(prefs.get("MAPSReporting"))
    if maps is not None:
        upsert_state(
            ctx.conn,
            "defender_cloud",
            MODULE,
            "ok" if maps > 0 else "warn",
            {"maps_reporting": maps, "cloud_block_level": prefs.get("CloudBlockLevel")},
        )

    cfa = _as_int(prefs.get("EnableControlledFolderAccess"))
    if cfa is not None:
        upsert_state(
            ctx.conn,
            "defender_controlled_folder_access",
            MODULE,
            "ok" if cfa > 0 else "info",
            {"value": cfa},
        )

    asr = prefs.get("ASR") or []
    enabled_rules = 0
    blocking_rules = 0
    if isinstance(asr, list):
        for rule in asr:
            if not isinstance(rule, dict):
                continue
            action = _as_int(rule.get("action"))
            if action in (1, 2, 6):
                enabled_rules += 1
            if action == 1:
                blocking_rules += 1
    asr_readable = _as_bool(prefs.get("ASRReadable"))
    if asr_readable is False:
        upsert_state(ctx.conn, "defender_asr", MODULE, "unavailable", {"note": "ASR list not readable"})
    else:
        status = "ok" if blocking_rules else ("info" if enabled_rules else "info")
        upsert_state(
            ctx.conn,
            "defender_asr",
            MODULE,
            status,
            {"blocking": blocking_rules, "enabled": enabled_rules, "total": len(asr)},
        )


def _evaluate_detections(
    ctx: CollectorContext, detections: list[dict[str, Any]], findings: list[RawFinding]
) -> None:
    if not detections:
        upsert_state(ctx.conn, "defender_recent_detections", MODULE, "ok", {"count": 0})
        return
    upsert_state(
        ctx.conn,
        "defender_recent_detections",
        MODULE,
        "info",
        {"count": len(detections)},
    )
    for detection in detections[:10]:
        name = detection.get("threat_name") or f"Threat {detection.get('threat_id')}"
        resources = detection.get("resources") or []
        if isinstance(resources, str):
            resources = [resources]
        findings.append(
            RawFinding(
                module=MODULE,
                title=f"Defender detected: {name}",
                description=(
                    "Defender reported this detection recently. It is listed here so you can see what "
                    "was blocked, not because the app is re-reporting an active infection."
                ),
                severity="low",
                dedupe_key=f"defender:detection:{detection.get('threat_id')}:{detection.get('detected_at')}",
                evidence={
                    "threat_id": detection.get("threat_id"),
                    "threat_name": name,
                    "resources": resources[:5],
                    "action_success": detection.get("action"),
                    "detected_at": detection.get("detected_at"),
                },
                entity_ref=str(detection.get("threat_id")),
            )
        )


def run(ctx: CollectorContext, params: dict[str, Any] | None = None) -> CollectorResult:
    """Job handler: Defender posture, configuration drift and detections."""
    result = CollectorResult()
    findings: list[RawFinding] = []

    ctx.advance(1, 4, "Reading Defender status")
    status = _collect_status(ctx)
    if status is None:
        result.unavailable.append("Microsoft Defender status (Get-MpComputerStatus unavailable)")
        upsert_state(ctx.conn, "defender_status", MODULE, "unavailable", {})
    else:
        _evaluate_status(ctx, status, findings)
        result.items += 1

    ctx.advance(2, 4, "Reading Defender preferences")
    prefs = _collect_preferences(ctx)
    if prefs is None:
        result.unavailable.append("Microsoft Defender preferences (Get-MpPreference unavailable)")
    else:
        _evaluate_preferences(ctx, prefs, findings)

    ctx.advance(3, 4, "Reading Defender detections")
    detections = _collect_detections(ctx)
    _evaluate_detections(ctx, detections, findings)

    ctx.advance(4, 4, "Recording Defender state")
    result.findings.extend(findings)
    ctx.note(f"defender audit complete: {len(findings)} findings, {len(detections)} detections")
    return result
