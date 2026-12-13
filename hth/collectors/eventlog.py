"""Event-log hunting without an external binary.

A small set of high-signal Windows events, queried natively through
``Get-WinEvent``. This replaces a Hayabusa dependency: no extra download, no
Sigma rule engine, and the false-positive rate is something we control.

The Security log needs administrator rights. When it is unreadable the collector
reports the channel as unavailable and keeps the System-log checks working.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from ..core.findings import make_dedupe_key, utcnow
from ..core.models import CollectorContext, CollectorResult, RawFinding

MODULE = "eventlog"


@dataclass(frozen=True, slots=True)
class EventRule:
    """One event id and what it means."""

    key: str
    log: str
    event_id: int
    severity: str
    title: str
    description: str
    min_count: int = 1


RULES: tuple[EventRule, ...] = (
    EventRule(
        "log_cleared",
        "Security",
        1102,
        "high",
        "The Windows security log was cleared",
        "Someone or something wiped the Security log. This is a classic anti-forensics step.",
    ),
    EventRule(
        "log_cleared_legacy",
        "System",
        104,
        "high",
        "An event log was cleared",
        "An event log was cleared. Check whether you or your maintenance software did this.",
    ),
    EventRule(
        "service_installed",
        "System",
        7045,
        "medium",
        "A new service was installed",
        "Service installation events almost always correspond to real software installs.",
    ),
    EventRule(
        "account_created",
        "Security",
        4720,
        "medium",
        "A user account was created",
        "A new local account appeared. Expected only when you created one.",
    ),
    EventRule(
        "admin_group_changed",
        "Security",
        4732,
        "medium",
        "A member was added to a privileged group",
        "Something was added to a local group such as Administrators.",
    ),
    EventRule(
        "task_created",
        "Security",
        4698,
        "medium",
        "A scheduled task was created",
        "Cross-check with the Persistence page: this is a common auto-start mechanism.",
    ),
    EventRule(
        "task_deleted",
        "Security",
        4699,
        "low",
        "A scheduled task was deleted",
        "Expected after uninstalling software; otherwise worth a look.",
    ),
    EventRule(
        "service_installed_security",
        "Security",
        4697,
        "medium",
        "A service was installed (audit event)",
        "Mirrors event 7045 when the audit policy records it.",
    ),
    EventRule(
        "failed_logons",
        "Security",
        4625,
        "low",
        "Repeated failed logons",
        "More than ten failed logons in the last seven days. Could be a typo marathon or a guess.",
        min_count=10,
    ),
)

#: How far back the queries look.
WINDOW_DAYS = 7

_SCRIPT = """
$out = [pscustomobject]@{
    events = @()
    security_readable = $false
    sysmon = [pscustomobject]@{
        present = $false
        readable = $false
        record_count = 0
        event_ids = @()
    }
}
try { Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop | Out-Null; $out.security_readable = $true } catch { }

$queries = @(
    @{ log = 'Security'; ids = @(1102, 4720, 4732, 4697, 4698, 4699, 4625) },
    @{ log = 'System';   ids = @(104, 7045) }
)
$events = @()
foreach ($query in $queries) {
    try {
        Get-WinEvent -FilterHashtable @{ LogName = $query.log; Id = $query.ids;
                                         StartTime = (Get-Date).AddDays(-__DAYS__) } `
                     -MaxEvents 200 -ErrorAction Stop |
            ForEach-Object {
                $message = ''
                if ($_.Message) { $message = $_.Message.Substring(0, [Math]::Min(300, $_.Message.Length)) }
                $events += [pscustomobject]@{
                    log      = [string]$_.LogName
                    id       = [int]$_.Id
                    time     = $_.TimeCreated.ToString('o')
                    provider = [string]$_.ProviderName
                    message  = $message
                }
            }
    } catch { }
}
$out.events = $events

$sysmon = [pscustomobject]@{
    present = $false
    readable = $false
    record_count = 0
    event_ids = @()
}
try {
    $svc = Get-Service -Name 'Sysmon*' -ErrorAction SilentlyContinue
    $sysmon.present = [bool]$svc
} catch { }
try {
    $log = Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction Stop
    $sysmon.readable = $true
    $sysmon.present = $true
    $sysmon.record_count = [int]$log.RecordCount
    $ids = @()
    try {
        Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 100 -ErrorAction Stop |
            ForEach-Object { $ids += [int]$_.Id }
    } catch { }
    $sysmon.event_ids = @($ids | Sort-Object -Unique)
    try {
        Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1;
                                         StartTime = (Get-Date).AddDays(-1) } `
                     -MaxEvents 500 -ErrorAction Stop |
            ForEach-Object {
                $message = ''
                if ($_.Message) { $message = $_.Message.Substring(0, [Math]::Min(600, $_.Message.Length)) }
                $out.events += [pscustomobject]@{
                    log      = 'Sysmon'
                    id       = [int]$_.Id
                    time     = $_.TimeCreated.ToString('o')
                    provider = [string]$_.ProviderName
                    message  = $message
                }
            }
    } catch { }
} catch { }
$out.sysmon = $sysmon

try {
    if ($out.security_readable) {
        Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688;
                                         StartTime = (Get-Date).AddDays(-1) } `
                     -MaxEvents 400 -ErrorAction Stop |
            ForEach-Object {
                $message = ''
                if ($_.Message) { $message = $_.Message.Substring(0, [Math]::Min(900, $_.Message.Length)) }
                $out.events += [pscustomobject]@{
                    log      = 'Security'
                    id       = 4688
                    time     = $_.TimeCreated.ToString('o')
                    provider = [string]$_.ProviderName
                    message  = $message
                }
            }
    }
} catch { }

ConvertTo-Json -InputObject $out -Compress -Depth 4
"""


def _parse_time(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


def _day_key(value: str) -> str:
    parsed = _parse_time(value)
    return (parsed or datetime.now(UTC)).strftime("%Y-%m-%d")


SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"

#: Event 1 fields that matter for the two Sysmon rules below.
_SYSMON_FIELD_RE = re.compile(r"^([A-Za-z]+):\s*(.*)$")

#: Where a launched binary should not normally live.
_SYSMON_SUSPICIOUS_PATHS = (
    "\\temp\\",
    "\\downloads\\",
    "\\appdata\\local\\temp\\",
    "\\$recycle.bin\\",
)

#: Parents that spawning a shell from signals a malicious document or page.
_SYSMON_PARENTS = {
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "onenote.exe",
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "acrord32.exe",
}

#: Children that give an attacker execution.
_SYSMON_SHELLS = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "curl.exe",
}

#: Sysmon event 1 is the only ID we parse; everything else is volume without value
#: for a home assessment.
SYSMON_PROCESS_EVENT = 1

#: Security event that records process creation (needs the audit policy CIS checks).
PROCESS_CREATION_EVENT = 4688

_FIELD_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9 /_-]{2,40}):\s*(.*)$")


def event_fields(message: str) -> dict[str, str]:
    """Parse a Windows event message into ``{"lower case label": value}``."""
    fields: dict[str, str] = {}
    for line in (message or "").replace("\r\n", "\n").split("\n"):
        match = _FIELD_RE.match(line)
        if match:
            label = " ".join(match.group(1).lower().split())
            value = match.group(2).strip()
            if value:
                fields[label] = value
    return fields


def command_line_findings(events: list[dict[str, Any]]) -> list[RawFinding]:
    """Apply the LOLBin rule set to 4688 process-creation events."""
    from .persistence.rules import lolbin_matches

    by_rule: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for event in events:
        if not isinstance(event, dict):
            continue
        if str(event.get("log") or "").lower() != "security":
            continue
        try:
            if int(event.get("id") or 0) != PROCESS_CREATION_EVENT:
                continue
        except (TypeError, ValueError):
            continue

        fields = event_fields(str(event.get("message") or ""))
        command = fields.get("commandline") or fields.get("process command line") or ""
        if not command:
            continue
        day = _day_key(str(event.get("time") or ""))
        for reason, explanation in lolbin_matches(command):
            by_rule.setdefault((reason, day), []).append(
                {
                    "command": command[:300],
                    "image": fields.get("new process name") or fields.get("process name"),
                    "parent": fields.get("creator process name"),
                    "explanation": explanation,
                }
            )

    findings: list[RawFinding] = []
    for (reason, day), group in by_rule.items():
        first = group[0]
        destructive = reason in {"lolbin_vssadmin_delete", "lolbin_netsh_firewall"}
        findings.append(
            RawFinding(
                module=MODULE,
                title=f"Suspicious command executed: {reason.replace('lolbin_', '').replace('_', ' ')}"
                f" ({len(group)} on {day})",
                description=str(first.get("explanation") or "Matched a suspicious command line."),
                severity="high" if destructive else "medium",
                dedupe_key=make_dedupe_key(MODULE, reason, f"cmd:{day}"),
                evidence={
                    "rule": reason,
                    "log": "Security",
                    "event_id": PROCESS_CREATION_EVENT,
                    "date": day,
                    "count": len(group),
                    "examples": [
                        {
                            "image": item.get("image"),
                            "parent": item.get("parent"),
                            "command": item.get("command"),
                        }
                        for item in group[:3]
                    ],
                },
                entity_ref=f"{reason}:cmd:{day}",
                guidance_key=reason,
                escalate=destructive,
            )
        )
    return findings


def sysmon_fields(message: str) -> dict[str, str]:
    """Parse the ``Key: value`` block that Sysmon writes into its message."""
    fields: dict[str, str] = {}
    for line in (message or "").replace("\r\n", "\n").split("\n"):
        match = _SYSMON_FIELD_RE.match(line.strip())
        if match:
            fields[match.group(1).lower()] = match.group(2).strip()
    return fields


def sysmon_findings(events: list[dict[str, Any]]) -> list[RawFinding]:
    """Two high-signal checks over Sysmon process-creation events."""
    by_rule: dict[tuple[str, str], list[dict[str, Any]]] = {}

    for event in events:
        if not isinstance(event, dict):
            continue
        if str(event.get("log") or "").lower() != "sysmon":
            continue
        try:
            if int(event.get("id") or 0) != SYSMON_PROCESS_EVENT:
                continue
        except (TypeError, ValueError):
            continue

        fields = sysmon_fields(str(event.get("message") or ""))
        image = fields.get("image", "")
        parent = fields.get("parentimage", "")
        lowered_image = image.lower()
        image_name = lowered_image.rsplit("\\", 1)[-1]
        parent_name = parent.lower().rsplit("\\", 1)[-1]

        reason: str | None = None
        if any(marker in lowered_image for marker in _SYSMON_SUSPICIOUS_PATHS):
            reason = "sysmon_launch_from_temp"
        elif parent_name in _SYSMON_PARENTS and image_name in _SYSMON_SHELLS:
            reason = "sysmon_shell_from_office"

        if reason is None:
            continue
        day = _day_key(str(event.get("time") or ""))
        by_rule.setdefault((reason, day), []).append({"event": event, "fields": fields})

    findings: list[RawFinding] = []
    for (reason, day), group in by_rule.items():
        first = group[0]["fields"]
        if reason == "sysmon_launch_from_temp":
            title = f"Program started from a temporary folder ({len(group)} on {day})"
            description = (
                "Sysmon recorded a process launching from Temp, Downloads or AppData. "
                "Installers do this legitimately; droppers do it almost exclusively."
            )
        else:
            title = f"Office/browser spawned a shell ({len(group)} on {day})"
            description = (
                "A document reader or browser started PowerShell, cmd or another scripting "
                "engine. This is the classic malicious-document chain."
            )
        example = {
            "image": first.get("image"),
            "parent": first.get("parentimage"),
            "command": (first.get("commandline") or "")[:300],
        }
        findings.append(
            RawFinding(
                module=MODULE,
                title=title,
                description=description,
                severity="medium",
                dedupe_key=make_dedupe_key(MODULE, reason, day),
                evidence={
                    "rule": reason,
                    "log": "sysmon",
                    "event_id": SYSMON_PROCESS_EVENT,
                    "date": day,
                    "count": len(group),
                    "examples": [example],
                },
                entity_ref=f"{reason}:{day}",
                guidance_key="sysmon_shell_from_office",
            )
        )
    return findings


def build_findings(events: list[dict[str, Any]]) -> list[RawFinding]:
    """Group raw events into one finding per rule per day."""
    by_rule: dict[tuple[str, str], list[dict[str, Any]]] = {}
    lookup = {(rule.log.lower(), rule.event_id): rule for rule in RULES}

    for event in events:
        if not isinstance(event, dict):
            continue
        try:
            event_id = int(event.get("id") or 0)
        except (TypeError, ValueError):
            continue
        log_name = str(event.get("log") or "").lower()
        rule = lookup.get((log_name, event_id))
        if rule is None:
            continue
        day = _day_key(str(event.get("time") or ""))
        by_rule.setdefault((rule.key, day), []).append(event)

    findings: list[RawFinding] = []
    for (rule_key, day), group in by_rule.items():
        rule = next(item for item in RULES if item.key == rule_key)
        count = len(group)
        if count < rule.min_count:
            continue
        examples = [str(event.get("message") or "").strip().replace("\r", " ").replace("\n", " ")[:300] for event in group[:3]]
        findings.append(
            RawFinding(
                module=MODULE,
                title=f"{rule.title} ({count} event(s) on {day})",
                description=rule.description,
                severity=rule.severity,  # type: ignore[arg-type]
                dedupe_key=make_dedupe_key(MODULE, rule.key, day),
                evidence={
                    "rule": rule.key,
                    "log": rule.log,
                    "event_id": rule.event_id,
                    "date": day,
                    "count": count,
                    "examples": examples,
                },
                entity_ref=f"{rule.key}:{day}",
                guidance_key=rule.key,
                escalate=rule.severity == "high",
            )
        )
    return findings


_SERVICE_PATH_RE = re.compile(r"Service File Name:\s*(.+)", re.IGNORECASE)


def service_path_from_message(message: str) -> str | None:
    """Pull the binary path out of a 7045/4697 message."""
    match = _SERVICE_PATH_RE.search(message or "")
    if not match:
        return None
    raw = match.group(1).strip()
    if raw.startswith('"'):
        end = raw.find('"', 1)
        return raw[1:end] if end > 1 else raw.strip('"')
    parts = raw.split()
    return parts[0] if parts else None


def refine_service_findings(ctx: Any, findings: list[RawFinding]) -> list[RawFinding]:
    """Drop service-install noise to Info when every binary is signed and system-owned.

    Windows updates and driver installs generate 7045 constantly. A service whose
    binary is signed and lives outside a user-writable folder is not a threat; one
    that lives in AppData or Temp still is.
    """
    from ..core.signatures import resolve as resolve_signatures
    from .persistence.rules import is_user_writable

    refined: list[RawFinding] = []
    for finding in findings:
        rule_key = str(finding.evidence.get("rule") or "")
        if rule_key not in {"service_installed", "service_installed_security"}:
            refined.append(finding)
            continue

        examples = finding.evidence.get("examples") or []
        paths = [path for path in (service_path_from_message(str(item)) for item in examples) if path]
        if not paths:
            refined.append(finding)
            continue

        signatures = resolve_signatures(ctx.conn, paths, ctx.run_powershell)
        suspicious = [
            path
            for path in paths
            if is_user_writable(path) or getattr(signatures.get(path), "status", None) != "valid"
        ]
        if suspicious:
            refined.append(finding)
            continue

        finding.severity = "info"
        finding.allow_downgrade = True
        finding.title = finding.title + " (signed, system path)"
        finding.description = (
            "Service binaries are signed and live outside user-writable folders, "
            "so this is almost certainly a normal software or Windows update."
        )
        finding.evidence["service_paths"] = paths[:5]
        finding.evidence["refined"] = "signed"
        refined.append(finding)
    return refined


def run(ctx: CollectorContext, params: dict[str, Any] | None = None) -> CollectorResult:
    """Job handler: query the configured channels and turn events into findings."""
    result = CollectorResult()
    script = _SCRIPT.replace("__DAYS__", str(WINDOW_DAYS))
    raw = ctx.run_powershell(script, timeout=180) if ctx.run_powershell else None
    if not raw or not raw.strip():
        result.unavailable.append("Event logs (Get-WinEvent unavailable)")
        return result

    try:
        payload = json.loads(raw.strip())
    except ValueError:
        result.unavailable.append("Event logs (unparseable PowerShell output)")
        return result
    if not isinstance(payload, dict):
        result.unavailable.append("Event logs (unexpected PowerShell output)")
        return result

    events = payload.get("events") or []
    if isinstance(events, dict):
        events = [events]
    security_readable = bool(payload.get("security_readable"))

    # Sysmon is optional. Record whether it is present so the UI can say so.
    sysmon = payload.get("sysmon") or {}
    sysmon_present = bool(sysmon.get("present"))
    _store_meta(ctx.conn, "sysmon_present", "1" if sysmon_present else "0")
    if sysmon_present:
        _store_meta(ctx.conn, "sysmon_records", str(sysmon.get("record_count") or 0))
        _store_meta(ctx.conn, "sysmon_readable", "1" if sysmon.get("readable") else "0")
        _store_meta(ctx.conn, "sysmon_checked_at", utcnow())
        event_ids = sysmon.get("event_ids") or []
        if isinstance(event_ids, list):
            _store_meta(
                ctx.conn,
                "sysmon_event_ids",
                ",".join(str(int(item)) for item in event_ids if str(item).isdigit()),
            )
        ctx.note(
            f"sysmon present ({sysmon.get('record_count') or 0} events; ids {event_ids})"
        )
    else:
        ctx.note("sysmon not installed - only native Windows events were checked")

    findings = build_findings(events)
    findings = refine_service_findings(ctx, findings)
    findings.extend(command_line_findings(events))
    if sysmon_present:
        findings.extend(sysmon_findings(events))

    result.findings.extend(findings)
    result.items = len(events)

    if not security_readable and not ctx.is_elevated:
        result.unavailable.append(
            "Security event log (needs administrator rights - run an elevated audit)"
        )
    if not events:
        result.notes.append(f"no matching events in the last {WINDOW_DAYS} days")
    else:
        result.notes.append(f"{len(events)} matching event(s), {len(findings)} finding(s)")
    if security_readable and not any(
        str(event.get("id")) == str(PROCESS_CREATION_EVENT) for event in events if isinstance(event, dict)
    ):
        result.notes.append(
            "no process-creation (4688) events: command-line auditing is probably off "
            "(the CIS page checks the policy)"
        )

    ctx.note(f"event log hunting complete: {len(events)} events")
    return result


def stats(conn: Any) -> dict[str, int]:
    return {
        "rules": len(RULES),
        "window_days": WINDOW_DAYS,
    }


def _store_meta(conn: Any, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO app_meta (key, value) VALUES (?, ?)"
        " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value),
    )


def sysmon_info(conn: Any) -> dict[str, Any]:
    """Whether Sysmon was present at the last event-log run, and how big its log is."""
    rows = {
        row["key"]: row["value"]
        for row in conn.execute("SELECT key, value FROM app_meta WHERE key LIKE 'sysmon_%'")
    }
    try:
        records = int(rows.get("sysmon_records") or 0)
    except (TypeError, ValueError):
        records = 0
    event_ids = []
    for item in str(rows.get("sysmon_event_ids") or "").split(","):
        item = item.strip()
        if item.isdigit():
            event_ids.append(int(item))
    return {
        "present": rows.get("sysmon_present") == "1",
        "known": "sysmon_present" in rows,
        "readable": rows.get("sysmon_readable") == "1",
        "records": records,
        "event_ids": event_ids,
        "checked_at": rows.get("sysmon_checked_at"),
    }
