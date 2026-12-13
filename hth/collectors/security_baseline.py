"""Boot, driver and network attack-surface checks.

Everything here is read-only and answers one question: "has something made this
machine easier to compromise?" That covers boot integrity switches, unsigned
kernel drivers, firewall state, and protocols nobody needs at home (SMBv1,
LLMNR, WinRM, RDP).
"""

from __future__ import annotations

import json
from typing import Any

from ..core.findings import make_dedupe_key, resolve_clean_check, utcnow
from ..core.hashing import file_sha256
from ..core.models import CollectorContext, CollectorResult, RawFinding
from ..core.signatures import resolve as resolve_signatures
from ..core.winapi import registry
from ..intel import loldrivers
from .common import drift_finding, state_finding, upsert_state
from .persistence.commandline import expand

MODULE = "security_baseline"

_FIREWALL_SCRIPT = """
$out = @()
try {
    Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
        $out += [pscustomobject]@{ name = [string]$_.Name; enabled = [bool]$_.Enabled }
    }
} catch { }
ConvertTo-Json -InputObject $out -Compress -Depth 3
"""

_DRIVER_SCRIPT = """
$out = @()
try {
    Get-CimInstance -ClassName Win32_SystemDriver -ErrorAction Stop |
        Where-Object { $_.State -eq 'Running' } |
        ForEach-Object {
            $out += [pscustomobject]@{
                name    = [string]$_.Name
                display = [string]$_.DisplayName
                path    = [string]$_.PathName
                start   = [string]$_.StartMode
            }
        }
} catch { }
ConvertTo-Json -InputObject $out -Compress -Depth 3
"""

_SMB_SCRIPT = """
try { [bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol | ConvertTo-Json }
catch { }
"""

_WINRM_SCRIPT = """
try { [string](Get-Service -Name WinRM -ErrorAction Stop).Status | ConvertTo-Json } catch { }
"""

_FILE_ASSOCIATIONS = (
    ("exefile", r"exefile\shell\open\command"),
    ("htafile", r"htafile\shell\open\command"),
    ("htmlfile", r"htmlfile\shell\open\command"),
    ("JSFile", r"JSFile\shell\open\command"),
    ("batfile", r"batfile\shell\open\command"),
)


def _read_file_associations() -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []
    for label, key in _FILE_ASSOCIATIONS:
        value = registry.read_value("HKCR", key, "")
        if value is None or not isinstance(value.value, str) or not value.value.strip():
            continue
        entries.append(
            {"label": label, "key_path": key, "command": value.value.strip()}
        )
    return entries


def _is_user_writable(command: str) -> bool:
    lowered = command.lower()
    return any(
        marker in lowered
        for marker in ("\\appdata\\", "\\temp\\", "\\users\\", "\\programdata\\")
    )


def sync_file_associations(
    conn: Any, entries: list[dict[str, str]], *, now: str | None = None
) -> list[RawFinding]:
    """Baseline file-association commands and report later changes."""
    timestamp = now or utcnow()
    existing = {
        str(row["label"]): row
        for row in conn.execute("SELECT * FROM file_associations")
    }
    findings: list[RawFinding] = []
    seen: set[str] = set()

    for entry in entries:
        label = entry["label"]
        command = entry["command"]
        seen.add(label)
        previous = existing.get(label)
        if previous is None:
            conn.execute(
                "INSERT INTO file_associations (label, key_path, command, first_seen,"
                " last_seen, present) VALUES (?, ?, ?, ?, ?, 1)",
                (label, entry["key_path"], command, timestamp, timestamp),
            )
            continue
        if str(previous["command"]) != command:
            writable = _is_user_writable(command)
            severity = "medium" if writable else "low"
            findings.append(
                RawFinding(
                    module=MODULE,
                    title=(
                        f"File association changed to a user-writable command: {label}"
                        if writable
                        else f"File association changed: {label}"
                    ),
                    description=(
                        f"The command for {label} changed from "
                        f"{previous['command']!r} to {command!r}. "
                        + (
                            "The new command runs from a folder a normal user can replace."
                            if writable
                            else "This can be a legitimate change; verify it."
                        )
                    ),
                    severity=severity,  # type: ignore[arg-type]
                    dedupe_key=make_dedupe_key(
                        MODULE, f"assoc:{label}:{previous['command']}->{command}", "changed"
                    ),
                    evidence={
                        "association": label,
                        "key_path": entry["key_path"],
                        "previous": previous["command"],
                        "current": command,
                        "user_writable": writable,
                    },
                    entity_ref=f"assoc:{label}",
                    guidance_key="file_association",
                )
            )
        conn.execute(
            "UPDATE file_associations SET key_path = ?, command = ?, last_seen = ?,"
            " present = 1 WHERE label = ?",
            (entry["key_path"], command, timestamp, label),
        )

    for label, row in existing.items():
        if label in seen or not row["present"]:
            continue
        conn.execute(
            "UPDATE file_associations SET present = 0, last_seen = ? WHERE label = ?",
            (timestamp, label),
        )
        findings.append(
            RawFinding(
                module=MODULE,
                title=f"File association removed: {label}",
                description=(
                    f"The registry command for {label} is no longer present. This can be normal "
                    "cleanup or part of a hijack being reverted."
                ),
                severity="info",
                dedupe_key=make_dedupe_key(MODULE, f"assoc:{label}", "removed"),
                evidence={"association": label, "previous": row["command"]},
                entity_ref=f"assoc:{label}",
                guidance_key="file_association",
            )
        )
    return findings


def _eval_file_associations(ctx: CollectorContext, findings: list[RawFinding]) -> None:
    entries = _read_file_associations()
    if not entries:
        upsert_state(ctx.conn, "file_associations", MODULE, "unavailable", {})
        return
    findings.extend(sync_file_associations(ctx.conn, entries))
    risky = [entry for entry in entries if _is_user_writable(entry["command"])]
    upsert_state(
        ctx.conn,
        "file_associations",
        MODULE,
        "fail" if risky else "ok",
        {"associations": entries, "user_writable": risky},
    )


def _dword(hive: str, path: str, name: str) -> int | None:
    value = registry.read_value(hive, path, name)
    if value is None:
        return None
    try:
        return int(value.value)
    except (TypeError, ValueError):
        return None


def _record_check(
    ctx: CollectorContext,
    findings: list[RawFinding],
    *,
    check: str,
    title: str,
    description: str,
    ok: bool | None,
    severity: str,
    detail: dict[str, Any],
    escalate: bool = False,
) -> None:
    if ok is None:
        upsert_state(ctx.conn, check, MODULE, "unavailable", detail)
        return
    status = "ok" if ok else ("fail" if severity in {"high", "medium"} else "warn")
    previous = upsert_state(ctx.conn, check, MODULE, status, detail)
    if not ok:
        findings.append(state_finding(check, MODULE, title, description, severity, detail, escalate=escalate))
    else:
        resolve_clean_check(ctx.conn, MODULE, check)
    drift = drift_finding(check, MODULE, previous, status, detail)
    if drift is not None:
        findings.append(drift)


def _eval_bcdedit(ctx: CollectorContext, findings: list[RawFinding]) -> None:
    output = ctx.run_command(["bcdedit", "/enum"], timeout=30)
    if not output:
        upsert_state(
            ctx.conn,
            "boot_testsigning",
            MODULE,
            "unavailable",
            {"note": "bcdedit requires administrator rights"},
        )
        upsert_state(ctx.conn, "boot_integrity_checks", MODULE, "unavailable", {})
        return

    lowered = {line.strip().lower() for line in output.splitlines()}
    testsigning = any(line.startswith("testsigning") and line.endswith("yes") for line in lowered)
    nointegrity = any(
        line.startswith("nointegritychecks") and line.endswith("yes") for line in lowered
    )

    _record_check(
        ctx,
        findings,
        check="boot_testsigning",
        title="Windows is running in test-signing mode",
        description=(
            "Test signing allows unsigned kernel drivers to load. It is a legitimate developer "
            "setting, but it also removes a major security boundary."
        ),
        ok=not testsigning,
        severity="medium",
        detail={"testsigning": testsigning},
    )
    _record_check(
        ctx,
        findings,
        check="boot_integrity_checks",
        title="Kernel integrity checks are disabled",
        description="bcdedit reports nointegritychecks=Yes, which allows unverified driver code.",
        ok=not nointegrity,
        severity="high",
        detail={"nointegritychecks": nointegrity},
        escalate=True,
    )


def _eval_drivers(ctx: CollectorContext, findings: list[RawFinding]) -> dict[str, str] | None:
    raw = ctx.run_powershell(_DRIVER_SCRIPT, timeout=120)
    if not raw or not raw.strip():
        upsert_state(ctx.conn, "unsigned_driver", MODULE, "unavailable", {})
        return None
    try:
        parsed = json.loads(raw.strip())
    except ValueError:
        upsert_state(ctx.conn, "unsigned_driver", MODULE, "unavailable", {})
        return None
    if isinstance(parsed, dict):
        parsed = [parsed]

    paths: list[str] = []
    resolved: dict[str, str] = {}
    for item in parsed:
        if not isinstance(item, dict):
            continue
        raw_path = str(item.get("path") or "")
        if not raw_path:
            continue
        path = expand(raw_path)
        resolved[str(item.get("name") or path)] = path
        paths.append(path)

    signatures = resolve_signatures(ctx.conn, paths, ctx.run_powershell)
    unsigned = [
        (name, path)
        for name, path in resolved.items()
        if (info := signatures.get(path)) is not None
        and info.status in {"unsigned", "invalid"}
    ]

    status = "ok" if not unsigned else "fail"
    upsert_state(
        ctx.conn,
        "unsigned_driver",
        MODULE,
        status,
        {"drivers": [name for name, _ in unsigned[:50]], "count": len(unsigned)},
    )
    for name, path in unsigned[:25]:
        findings.append(
            state_finding(
                "unsigned_driver",
                MODULE,
                f"Running driver without a valid signature: {name}",
                "An unsigned or invalid kernel driver is loaded. Only some anti-cheat and hardware tools do this legitimately.",
                "high",
                {"driver": name, "path": path},
                escalate=True,
            )
        )
    if status == "ok":
        known = [info for info in signatures.values() if info.status != "unknown"]
        if signatures and len(known) == len(signatures):
            resolve_clean_check(ctx.conn, MODULE, "unsigned_driver")
    return resolved


def _eval_vulnerable_drivers(
    ctx: CollectorContext, findings: list[RawFinding], drivers: dict[str, str]
) -> bool:
    """Match loaded driver files against the local LOLDrivers hash cache.

    Returns ``False`` when the cache has not been downloaded yet, so the caller
    can add a note instead of claiming a clean result.
    """
    database = loldrivers.load_cache(ctx.paths)
    hashes = database.get("drivers") if isinstance(database.get("drivers"), dict) else {}
    if not hashes:
        upsert_state(
            ctx.conn,
            "vulnerable_driver",
            MODULE,
            "unavailable",
            {"reason": "driver database not downloaded"},
        )
        return False

    matches: list[dict[str, Any]] = []
    seen: set[str] = set()
    missing_hash = False
    for name, path in drivers.items():
        digest = file_sha256(path)
        if not digest:
            missing_hash = True
            continue
        if digest in seen:
            continue
        info = hashes.get(digest)
        if not isinstance(info, dict):
            continue
        seen.add(digest)
        matches.append(
            {
                "driver": name,
                "path": path,
                "sha256": digest,
                "name": info.get("name") or name,
                "category": info.get("category") or "",
                "verified": bool(info.get("verified")),
                "usecase": info.get("usecase") or "",
            }
        )

    status = "ok" if not matches else "fail"
    upsert_state(
        ctx.conn,
        "vulnerable_driver",
        MODULE,
        status,
        {
            "count": len(matches),
            "drivers": [item["name"] for item in matches[:25]],
            "database_updated_at": database.get("updated_at"),
        },
    )
    if matches:
        first = matches[0]
        title = (
            f"Known-vulnerable driver is running: {first['name']}"
            if len(matches) == 1
            else f"{len(matches)} known-vulnerable drivers are running"
        )
        findings.append(
            state_finding(
                "vulnerable_driver",
                MODULE,
                title,
                "The loaded driver file matches the LOLDrivers project. A signed vulnerable "
                "driver can be abused to disable protections or escalate privileges. Some "
                "legitimate hardware tools are listed too, so verify the vendor before "
                "removing anything.",
                "medium",
                {
                    "count": len(matches),
                    "drivers": matches[:25],
                    "database_updated_at": database.get("updated_at"),
                },
            )
        )
    else:
        if not missing_hash:
            resolve_clean_check(ctx.conn, MODULE, "vulnerable_driver")
    return True


def _eval_firewall(ctx: CollectorContext, findings: list[RawFinding]) -> None:
    raw = ctx.run_powershell(_FIREWALL_SCRIPT)
    if not raw or not raw.strip():
        upsert_state(ctx.conn, "firewall_profiles", MODULE, "unavailable", {})
        return
    try:
        parsed = json.loads(raw.strip())
    except ValueError:
        upsert_state(ctx.conn, "firewall_profiles", MODULE, "unavailable", {})
        return
    if isinstance(parsed, dict):
        parsed = [parsed]

    disabled = [
        str(item.get("name"))
        for item in parsed
        if isinstance(item, dict) and not item.get("enabled")
    ]
    _record_check(
        ctx,
        findings,
        check="firewall_profiles",
        title=f"Windows Firewall is off for: {', '.join(disabled) or 'unknown'}",
        description="A disabled firewall profile exposes listening services to the local network.",
        ok=not disabled,
        severity="medium",
        detail={"disabled_profiles": disabled},
    )


def _eval_simple_toggles(ctx: CollectorContext, findings: list[RawFinding]) -> None:
    # UAC. EnableLUA is always present on Windows; absent means "not disabled".
    enable_lua = _dword("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA")
    _record_check(
        ctx,
        findings,
        check="uac_enabled",
        title="User Account Control is disabled",
        description="With UAC off, every process the user starts runs with full administrative rights.",
        ok=True if enable_lua is None else enable_lua == 1,
        severity="high",
        detail={"EnableLUA": enable_lua},
        escalate=True,
    )

    # WDigest cleartext credentials. Only a value of 1 is dangerous.
    wdigest = _dword(
        "HKLM", r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential"
    )
    _record_check(
        ctx,
        findings,
        check="wdigest_cleartext",
        title="WDigest is storing credentials in memory",
        description=(
            "UseLogonCredential=1 makes Windows keep plain-text passwords in memory, "
            "where any credential dumper can read them."
        ),
        ok=wdigest != 1,
        severity="high",
        detail={"UseLogonCredential": wdigest},
        escalate=True,
    )

    # LSA protection (informational when absent)
    run_as_ppl = _dword("HKLM", r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL")
    upsert_state(
        ctx.conn,
        "lsa_protection",
        MODULE,
        "ok" if run_as_ppl else "info",
        {"RunAsPPL": run_as_ppl},
    )

    # LLMNR poisoning surface. Windows leaves LLMNR enabled by default, so an
    # absent policy value means "enabled" and is worth a low-severity flag.
    llmnr = _dword(
        "HKLM", r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast"
    )
    _record_check(
        ctx,
        findings,
        check="llmnr_disabled",
        title="LLMNR is enabled",
        description=(
            "LLMNR lets any machine on the LAN answer name lookups, which is the basis of "
            "responder-style credential theft on shared networks."
        ),
        ok=llmnr == 0,
        severity="low",
        detail={"EnableMulticast": llmnr},
    )

    # RDP exposure
    deny = _dword("HKLM", r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections")
    _record_check(
        ctx,
        findings,
        check="rdp_disabled",
        title="Remote Desktop is enabled",
        description="RDP is reachable from the network. Fine if you use it, worth confirming if you do not.",
        ok=None if deny is None else deny == 1,
        severity="low",
        detail={"fDenyTSConnections": deny},
    )

    # SMBv1
    raw = ctx.run_powershell(_SMB_SCRIPT)
    smb1: bool | None = None
    if raw and raw.strip():
        try:
            smb1 = bool(json.loads(raw.strip()))
        except ValueError:
            smb1 = None
    _record_check(
        ctx,
        findings,
        check="smbv1_disabled",
        title="SMB version 1 is enabled",
        description="SMBv1 is the protocol exploited by WannaCry/EternalBlue and is not needed on Windows 11.",
        ok=None if smb1 is None else not smb1,
        severity="medium",
        detail={"EnableSMB1Protocol": smb1},
    )

    # WinRM
    raw = ctx.run_powershell(_WINRM_SCRIPT)
    winrm: str | None = None
    if raw and raw.strip():
        try:
            winrm = str(json.loads(raw.strip()))
        except ValueError:
            winrm = None
    _record_check(
        ctx,
        findings,
        check="winrm_stopped",
        title="Windows Remote Management service is running",
        description="WinRM allows remote command execution. It is rarely needed on a home PC.",
        ok=None if winrm is None else winrm.lower() != "running",
        severity="low",
        detail={"status": winrm},
    )

    # AutoRun is recorded for context but never flagged: Windows 11 already
    # disables AutoRun through several policies and a finding here would be noise.
    autorun = _dword(
        "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun"
    )
    upsert_state(ctx.conn, "autorun_policy", MODULE, "info", {"NoDriveTypeAutoRun": autorun})


def run(ctx: CollectorContext, params: dict[str, Any] | None = None) -> CollectorResult:
    """Job handler: boot, driver and network attack-surface posture."""
    result = CollectorResult()
    findings: list[RawFinding] = []

    ctx.advance(1, 6, "Checking boot configuration")
    _eval_bcdedit(ctx, findings)

    ctx.advance(2, 6, "Checking kernel drivers")
    drivers = _eval_drivers(ctx, findings)

    ctx.advance(3, 6, "Checking drivers against LOLDrivers")
    if drivers is not None:
        if not _eval_vulnerable_drivers(ctx, findings, drivers):
            result.notes.append(
                "The known-vulnerable driver database is not downloaded; "
                "press 'Update driver DB' on the Threat scan page."
            )

    ctx.advance(4, 6, "Checking firewall profiles")
    _eval_firewall(ctx, findings)

    ctx.advance(5, 6, "Checking protocol exposure")
    _eval_simple_toggles(ctx, findings)

    ctx.advance(6, 6, "Checking file associations")
    _eval_file_associations(ctx, findings)

    result.findings.extend(findings)
    result.items = len(findings)
    if not ctx.is_elevated:
        result.notes.append(
            "Some boot/driver checks need administrator rights and were skipped or partial."
        )
    return result
