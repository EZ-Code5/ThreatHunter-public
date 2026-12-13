"""CIS Windows 11 Level 1 aligned assessment with a score and a grade.

**Scope note.** This is a curated subset of the CIS Microsoft Windows 11 Benchmark
Level 1 - the controls that can be verified by reading local state without a
domain, Intune or an enterprise deployment tool. It is *aligned* with CIS, not a
certified CIS assessment: each control names the closest CIS reference where one
exists, and the page says so.

Every control evaluates to pass / fail / unknown / not applicable. ``unknown``
means the value could not be read (for example an admin-only setting), and it is
excluded from the score rather than counted as a failure.
"""

from __future__ import annotations

import csv
import io
import json
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.findings import utcnow
from ..core.models import CollectorContext, CollectorResult
from ..core.winapi import registry

MODULE = "cis"

PASS = "pass"
FAIL = "fail"
UNKNOWN = "unknown"
NA = "not_applicable"

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

SYSTEM = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
LSA = r"SYSTEM\CurrentControlSet\Control\Lsa"
WINDIGEST = r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
SMB_SERVER = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
SMB_CLIENT = r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters"
DNS_CLIENT = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
NETBT = r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters"
PS_LOGGING = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
EXPLORER_POLICY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"
EXPLORER = r"SOFTWARE\Policies\Microsoft\Windows\Explorer"
SMARTSCREEN = r"SOFTWARE\Policies\Microsoft\Windows\System"
TERMINAL_SERVER = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
RDP_TCP = r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
WU_POLICY = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU"
INSTALLER = r"SOFTWARE\Policies\Microsoft\Windows\Installer"
AUDIT_POLICY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
CI_CONFIG = r"SYSTEM\CurrentControlSet\Control\CI\Config"
DEVICE_GUARD = r"SYSTEM\CurrentControlSet\Control\DeviceGuard"

PROBE_SCRIPT = """
$out = @{}
try {
    $profiles = @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
        [pscustomobject]@{ name = [string]$_.Name; enabled = [bool]$_.Enabled;
                           inbound = [string]$_.DefaultInboundAction }
    })
    $out['firewall'] = $profiles
} catch { }
try {
    $pref = Get-MpPreference -ErrorAction Stop
    $status = Get-MpComputerStatus -ErrorAction Stop
    $out['defender'] = [pscustomobject]@{
        realtime  = [bool]$status.RealTimeProtectionEnabled
        behaviour = [bool]$status.BehaviorMonitorEnabled
        ioav      = [bool]$status.IoavProtectionEnabled
        tamper    = [bool]$status.IsTamperProtected
        pua       = [string]$pref.PUAProtection
        cloud     = [string]$pref.MAPSReporting
        asr       = @($pref.AttackSurfaceReductionRules_Actions)
    }
} catch { }
try { $out['smb1'] = [bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch { }
try { $out['smb_signing'] = [bool](Get-SmbServerConfiguration -ErrorAction Stop).RequireSecuritySignature } catch { }
try { $out['secureboot'] = [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { }
try {
    $volume = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
    $out['bitlocker'] = [string]$volume.ProtectionStatus
} catch { }
try { $out['winrm_start'] = [string](Get-Service WinRM -ErrorAction Stop).StartType } catch { }
$out | ConvertTo-Json -Compress -Depth 5
"""


@dataclass(slots=True)
class Probe:
    """Everything the controls read, gathered once."""

    reg: Callable[[str, str, str], Any] = lambda hive, path, name: None
    data: dict[str, Any] = None  # type: ignore[assignment]
    audit: dict[str, tuple[bool, bool]] = None  # type: ignore[assignment]
    accounts: dict[str, Any] = None  # type: ignore[assignment]
    browsers: dict[str, bool] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.data = self.data or {}
        self.audit = self.audit or {}
        self.accounts = self.accounts or {}
        self.browsers = self.browsers or {}


@dataclass(frozen=True, slots=True)
class Control:
    id: str
    section: str
    title: str
    cis_ref: str
    severity: str
    expected: str
    why: str
    how: tuple[str, ...]
    evaluate: Callable[[Probe], tuple[str, str]]


def _status(ok: bool) -> str:
    return PASS if ok else FAIL


def _reg_control(
    control_id: str,
    title: str,
    cis_ref: str,
    severity: str,
    path: str,
    name: str,
    predicate: Callable[[Any], bool],
    expected: str,
    why: str,
    how: tuple[str, ...],
    *,
    when_missing: str = FAIL,
) -> Control:
    """Registry-backed control.

    ``when_missing`` decides what an absent policy value means. For most CIS
    controls the absence of the policy *is* the finding (Windows falls back to a
    looser default), but a few settings are secure by default when unset.
    """
    section = TEMPLATES_SECTION if control_id.startswith("at.") else LOCAL_SECTION

    def evaluate(probe: Probe) -> tuple[str, str]:
        value = probe.reg("HKLM", path, name)
        if value is None:
            if when_missing == PASS:
                return PASS, "not configured (secure default)"
            if when_missing == UNKNOWN:
                return UNKNOWN, "not configured"
            return FAIL, "not configured (default applies)"
        return _status(predicate(value)), f"{value!r}"

    return Control(control_id, section, title, cis_ref, severity, expected, why, how, evaluate)


def _dword(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


# --------------------------------------------------------------------------
# The catalogue
# --------------------------------------------------------------------------

ACCOUNTS_SECTION = "1. Account policies"
LOCAL_SECTION = "2. Local policies and security options"
TEMPLATES_SECTION = "3. Administrative templates"
DEFENDER_SECTION = "4. Microsoft Defender"
NETWORK_SECTION = "5. Network and remote access"
BROWSERS_SECTION = "7. Browsers"

EDGE_POLICY = r"SOFTWARE\Policies\Microsoft\Edge"
CHROME_POLICY = r"SOFTWARE\Policies\Google\Chrome"
REMOTE_ASSIST = r"SYSTEM\CurrentControlSet\Control\Remote Assistance"
MSV1_0 = r"SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0"


def _account_control(
    control_id: str,
    title: str,
    cis_ref: str,
    severity: str,
    key: str,
    predicate: Callable[[int], bool],
    expected: str,
    why: str,
    how: tuple[str, ...],
) -> Control:
    def evaluate(probe: Probe) -> tuple[str, str]:
        value = probe.accounts.get(key)
        if value is None:
            return UNKNOWN, "could not read local policy"
        if value == -1:  # "Never"/unlimited as reported by `net accounts`
            return _status(predicate(-1)), "Never"
        return _status(predicate(int(value))), str(value)

    return Control(control_id, ACCOUNTS_SECTION, title, cis_ref, severity, expected, why, how, evaluate)


def _audit_control(
    control_id: str,
    title: str,
    cis_ref: str,
    subcategory: str,
) -> Control:
    def evaluate(probe: Probe) -> tuple[str, str]:
        entry = probe.audit.get(subcategory.lower())
        if entry is None:
            return UNKNOWN, "subcategory not readable"
        success, failure = entry
        if not success and not failure:
            return FAIL, "not audited"
        return PASS, f"success={'yes' if success else 'no'} failure={'yes' if failure else 'no'}"

    return Control(
        control_id,
        "6. Audit policy",
        title,
        cis_ref,
        "medium",
        f"{subcategory}: success and/or failure auditing enabled",
        "Without an audit policy the relevant events are simply never written, so nothing can be "
        "detected after the fact.",
        (
            "Open an elevated command prompt.",
            f"Run: auditpol /set /subcategory:\"{subcategory}\" /success:enable /failure:enable",
        ),
        evaluate,
    )


def _browser_control(
    browser: str,
    control_id: str,
    title: str,
    cis_ref: str,
    path: str,
    name: str,
    predicate: Callable[[Any], bool],
    expected: str,
    why: str,
    how: tuple[str, ...],
) -> Control:
    """Policy-based browser check. Unset policy is unknown, not a failure."""
    label = "Microsoft Edge" if browser == "edge" else "Google Chrome"

    def evaluate(probe: Probe) -> tuple[str, str]:
        if not probe.browsers.get(browser):
            return NA, f"{label} not installed"
        value = probe.reg("HKLM", path, name)
        if value is None:
            return UNKNOWN, "not policy-managed; the default may already be safe"
        return _status(predicate(value)), f"{value!r}"

    return Control(
        control_id,
        BROWSERS_SECTION,
        f"{label}: {title}",
        cis_ref,
        "low",
        expected,
        why,
        how,
        evaluate,
    )


def _defender_value(probe: Probe, key: str) -> Any:
    return (probe.data.get("defender") or {}).get(key)


def _defender_control(
    control_id: str,
    title: str,
    cis_ref: str,
    severity: str,
    key: str,
    predicate: Callable[[Any], bool],
    expected: str,
    why: str,
    how: tuple[str, ...],
) -> Control:
    def evaluate(probe: Probe) -> tuple[str, str]:
        value = _defender_value(probe, key)
        if value is None:
            return UNKNOWN, "Defender status unavailable"
        return _status(predicate(value)), f"{value!r}"

    return Control(control_id, DEFENDER_SECTION, title, cis_ref, severity, expected, why, how, evaluate)


def _firewall_control() -> Control:
    def evaluate(probe: Probe) -> tuple[str, str]:
        profiles = probe.data.get("firewall")
        if not profiles:
            return UNKNOWN, "Get-NetFirewallProfile unavailable"
        disabled = [str(item.get("name")) for item in profiles if not item.get("enabled")]
        if disabled:
            return FAIL, "disabled: " + ", ".join(disabled)
        blocking = all(str(item.get("inbound", "")).lower() in {"block", "notconfigured"} for item in profiles)
        if not blocking:
            return FAIL, "inbound default is allow"
        return PASS, "all profiles enabled, inbound blocked"

    return Control(
        "net.firewall.enabled",
        NETWORK_SECTION,
        "Windows Firewall is enabled on every profile and blocks inbound by default",
        "9.1",
        "high",
        "Domain, Private and Public all enabled with inbound = Block",
        "A disabled or permissive firewall exposes every listening service to the local network.",
        (
            "Windows Security > Firewall & network protection.",
            "Turn the firewall on for Domain, Private and Public.",
            "Advanced settings > Windows Defender Firewall Properties > set inbound connections to Block.",
        ),
        evaluate,
    )


def _smb1_control() -> Control:
    def evaluate(probe: Probe) -> tuple[str, str]:
        value = probe.data.get("smb1")
        if value is None:
            return UNKNOWN, "SMB configuration unavailable"
        return _status(not bool(value)), f"EnableSMB1Protocol={bool(value)}"

    return Control(
        "net.smb1.disabled",
        NETWORK_SECTION,
        "SMB version 1 is disabled",
        "2.3.11.4",
        "high",
        "EnableSMB1Protocol = False",
        "SMBv1 is the protocol exploited by WannaCry and EternalBlue and is not needed on Windows 11.",
        (
            "Turn Windows features on or off > clear 'SMB 1.0/CIFS File Sharing Support'.",
            "Or run: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol",
        ),
        evaluate,
    )


def _smb_signing_control() -> Control:
    def evaluate(probe: Probe) -> tuple[str, str]:
        value = probe.data.get("smb_signing")
        if value is None:
            return UNKNOWN, "SMB configuration unavailable"
        return _status(bool(value)), f"RequireSecuritySignature={bool(value)}"

    return Control(
        "net.smb.signing",
        NETWORK_SECTION,
        "SMB server signing is required",
        "2.3.9.2",
        "medium",
        "RequireSecuritySignature = True",
        "Unsigned SMB sessions can be tampered with in transit (relay attacks).",
        ("Run: Set-SmbServerConfiguration -RequireSecuritySignature $true -Force",),
        evaluate,
    )


def _llmnr_control() -> Control:
    def evaluate(probe: Probe) -> tuple[str, str]:
        value = _dword(probe.reg("HKLM", DNS_CLIENT, "EnableMulticast"))
        if value is None:
            return FAIL, "not configured (LLMNR enabled by default)"
        return _status(value == 0), f"EnableMulticast={value}"

    return Control(
        "net.llmnr.disabled",
        NETWORK_SECTION,
        "Multicast name resolution (LLMNR) is disabled",
        "18.5.4.2",
        "medium",
        "EnableMulticast = 0",
        "LLMNR lets any device on the LAN answer a name lookup, which is how Responder-style "
        "credential theft works on shared networks.",
        (
            "gpedit.msc > Computer Configuration > Administrative Templates > Network > DNS Client.",
            "Enable 'Turn off multicast name resolution'.",
            "Or run the registry command shown in the findings page.",
        ),
        evaluate,
    )


def _netbios_control() -> Control:
    def evaluate(probe: Probe) -> tuple[str, str]:
        value = _dword(probe.reg("HKLM", NETBT, "NodeType"))
        if value is None:
            return FAIL, "NodeType not set (NetBIOS name service active)"
        return _status(value == 2), f"NodeType={value}"

    return Control(
        "net.netbios.disabled",
        NETWORK_SECTION,
        "NetBIOS name resolution is disabled (P-node)",
        "18.5.4.1",
        "low",
        "NodeType = 2",
        "Broadcast NetBIOS lookups can be answered by any device on the LAN, same problem as LLMNR.",
        (
            "Open the properties of your network adapter > Internet Protocol Version 4 > Advanced > WINS.",
            "Choose 'Disable NetBIOS over TCP/IP'.",
        ),
        evaluate,
    )


def _rdp_control() -> Control:
    def evaluate(probe: Probe) -> tuple[str, str]:
        deny = _dword(probe.reg("HKLM", TERMINAL_SERVER, "fDenyTSConnections"))
        if deny is None:
            return UNKNOWN, "Terminal Server policy not readable"
        if deny == 1:
            return PASS, "Remote Desktop disabled"
        nla = _dword(probe.reg("HKLM", RDP_TCP, "UserAuthentication"))
        if nla == 1:
            return PASS, "Remote Desktop enabled with NLA required"
        return FAIL, "Remote Desktop enabled without NLA"

    return Control(
        "net.rdp.nla",
        NETWORK_SECTION,
        "Remote Desktop is disabled, or requires Network Level Authentication",
        "18.10.85",
        "high",
        "fDenyTSConnections = 1, or UserAuthentication = 1 when RDP is on",
        "RDP without NLA is password-guessed constantly from the network.",
        (
            "Settings > System > Remote Desktop: turn it off if unused.",
            "If you need it, enable 'Require computers to use Network Level Authentication'.",
        ),
        evaluate,
    )


def _winrm_control() -> Control:
    def evaluate(probe: Probe) -> tuple[str, str]:
        start = probe.data.get("winrm_start")
        if start is None:
            return UNKNOWN, "WinRM service state unavailable"
        return _status(str(start).lower() == "disabled"), f"StartType={start}"

    return Control(
        "net.winrm.disabled",
        NETWORK_SECTION,
        "Windows Remote Management is disabled",
        "18.10.87",
        "medium",
        "WinRM StartType = Disabled",
        "WinRM gives remote command execution; it is rarely needed on a home PC.",
        (
            "services.msc > 'Windows Remote Management (WS-Management)'.",
            "Set Startup type to Disabled and stop it.",
        ),
        evaluate,
    )


def _secureboot_control() -> Control:
    def evaluate(probe: Probe) -> tuple[str, str]:
        value = probe.data.get("secureboot")
        if value is None:
            return NA, "Secure Boot state not readable (legacy BIOS or needs elevation)"
        return _status(bool(value)), f"SecureBoot={bool(value)}"

    return Control(
        "boot.secureboot",
        LOCAL_SECTION,
        "Secure Boot is enabled",
        "18.4.2",
        "medium",
        "Confirm-SecureBootUEFI = True",
        "Secure Boot stops unsigned boot loaders and rootkits from starting before Windows.",
        ("Check your firmware settings (UEFI) and enable Secure Boot.",),
        evaluate,
    )


def _bitlocker_control() -> Control:
    def evaluate(probe: Probe) -> tuple[str, str]:
        value = probe.data.get("bitlocker")
        if not value:
            return NA, "BitLocker status unavailable (needs elevation or not supported)"
        if str(value).lower() in {"on", "1"}:
            return PASS, f"ProtectionStatus={value}"
        return FAIL, f"ProtectionStatus={value}"

    return Control(
        "disk.bitlocker",
        LOCAL_SECTION,
        "The system drive is encrypted with BitLocker",
        "18.6.1",
        "medium",
        "ProtectionStatus = On",
        "Without encryption, anyone with physical access reads every file by removing the disk.",
        (
            "Settings > Privacy & security > Device encryption, or Control Panel > BitLocker Drive Encryption.",
            "Turn on BitLocker for the system drive and store the recovery key somewhere safe.",
        ),
        evaluate,
    )


def _autorun_control() -> Control:
    """AutoRun policy lives in HKLM *or* the per-user policy hive."""

    def evaluate(probe: Probe) -> tuple[str, str]:
        candidates = [
            _dword(probe.reg("HKLM", EXPLORER_POLICY, "NoDriveTypeAutoRun")),
            _dword(probe.reg("HKCU", EXPLORER_POLICY, "NoDriveTypeAutoRun")),
        ]
        present = [value for value in candidates if value is not None]
        if not present:
            return FAIL, "not configured (AutoRun enabled)"
        return _status(any(value == 0xFF for value in present)), f"NoDriveTypeAutoRun={present}"

    return Control(
        "lpol.autorun",
        LOCAL_SECTION,
        "AutoRun is disabled for all drive types",
        "18.9.12.1",
        "medium",
        "NoDriveTypeAutoRun = 255 in HKLM or HKCU policy",
        "AutoRun on removable media was a classic infection route.",
        (
            "gpedit.msc > Administrative Templates > Windows Components > AutoPlay Policies.",
            "Set 'Disable Autoplay' for all drives, or set NoDriveTypeAutoRun to 255.",
        ),
        evaluate,
    )


def _always_install_control() -> Control:
    def evaluate(probe: Probe) -> tuple[str, str]:
        values = [
            _dword(probe.reg("HKLM", INSTALLER, "AlwaysInstallElevated")),
            _dword(probe.reg("HKCU", INSTALLER, "AlwaysInstallElevated")),
        ]
        if all(value is None for value in values):
            return PASS, "not configured in either hive"
        return _status(all(value == 0 for value in values if value is not None)), str(values)

    return Control(
        "app.installer.elevated",
        LOCAL_SECTION,
        "Windows Installer is not allowed to install with elevated privileges",
        "18.9.49.1",
        "high",
        "AlwaysInstallElevated absent or 0 in HKLM and HKCU",
        "With this enabled, any .msi runs as SYSTEM - a one-step privilege escalation.",
        ("Delete the AlwaysInstallElevated value under both HKLM and HKCU Windows\\Installer policies.",),
        evaluate,
    )


def _uac_consent_control() -> Control:
    def evaluate(probe: Probe) -> tuple[str, str]:
        value = _dword(probe.reg("HKLM", SYSTEM, "ConsentPromptBehaviorAdmin"))
        if value is None:
            return UNKNOWN, "not configured"
        return _status(value in {2, 5}), f"ConsentPromptBehaviorAdmin={value}"

    return Control(
        "uac.consent.prompt",
        LOCAL_SECTION,
        "UAC prompts for consent for administrators",
        "2.3.17.3",
        "medium",
        "ConsentPromptBehaviorAdmin = 2 (or 5, prompt for credentials)",
        "Prompts that never ask make elevation silent.",
        (
            "Control Panel > User Accounts > Change User Account Control settings.",
            "Use the second position or higher.",
        ),
        evaluate,
    )


def _asr_control() -> Control:
    def evaluate(probe: Probe) -> tuple[str, str]:
        rules = _defender_value(probe, "asr")
        if not isinstance(rules, list):
            return UNKNOWN, "ASR rules not readable"
        blocking = sum(1 for value in rules if _dword(value) == 1)
        return _status(blocking > 0), f"{blocking} rule(s) in block mode"

    return Control(
        "defender.asr.block",
        DEFENDER_SECTION,
        "At least one Attack Surface Reduction rule is in block mode",
        "18.10.87.1",
        "medium",
        "one or more ASR rules with action Block (1)",
        "ASR stops whole attack classes (Office spawning PowerShell, script downloads) before "
        "signatures matter.",
        (
            "Windows Security > App & browser control > Exploit protection > Attack surface reduction.",
            "Enable the recommended rules in Block mode.",
        ),
        evaluate,
    )


def _cloud_control() -> Control:
    def evaluate(probe: Probe) -> tuple[str, str]:
        value = _dword(_defender_value(probe, "cloud"))
        if value is None:
            return UNKNOWN, "cloud setting not readable"
        return _status(value > 0), f"MAPSReporting={value}"

    return Control(
        "defender.cloud",
        DEFENDER_SECTION,
        "Cloud-delivered protection is enabled",
        "18.10.87.13",
        "medium",
        "MAPSReporting = 2 (advanced)",
        "Cloud protection substantially improves detection of new malware.",
        ("Windows Security > Virus & threat protection > Manage settings > cloud-delivered protection.",),
        evaluate,
    )


def _build_controls() -> list[Control]:
    controls: list[Control] = [
        # ---- Account policies -------------------------------------------------
        _account_control(
            "acct.password.length", "Minimum password length is 14 or more", "1.1.3", "medium",
            "min_length", lambda value: value >= 14, ">= 14 characters",
            "Short passwords are guessed or cracked quickly.", ("Run: net accounts /minpwlen:14",),
        ),
        _account_control(
            "acct.password.history", "Password history remembers 24 passwords", "1.1.1", "low",
            "history", lambda value: value >= 24, ">= 24",
            "History stops you rotating between two favourite passwords.",
            ("Run: net accounts /uniquepw:24",),
        ),
        _account_control(
            "acct.password.max_age", "Maximum password age is 365 days or less", "1.1.2", "low",
            "max_age", lambda value: value == -1 or value <= 365, "<= 365 days",
            "Passwords that never change stay exposed after a breach.",
            ("Run: net accounts /maxpwage:365",),
        ),
        _account_control(
            "acct.lockout.threshold", "Account lockout threshold is 10 or fewer attempts", "1.2.2", "medium",
            "lockout_threshold", lambda value: value != -1 and value <= 10,
            "1-10 (not Never)",
            "An unlimited retry count is an unlimited password-guessing budget.",
            ("Run: net accounts /lockoutthreshold:10",),
        ),
        _account_control(
            "acct.lockout.duration", "Lockout duration is 15 minutes or more", "1.2.1", "low",
            "lockout_duration", lambda value: value >= 15, ">= 15 minutes",
            "A short lockout lets an attacker restart guessing almost immediately.",
            ("Run: net accounts /lockoutduration:15",),
        ),
        _account_control(
            "acct.lockout.window", "Lockout observation window is 15 minutes or more", "1.2.3", "low",
            "lockout_window", lambda value: value >= 15, ">= 15 minutes",
            "The window must be at least as long as the duration, or the counter resets too early.",
            ("Run: net accounts /lockoutwindow:15",),
        ),
        # ---- Local policies ---------------------------------------------------
        _reg_control(
            "lpol.lm_hash", "LAN Manager hash storage is disabled", "2.3.11.1", "high", LSA, "NoLMHash",
            lambda value: _dword(value) == 1, "NoLMHash = 1",
            "LM hashes are trivially cracked and are stored for compatibility only.",
            ("Run: reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v NoLMHash /t REG_DWORD /d 1 /f",),
        ),
        _reg_control(
            "lpol.lanman.level", "LAN Manager authentication level is 5 (NTLMv2 only, refuse LM/NTLM)", "2.3.11.5", "high",
            LSA, "LmCompatibilityLevel", lambda value: _dword(value) == 5, "LmCompatibilityLevel = 5",
            "Allowing LM or NTLMv1 lets weak challenge-response hashes be cracked.",
            ("Run: reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v LmCompatibilityLevel /t REG_DWORD /d 5 /f",),
        ),
        _reg_control(
            "lpol.anon_sam", "Anonymous enumeration of SAM accounts is disabled", "2.3.10.2", "medium",
            LSA, "RestrictAnonymousSAM", lambda value: _dword(value) == 1, "RestrictAnonymousSAM = 1",
            "Anonymous users should not be able to list your accounts.",
            ("Run: reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v RestrictAnonymousSAM /t REG_DWORD /d 1 /f",),
        ),
        _reg_control(
            "lpol.anon_shares", "Anonymous enumeration of shares is disabled", "2.3.10.1", "medium",
            LSA, "RestrictAnonymous", lambda value: _dword(value) == 1, "RestrictAnonymous = 1",
            "Anonymous share enumeration gives an attacker a map of your machine.",
            ("Run: reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v RestrictAnonymous /t REG_DWORD /d 1 /f",),
        ),
        _reg_control(
            "lpol.blank_passwords", "Blank passwords are only allowed for console logon", "2.3.1.1", "high",
            LSA, "LimitBlankPasswordUse", lambda value: _dword(value) == 1, "LimitBlankPasswordUse = 1",
            "A blank password account is no password at all over the network.",
            ("Run: reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v LimitBlankPasswordUse /t REG_DWORD /d 1 /f",),
        ),
        _reg_control(
            "lpol.wdigest", "WDigest does not cache credentials in memory", "18.3.1", "high",
            WINDIGEST, "UseLogonCredential", lambda value: _dword(value) in {0}, "UseLogonCredential = 0 or absent",
            "Cleartext passwords in memory are exactly what credential dumpers look for.",
            ("Run: reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest /v UseLogonCredential /t REG_DWORD /d 0 /f",),
            when_missing=PASS,
        ),
        _reg_control(
            "lpol.lsa_ppl", "LSA protection (RunAsPPL) is enabled", "18.3.4", "low",
            LSA, "RunAsPPL", lambda value: _dword(value) in {1, 2}, "RunAsPPL = 1 (or 2 with UEFI lock)",
            "LSA protection blocks non-protected processes from reading LSASS.",
            ("Run: reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v RunAsPPL /t REG_DWORD /d 1 /f, then reboot",),
        ),
        _reg_control(
            "lpol.uac_enabled", "User Account Control is enabled", "2.3.17.1", "high",
            SYSTEM, "EnableLUA", lambda value: _dword(value) == 1, "EnableLUA = 1",
            "With UAC off every program runs as administrator without a prompt.",
            ("Control Panel > User Accounts > Change User Account Control settings.",),
        ),
        _uac_consent_control(),
        _reg_control(
            "lpol.uac_secure_desktop", "UAC prompts appear on the secure desktop", "2.3.17.2", "medium",
            SYSTEM, "PromptOnSecureDesktop", lambda value: _dword(value) == 1, "PromptOnSecureDesktop = 1",
            "Without the secure desktop, software already running can dismiss its own prompt.",
            ("secpol.msc > Local Policies > Security Options > 'Switch to the secure desktop when prompting'.",),
        ),
        _reg_control(
            "lpol.last_user", "The last signed-in user name is not displayed", "2.3.7.1", "low",
            SYSTEM, "DontDisplayLastUserName", lambda value: _dword(value) == 1, "DontDisplayLastUserName = 1",
            "Showing the account name halves the work for someone at the keyboard.",
            ("secpol.msc > Security Options > 'Interactive logon: Do not display last user name'.",),
        ),
        _reg_control(
            "lpol.smb_signing_client", "SMB client signing is required", "2.3.9.1", "medium",
            SMB_CLIENT, "RequireSecuritySignature", lambda value: _dword(value) == 1, "RequireSecuritySignature = 1",
            "Unsigned SMB traffic can be relayed or tampered with.",
            ("Run: Set-SmbClientConfiguration -RequireSecuritySignature $true -Force",),
        ),
        _autorun_control(),
        _always_install_control(),
        _reg_control(
            "lpol.ci_blocklist", "The vulnerable driver blocklist is enabled", "18.8.1.1", "medium",
            CI_CONFIG, "VulnerableDriverBlocklistEnable", lambda value: _dword(value) == 1, "VulnerableDriverBlocklistEnable = 1",
            "Attackers load known-vulnerable signed drivers to disable protections.",
            ("Windows Security > Device security > Core isolation details.",),
        ),
        _reg_control(
            "lpol.vbs", "Virtualisation-based security is enabled", "18.8.2.1", "low",
            DEVICE_GUARD, "EnableVirtualizationBasedSecurity", lambda value: _dword(value) == 1, "EnableVirtualizationBasedSecurity = 1",
            "VBS and HVCI make it much harder to tamper with the kernel.",
            ("Windows Security > Device security > Core isolation > Memory integrity.",),
        ),
        _reg_control(
            "lpol.remote_assist", "Remote Assistance is disabled", "2.3.5.1", "medium",
            REMOTE_ASSIST, "fAllowToGetHelp", lambda value: _dword(value) in {0}, "fAllowToGetHelp = 0",
            "Remote Assistance lets another person take control of the desktop; it is not needed on a home PC.",
            ("Settings > System > Remote Desktop > Remote Assistance > turn it off.",),
        ),
        _reg_control(
            "lpol.inactivity", "Interactive logon locks after 15 minutes or less", "2.3.7.3", "low",
            SYSTEM, "InactivityTimeoutSecs", lambda value: 0 < (_dword(value) or 0) <= 900,
            "InactivityTimeoutSecs = 1-900",
            "An unlocked desktop is the easiest way into an unattended machine.",
            ("secpol.msc > Security Options > Interactive logon: Machine inactivity limit = 900.",),
        ),
        _reg_control(
            "lpol.ntlm.client", "NTLM session security requires 128-bit encryption and NTLMv2 (client)", "2.3.11.8", "medium",
            MSV1_0, "NTLMMinClientSec", lambda value: _dword(value) == 537395200, "NTLMMinClientSec = 0x20080000",
            "Weak NTLM session security can be relayed or cracked.",
            ("secpol.msc > Security Options > Network security: Minimum session security for NTLM SSP based (including RPC) clients.",),
        ),
        _reg_control(
            "lpol.ntlm.server", "NTLM session security requires 128-bit encryption and NTLMv2 (server)", "2.3.11.9", "medium",
            MSV1_0, "NTLMMinServerSec", lambda value: _dword(value) == 537395200, "NTLMMinServerSec = 0x20080000",
            "The server side needs the same minimum or a client can negotiate down.",
            ("secpol.msc > Security Options > Network security: Minimum session security for NTLM SSP based (including RPC) servers.",),
        ),
        # ---- Administrative templates ----------------------------------------
        _reg_control(
            "at.smartscreen", "SmartScreen is enabled", "18.9.64.1", "medium",
            SMARTSCREEN, "EnableSmartScreen", lambda value: _dword(value) == 1, "EnableSmartScreen = 1",
            "SmartScreen blocks known-bad downloads and apps before they run.",
            ("Windows Security > App & browser control > Reputation-based protection.",),
        ),
        _reg_control(
            "at.ps_scriptblock", "PowerShell script block logging is enabled", "18.10.85.1", "medium",
            PS_LOGGING, "EnableScriptBlockLogging", lambda value: _dword(value) == 1, "EnableScriptBlockLogging = 1",
            "Without it, obfuscated PowerShell leaves no useful trace.",
            ("gpedit.msc > Administrative Templates > Windows Components > Windows PowerShell > Turn on PowerShell Script Block Logging.",),
        ),
        _reg_control(
            "at.proc_cmdline", "Command lines are included in process creation events", "18.10.85.2", "medium",
            AUDIT_POLICY, "ProcessCreationIncludeCmdLine_Enabled", lambda value: _dword(value) == 1,
            "ProcessCreationIncludeCmdLine_Enabled = 1",
            "Event 4688 without the command line tells you a process started but not what it did.",
            ("gpedit.msc > Administrative Templates > System > Audit Process Creation > Include command line.",),
        ),
        _reg_control(
            "at.wu_auto", "Automatic updates are not disabled by policy", "18.10.89.1", "medium",
            WU_POLICY, "NoAutoUpdate", lambda value: _dword(value) in {0}, "NoAutoUpdate = 0 or absent",
            "A disabled update policy means security fixes stop arriving.",
            ("Settings > Windows Update > Advanced options > keep updates on.",),
            when_missing=PASS,
        ),
        _reg_control(
            "at.autoplay_non_volume", "AutoPlay is disabled for non-volume devices", "18.9.12.2", "low",
            EXPLORER, "NoAutoplayfornonVolume", lambda value: _dword(value) == 1, "NoAutoplayfornonVolume = 1",
            "AutoPlay executes the default handler for inserted media.",
            ("gpedit.msc > Administrative Templates > Windows Components > AutoPlay Policies.",),
        ),
        # ---- Network ---------------------------------------------------------
        _firewall_control(),
        _smb1_control(),
        _smb_signing_control(),
        _llmnr_control(),
        _netbios_control(),
        _rdp_control(),
        _winrm_control(),
        # ---- Defender --------------------------------------------------------
        _defender_control(
            "defender.realtime", "Real-time protection is on", "18.10.87.2", "high", "realtime",
            lambda value: bool(value), "RealTimeProtectionEnabled = True",
            "This is the core of the antivirus.",
            ("Windows Security > Virus & threat protection > Real-time protection.",),
        ),
        _defender_control(
            "defender.behaviour", "Behaviour monitoring is on", "18.10.87.3", "high", "behaviour",
            lambda value: bool(value), "BehaviorMonitorEnabled = True",
            "Behaviour monitoring catches malware that signatures miss.",
            ("Windows Security > Virus & threat protection settings.",),
        ),
        _defender_control(
            "defender.ioav", "Downloaded files are scanned", "18.10.87.4", "high", "ioav",
            lambda value: bool(value), "IoavProtectionEnabled = True",
            "The browser is the main delivery path.",
            ("Windows Security > Virus & threat protection settings.",),
        ),
        _defender_control(
            "defender.tamper", "Tamper protection is on", "18.10.87.5", "high", "tamper",
            lambda value: bool(value), "IsTamperProtected = True",
            "Tamper protection is what stops malware switching Defender off.",
            ("Windows Security > Virus & threat protection > Manage settings.",),
        ),
        _defender_control(
            "defender.pua", "Potentially unwanted application protection is enabled", "18.10.87.6", "low", "pua",
            lambda value: _dword(value) == 1, "PUAProtection = 1",
            "Blocks adware and bundleware that is not strictly malware.",
            ("Windows Security > App & browser control > Reputation-based protection.",),
        ),
        _cloud_control(),
        _asr_control(),
        # ---- Boot ------------------------------------------------------------
        _secureboot_control(),
        _bitlocker_control(),
        # ---- Audit -----------------------------------------------------------
        _audit_control("audit.logon", "Logon events are audited", "17.5.1", "Logon"),
        _audit_control("audit.account_mgmt", "Account management is audited", "17.2.5", "User Account Management"),
        _audit_control("audit.policy_change", "Policy change is audited", "17.5.3", "Audit Policy Change"),
        _audit_control("audit.process", "Process creation is audited", "17.3.1", "Process Creation"),
        _audit_control("audit.account_logon", "Account logon events are audited", "17.1.1", "Account Logon"),
        _audit_control("audit.security_state", "Security state changes are audited", "17.5.4", "Security State Change"),
        _audit_control("audit.system", "System events are audited", "17.5.5", "System"),
        _audit_control("audit.privilege", "Privilege use is audited", "17.4.1", "Privilege Use"),
        # ---- Browsers --------------------------------------------------------
        _browser_control(
            "edge", "edge.smartscreen", "SmartScreen is not disabled by policy", "Edge 3.1",
            EDGE_POLICY, "SmartScreenEnabled", lambda value: _dword(value) == 1,
            "SmartScreenEnabled = 1",
            "SmartScreen blocks known-bad sites and downloads; a policy value of 0 disables it.",
            ("Edge policy SmartScreenEnabled = 1 (HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge).",),
        ),
        _browser_control(
            "edge", "edge.downloads", "Dangerous downloads are restricted", "Edge 3.2",
            EDGE_POLICY, "DownloadRestrictions", lambda value: _dword(value) in {1, 2, 3},
            "DownloadRestrictions = 1-3",
            "Without a download policy the browser is more permissive than it needs to be.",
            ("Edge policy DownloadRestrictions = 2 (block potentially dangerous downloads).",),
        ),
        _browser_control(
            "edge", "edge.ssl_bypass", "Bypassing certificate warnings is disabled", "Edge 3.3",
            EDGE_POLICY, "SSLErrorOverrideAllowed", lambda value: _dword(value) == 0,
            "SSLErrorOverrideAllowed = 0",
            "A certificate warning is the one signal that traffic is being intercepted.",
            ("Edge policy SSLErrorOverrideAllowed = 0.",),
        ),
        _browser_control(
            "edge", "edge.external_extensions", "Extensions from outside the store are blocked", "Edge 3.4",
            EDGE_POLICY, "BlockExternalExtensions", lambda value: _dword(value) == 1,
            "BlockExternalExtensions = 1",
            "Side-loaded extensions can read every page you visit.",
            ("Edge policy BlockExternalExtensions = 1.",),
        ),
        _browser_control(
            "chrome", "chrome.safebrowsing", "Safe Browsing is not disabled by policy", "Chrome 3.1",
            CHROME_POLICY, "SafeBrowsingProtectionLevel", lambda value: _dword(value) in {1, 2},
            "SafeBrowsingProtectionLevel = 1 or 2",
            "Safe Browsing blocks known phishing and malware; a policy value of 0 disables it.",
            ("Chrome policy SafeBrowsingProtectionLevel = 2 (enhanced protection).",),
        ),
        _browser_control(
            "chrome", "chrome.downloads", "Dangerous downloads are restricted", "Chrome 3.2",
            CHROME_POLICY, "DownloadRestrictions", lambda value: _dword(value) in {1, 2, 3},
            "DownloadRestrictions = 1-3",
            "Without a download policy the browser is more permissive than it needs to be.",
            ("Chrome policy DownloadRestrictions = 2.",),
        ),
        _browser_control(
            "chrome", "chrome.ssl_bypass", "Bypassing certificate warnings is disabled", "Chrome 3.3",
            CHROME_POLICY, "SSLErrorOverrideAllowed", lambda value: _dword(value) == 0,
            "SSLErrorOverrideAllowed = 0",
            "A certificate warning is the one signal that traffic is being intercepted.",
            ("Chrome policy SSLErrorOverrideAllowed = 0.",),
        ),
        _browser_control(
            "chrome", "chrome.external_extensions", "Extensions from outside the store are blocked", "Chrome 3.4",
            CHROME_POLICY, "BlockExternalExtensions", lambda value: _dword(value) == 1,
            "BlockExternalExtensions = 1",
            "Side-loaded extensions can read every page you visit.",
            ("Chrome policy BlockExternalExtensions = 1.",),
        ),
    ]
    return controls


CONTROLS: list[Control] = _build_controls()
CONTROLS_BY_ID = {control.id: control for control in CONTROLS}


# --------------------------------------------------------------------------
# Probe collection
# --------------------------------------------------------------------------


def _parse_net_accounts(text: str) -> dict[str, Any]:
    """Parse ``net accounts`` into numeric policy values."""
    values: dict[str, Any] = {}
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        label, _, raw = line.partition(":")
        key = label.strip().lower()
        raw = raw.strip()
        lowered = raw.lower()
        if lowered.startswith(("never", "unlimited")):
            number: Any = -1
        elif lowered in {"none", "no history"}:
            number = 0
        else:
            digits = "".join(char for char in raw.split("(")[0] if char.isdigit())
            number = int(digits) if digits else None
        mapping = {
            "minimum password length": "min_length",
            "length of password history maintained": "history",
            "maximum password age": "max_age",
            "lockout threshold": "lockout_threshold",
            "lockout duration": "lockout_duration",
            "lockout observation window": "lockout_window",
        }
        for marker, name in mapping.items():
            if marker in key:
                values[name] = number
    return values


def _parse_auditpol(text: str) -> dict[str, tuple[bool, bool]]:
    """Parse ``auditpol /get /category:* /r`` CSV into subcategory -> (success, failure)."""
    result: dict[str, tuple[bool, bool]] = {}
    reader = csv.reader(io.StringIO(text))
    rows = list(reader)
    if not rows:
        return result
    header = [column.strip().lower() for column in rows[0]]
    try:
        sub_index = header.index("subcategory")
    except ValueError:
        return result
    setting_index = header.index("inclusion setting") if "inclusion setting" in header else None
    for row in rows[1:]:
        if len(row) <= sub_index:
            continue
        name = row[sub_index].strip().lower()
        setting = (
            row[setting_index].strip().lower()
            if setting_index is not None and len(row) > setting_index
            else ""
        )
        # Values are "Success and Failure", "Success", "Failure" or "No Auditing".
        result[name] = ("success" in setting, "failure" in setting)
    return result


def build_probe(ctx: CollectorContext) -> Probe:
    """Gather every value the controls need, tolerating each failure."""

    def reg(hive: str, path: str, name: str) -> Any:
        value = registry.read_value(hive, path, name)
        return value.value if value is not None else None
    data: dict[str, Any] = {}
    if ctx.run_powershell:
        raw = ctx.run_powershell(PROBE_SCRIPT)
        if raw and raw.strip():
            try:
                parsed = json.loads(raw.strip())
                if isinstance(parsed, dict):
                    data = parsed
            except ValueError:
                data = {}

    audit: dict[str, tuple[bool, bool]] = {}
    if ctx.run_command:
        raw = ctx.run_command(["auditpol", "/get", "/category:*", "/r"], timeout=60)
        if raw:
            audit = _parse_auditpol(raw)
    accounts: dict[str, Any] = {}
    if ctx.run_command:
        raw = ctx.run_command(["net", "accounts"], timeout=30)
        if raw:
            accounts = _parse_net_accounts(raw)

    return Probe(
        reg=reg,
        data=data,
        audit=audit,
        accounts=accounts,
        browsers=_installed_browsers(),
    )


def _installed_browsers() -> dict[str, bool]:
    program_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
    program_files_x86 = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
    local = Path(os.environ.get("LOCALAPPDATA", r"C:\Users\Default\AppData\Local"))
    edge = (
        program_files / "Microsoft" / "Edge" / "Application" / "msedge.exe",
        program_files_x86 / "Microsoft" / "Edge" / "Application" / "msedge.exe",
    )
    chrome = (
        program_files / "Google" / "Chrome" / "Application" / "chrome.exe",
        program_files_x86 / "Google" / "Chrome" / "Application" / "chrome.exe",
        local / "Google" / "Chrome" / "Application" / "chrome.exe",
    )
    return {
        "edge": any(path.is_file() for path in edge),
        "chrome": any(path.is_file() for path in chrome),
    }


# --------------------------------------------------------------------------
# Assessment
# --------------------------------------------------------------------------


@dataclass(slots=True)
class Result:
    control: Control
    status: str
    observed: str


def assess(probe: Probe, controls: list[Control] | None = None) -> list[Result]:
    results: list[Result] = []
    for control in controls or CONTROLS:
        try:
            status, observed = control.evaluate(probe)
        except Exception as exc:  # noqa: BLE001 - one broken control must not stop the rest
            status, observed = UNKNOWN, f"error: {type(exc).__name__}"
        if status not in {PASS, FAIL, UNKNOWN, NA}:
            status, observed = UNKNOWN, f"invalid status {status!r}"
        results.append(Result(control, status, str(observed)[:300]))
    return results


def score(results: list[Result]) -> dict[str, Any]:
    """Score only the applicable controls: pass / (pass + fail)."""
    passed = sum(1 for item in results if item.status == PASS)
    failed = sum(1 for item in results if item.status == FAIL)
    unknown = sum(1 for item in results if item.status == UNKNOWN)
    not_applicable = sum(1 for item in results if item.status == NA)
    applicable = passed + failed
    percent = round(100 * passed / applicable) if applicable else 0
    if percent >= 90:
        grade = "A"
    elif percent >= 80:
        grade = "B"
    elif percent >= 70:
        grade = "C"
    elif percent >= 60:
        grade = "D"
    else:
        grade = "F"
    return {
        "score": percent,
        "grade": grade,
        "passed": passed,
        "failed": failed,
        "unknown": unknown,
        "not_applicable": not_applicable,
        "applicable": applicable,
        "total": len(results),
    }


def persist(conn: Any, results: list[Result], *, now: str | None = None) -> None:
    timestamp = now or utcnow()
    conn.executemany(
        "INSERT INTO cis_results (control_id, section, title, cis_ref, level, severity, status,"
        " observed, expected, checked_at) VALUES (?, ?, ?, ?, 'L1', ?, ?, ?, ?, ?)"
        " ON CONFLICT(control_id) DO UPDATE SET status = excluded.status,"
        " observed = excluded.observed, section = excluded.section, title = excluded.title,"
        " cis_ref = excluded.cis_ref, severity = excluded.severity,"
        " expected = excluded.expected, checked_at = excluded.checked_at",
        [
            (
                item.control.id,
                item.control.section,
                item.control.title,
                item.control.cis_ref,
                item.control.severity,
                item.status,
                item.observed,
                item.control.expected,
                timestamp,
            )
            for item in results
        ],
    )


def run(ctx: CollectorContext, params: dict[str, Any] | None = None) -> CollectorResult:
    """Job handler: assess every control, store the results, report the score."""
    result = CollectorResult()
    ctx.advance(1, 3, "Reading local policy")
    probe = build_probe(ctx)
    ctx.advance(2, 3, f"Evaluating {len(CONTROLS)} controls")
    results = assess(probe)
    persist(ctx.conn, results)
    summary = score(results)
    checked_at = utcnow()
    ctx.conn.execute(
        "INSERT INTO cis_history (checked_at, score, grade, passed, failed, unknown,"
        " not_applicable, total) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            checked_at,
            summary["score"],
            summary["grade"],
            summary["passed"],
            summary["failed"],
            summary["unknown"],
            summary["not_applicable"],
            summary["total"],
        ),
    )

    ctx.advance(3, 3, "Scoring")
    result.items = len(results)
    result.notes.append(
        f"CIS L1 aligned: {summary['score']}% ({summary['grade']}) - "
        f"{summary['passed']} pass, {summary['failed']} fail, "
        f"{summary['unknown']} unknown, {summary['not_applicable']} n/a"
    )
    ctx.note(f"CIS assessment complete: {summary['score']}% grade {summary['grade']}")
    return result


# --------------------------------------------------------------------------
# UI helpers
# --------------------------------------------------------------------------


def summary(conn: Any) -> dict[str, Any]:
    rows = list(conn.execute("SELECT status, severity, checked_at FROM cis_results"))
    if not rows:
        return {"score": 0, "grade": "-", "passed": 0, "failed": 0, "unknown": 0,
                "not_applicable": 0, "applicable": 0, "total": 0, "checked_at": None}
    passed = sum(1 for row in rows if row["status"] == PASS)
    failed = sum(1 for row in rows if row["status"] == FAIL)
    unknown = sum(1 for row in rows if row["status"] == UNKNOWN)
    na = sum(1 for row in rows if row["status"] == NA)
    applicable = passed + failed
    percent = round(100 * passed / applicable) if applicable else 0
    grade = "A" if percent >= 90 else "B" if percent >= 80 else "C" if percent >= 70 else "D" if percent >= 60 else "F"
    return {
        "score": percent,
        "grade": grade,
        "passed": passed,
        "failed": failed,
        "unknown": unknown,
        "not_applicable": na,
        "applicable": applicable,
        "total": len(rows),
        "checked_at": max(row["checked_at"] for row in rows),
    }


def result_rows(conn: Any, *, status: str | None = None) -> list[Any]:
    if status:
        return list(
            conn.execute(
                "SELECT * FROM cis_results WHERE status = ? ORDER BY section, control_id", (status,)
            )
        )
    return list(conn.execute("SELECT * FROM cis_results ORDER BY section, control_id"))


def sections(conn: Any) -> list[tuple[str, list[Any]]]:
    """Group results by section, failures first inside each section."""
    grouped: dict[str, list[Any]] = {}
    for row in conn.execute(
        "SELECT * FROM cis_results ORDER BY section,"
        " CASE status WHEN 'fail' THEN 0 WHEN 'unknown' THEN 1 WHEN 'pass' THEN 2 ELSE 3 END,"
        " control_id"
    ):
        grouped.setdefault(row["section"], []).append(row)
    # Sections with failures first.
    return sorted(
        grouped.items(),
        key=lambda item: (
            -sum(1 for row in item[1] if row["status"] == FAIL),
            item[0],
        ),
    )


def history(conn: Any, *, limit: int = 30) -> list[Any]:
    """Most recent assessments, oldest first for a left-to-right chart."""
    rows = list(
        conn.execute(
            "SELECT * FROM cis_history ORDER BY id DESC LIMIT ?",
            (max(1, min(limit, 365)),),
        )
    )
    return list(reversed(rows))
