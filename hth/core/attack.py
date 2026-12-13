"""MITRE ATT&CK technique tags for findings.

Only techniques we can defend are assigned: a Run-key entry really is T1547.001, a
vssadmin shadow deletion really is T1490. Nothing is guessed from a title, and an
unmapped finding simply gets no tags rather than a plausible-looking wrong one.

Tags are derived at render/export time from the module, the stable reason key and
the evidence, so no schema change is needed.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class Technique:
    id: str
    name: str

    def __str__(self) -> str:
        return self.id


T = Technique

#: Persistence location -> technique.
LOCATION_TECHNIQUES: dict[str, Technique] = {
    "run": T("T1547.001", "Registry Run Keys / Startup Folder"),
    "shell_run": T("T1547.001", "Registry Run Keys / Startup Folder"),
    "startup": T("T1547.001", "Registry Run Keys / Startup Folder"),
    "scheduled_task": T("T1053.005", "Scheduled Task"),
    "service": T("T1543.003", "Windows Service"),
    "wmi_subscription": T("T1546.003", "WMI Event Subscription"),
    "ifeo": T("T1546.012", "Image File Execution Options Injection"),
    "appinit": T("T1546.010", "AppInit DLLs"),
    "active_setup": T("T1547.014", "Active Setup"),
    "com_hijack": T("T1546.015", "Component Object Model Hijacking"),
    "shell_ext": T("T1546.015", "Component Object Model Hijacking"),
    "browser_extension": T("T1176", "Browser Extensions"),
    "winlogon": T("T1547.004", "Winlogon Helper DLL"),
    "netsh_helper": T("T1546.007", "Netsh Helper DLL"),
    "security_provider": T("T1556", "Modify Authentication Process"),
    "boot_execute": T("T1547.006", "Kernel Modules and Extensions"),
}

#: LOLBin / command-line reason -> techniques. Shared by persistence and 4688 hunts.
COMMAND_TECHNIQUES: dict[str, tuple[Technique, ...]] = {
    "lolbin_powershell_encoded": (T("T1059.001", "PowerShell"), T("T1027", "Obfuscated Files or Information")),
    "lolbin_powershell_hidden": (T("T1059.001", "PowerShell"), T("T1564.003", "Hidden Window")),
    "lolbin_powershell_bypass": (T("T1059.001", "PowerShell"), T("T1562.001", "Disable or Modify Tools")),
    "lolbin_mshta_url": (T("T1218.005", "Mshta"),),
    "lolbin_rundll32_url": (T("T1218.011", "Rundll32"),),
    "lolbin_regsvr32_scrobj": (T("T1218.010", "Regsvr32"),),
    "lolbin_script_in_temp": (T("T1059.005", "Visual Basic"), T("T1059.007", "JavaScript")),
    "lolbin_certutil": (T("T1140", "Deobfuscate/Decode Files or Information"),),
    "lolbin_bitsadmin": (T("T1105", "Ingress Tool Transfer"),),
    "lolbin_msiexec_url": (T("T1218.007", "Msiexec"),),
    "lolbin_wmic_process": (T("T1047", "Windows Management Instrumentation"),),
    "lolbin_schtasks_create": (T("T1053.005", "Scheduled Task"),),
    "lolbin_vssadmin_delete": (T("T1490", "Inhibit System Recovery"),),
    "lolbin_bcdedit_set": (T("T1490", "Inhibit System Recovery"), T("T1562.001", "Disable or Modify Tools")),
    "lolbin_netsh_firewall": (T("T1562.004", "Disable or Modify System Firewall"),),
    "lolbin_icacls_grant": (T("T1222.001", "Windows File and Directory Permissions Modification"),),
    "lolbin_curl_download": (T("T1105", "Ingress Tool Transfer"),),
    "lolbin_cmd_chain": (T("T1059.003", "Windows Command Shell"),),
}

YARA_TAG_TECHNIQUES: dict[str, tuple[Technique, ...]] = {
    "ransomware": (T("T1486", "Data Encrypted for Impact"),),
    "ransom": (T("T1486", "Data Encrypted for Impact"),),
    "encrypt": (T("T1486", "Data Encrypted for Impact"),),
    "downloader": (T("T1105", "Ingress Tool Transfer"),),
    "dropper": (T("T1105", "Ingress Tool Transfer"),),
    "loader": (T("T1105", "Ingress Tool Transfer"),),
    "powershell": (T("T1059.001", "PowerShell"),),
    "credential": (T("T1555", "Credentials from Password Stores"),),
    "stealer": (T("T1555", "Credentials from Password Stores"),),
    "keylogger": (T("T1056.001", "Keylogging"),),
    "rat": (T("T1219", "Remote Access Software"),),
    "remote_access": (T("T1219", "Remote Access Software"),),
    "rmm": (T("T1219", "Remote Access Software"),),
    "miner": (T("T1496", "Resource Hijacking"),),
    "mining": (T("T1496", "Resource Hijacking"),),
    "webshell": (T("T1505.003", "Web Shell"),),
    "injection": (T("T1055", "Process Injection"),),
    "inject": (T("T1055", "Process Injection"),),
    "sandbox": (T("T1497", "Virtualization/Sandbox Evasion"),),
    "anti_vm": (T("T1497", "Virtualization/Sandbox Evasion"),),
    "exfiltration": (T("T1041", "Exfiltration Over C2 Channel"),),
    "c2": (T("T1071", "Application Layer Protocol"),),
    "beacon": (T("T1071", "Application Layer Protocol"),),
}


def for_yara_tags(tags: Any) -> list[Technique]:
    """Conservative tag -> technique mapping for a YARA rule."""
    if isinstance(tags, str):
        try:
            parsed = json.loads(tags)
            tags = parsed if isinstance(parsed, list) else tags.split(",")
        except ValueError:
            tags = tags.split(",")
    if not isinstance(tags, list):
        return []
    found: list[Technique] = []
    for raw in tags:
        token = str(raw or "").strip().lower().replace("-", "_").replace(" ", "_")
        for technique in YARA_TAG_TECHNIQUES.get(token, ()):
            if technique not in found:
                found.append(technique)
    return sorted(found, key=lambda item: item.id)


EVENT_TECHNIQUES: dict[str, tuple[Technique, ...]] = {
    "log_cleared": (T("T1070.001", "Clear Windows Event Logs"),),
    "log_cleared_legacy": (T("T1070.001", "Clear Windows Event Logs"),),
    "service_installed": (T("T1543.003", "Windows Service"),),
    "service_installed_security": (T("T1543.003", "Windows Service"),),
    "account_created": (T("T1136.001", "Local Account"),),
    "admin_group_changed": (T("T1098", "Account Manipulation"),),
    "task_created": (T("T1053.005", "Scheduled Task"),),
    "task_deleted": (T("T1053.005", "Scheduled Task"),),
    "failed_logons": (T("T1110", "Brute Force"),),
    "sysmon_launch_from_temp": (T("T1204.002", "Malicious File"),),
    "sysmon_shell_from_office": (T("T1204.002", "Malicious File"), T("T1059.001", "PowerShell")),
}

#: Security-posture checks that map onto a technique.
POSTURE_TECHNIQUES: dict[str, tuple[Technique, ...]] = {
    "defender_realtime": (T("T1562.001", "Disable or Modify Tools"),),
    "defender_service": (T("T1562.001", "Disable or Modify Tools"),),
    "defender_disable_realtime_setting": (T("T1562.001", "Disable or Modify Tools"),),
    "defender_disable_behaviour_setting": (T("T1562.001", "Disable or Modify Tools"),),
    "defender_disable_script_scanning": (T("T1562.001", "Disable or Modify Tools"),),
    "defender_exclusions": (T("T1562.001", "Disable or Modify Tools"),),
    "wdigest_cleartext": (T("T1003", "OS Credential Dumping"),),
    "boot_testsigning": (T("T1562.001", "Disable or Modify Tools"),),
    "boot_integrity_checks": (T("T1562.001", "Disable or Modify Tools"),),
    "unsigned_driver": (T("T1543.003", "Windows Service"),),
    "firewall_profiles": (T("T1562.004", "Disable or Modify System Firewall"),),
    "llmnr_disabled": (T("T1557", "Adversary-in-the-Middle"),),
}

#: Change-watcher canary rules.
CHANGEWATCH_TECHNIQUES: dict[str, tuple[Technique, ...]] = {
    "ransomware_note": (T("T1486", "Data Encrypted for Impact"),),
    "ransomware_extension": (T("T1486", "Data Encrypted for Impact"),),
    "ransomware_burst": (T("T1486", "Data Encrypted for Impact"),),
}

#: Listening-socket rules.
LISTENER_TECHNIQUES: dict[str, tuple[Technique, ...]] = {
    "listener_backdoor_port": (T("T1571", "Non-Standard Port"),),
    "listener_unsigned_exposed": (T("T1571", "Non-Standard Port"),),
}

#: Module-level fallback, only where the whole module has one clear meaning.
MODULE_TECHNIQUES: dict[str, tuple[Technique, ...]] = {
    "accounts": (T("T1589.002", "Email Addresses"),),
}


def for_finding(
    *,
    module: str | None,
    guidance_key: str | None = None,
    evidence: dict[str, Any] | None = None,
) -> list[Technique]:
    """Best-effort, conservative technique mapping for one finding."""
    found: list[Technique] = []
    key = (guidance_key or "").strip()

    def add(items: tuple[Technique, ...] | list[Technique] | None) -> None:
        for technique in items or ():
            if technique not in found:
                found.append(technique)

    # Command lines win: they are the most specific signal.
    if key in COMMAND_TECHNIQUES:
        add(COMMAND_TECHNIQUES[key])

    if module == "persistence":
        location = str((evidence or {}).get("location") or "")
        add([LOCATION_TECHNIQUES[location]] if location in LOCATION_TECHNIQUES else None)
        if key.startswith("broad_extension_permissions") or key.startswith("notable_extension"):
            add([T("T1176", "Browser Extensions")])

    if module == "eventlog":
        add(EVENT_TECHNIQUES.get(key))

    if module == "changewatch":
        add(CHANGEWATCH_TECHNIQUES.get(key))

    if module == "listeners":
        add(LISTENER_TECHNIQUES.get(key))

    if module in {"defender", "security_baseline"}:
        add(POSTURE_TECHNIQUES.get(key))

    if module in MODULE_TECHNIQUES:
        add(MODULE_TECHNIQUES[module])

    return found


def label(techniques: list[Technique]) -> str:
    """``T1547.001, T1053.005`` for export columns."""
    return ", ".join(technique.id for technique in techniques)
