"""Risk rules for auto-start entries.

Every rule returns both a *reason code* (used in the dedupe key, so a problem is
reported once) and human-readable text explaining why it fired. No rule here is
allowed to claim ``high`` on its own: the findings engine caps severity unless a
collector can point at concrete evidence.
"""

from __future__ import annotations

import os
import re

from ...core.findings import make_dedupe_key
from ...core.models import RawFinding
from .models import (
    LOC_COM,
    LOC_EXTENSION,
    LOC_IFEO,
    LOC_LSAPKG,
    LOC_NATIVE,
    LOC_SHELLEXT,
    LOC_WMI,
    PersistenceEntry,
)

MODULE = "persistence"

# Directories a non-admin user (and therefore most commodity malware) can write to.
_USER_WRITABLE_MARKERS = (
    "\\appdata\\",
    "\\temp\\",
    "\\tmp\\",
    "\\downloads\\",
    "\\programdata\\",
    "\\public\\",
    "\\users\\public\\",
    "\\$recycle.bin\\",
)

# Locations that look user-writable but are protected by ACLs on a normal
# install, so "any low-privilege process can replace it" would be untrue.
_BENIGN_WRITABLE = (
    "\\appdata\\local\\microsoft\\",
    "\\appdata\\roaming\\microsoft\\",
    "\\appdata\\local\\programs\\",
    "\\appdata\\local\\packages\\",
    "\\programdata\\microsoft\\",
    "\\programdata\\microsoft\\windows defender\\",
)


# (regex, reason code, explanation)
LOLBIN_RULES: list[tuple[re.Pattern[str], str, str]] = [
    (
        re.compile(r"powershell(\.exe)?\b.*\s(-enc|-encodedcommand|-e\s+[A-Za-z0-9+/=]{20,})", re.I),
        "lolbin_powershell_encoded",
        "PowerShell running a base64-encoded command (a common way to hide the real payload).",
    ),
    (
        re.compile(r"powershell(\.exe)?\b.*\s(-w(indowstyle)?\s+hidden|-nop|-noprofile).*\s(-c|-command)", re.I),
        "lolbin_powershell_hidden",
        "PowerShell running a command with a hidden window / no profile.",
    ),
    (
        re.compile(r"powershell(\.exe)?\b.*\s(-exec|-executionpolicy)\s+bypass", re.I),
        "lolbin_powershell_bypass",
        "PowerShell explicitly bypassing the execution policy.",
    ),
    (
        re.compile(r"mshta(\.exe)?\s+(https?|ftp)://", re.I),
        "lolbin_mshta_url",
        "mshta.exe loading a remote HTA file.",
    ),
    (
        re.compile(r"rundll32(\.exe)?\s+\S*(https?|ftp)://", re.I),
        "lolbin_rundll32_url",
        "rundll32.exe loading code from a URL.",
    ),
    (
        re.compile(r"regsvr32(\.exe)?\b.*(\s/i:(https?|ftp)://|scrobj\.dll)", re.I),
        "lolbin_regsvr32_scrobj",
        "regsvr32.exe being used to execute a scriptlet (squiblydoo technique).",
    ),
    (
        re.compile(r"(wscript|cscript)(\.exe)?\s+\S*(\\temp\\|\\tmp\\|\\downloads\\)", re.I),
        "lolbin_script_in_temp",
        "Windows Script Host running a script from a user-writable folder.",
    ),
    (
        re.compile(r"certutil(\.exe)?\b.*\s(-urlcache|-decode|-decodehex)", re.I),
        "lolbin_certutil",
        "certutil.exe downloading or decoding a file.",
    ),
    (
        re.compile(r"bitsadmin(\.exe)?\b.*(\s/transfer|\s/addfile)", re.I),
        "lolbin_bitsadmin",
        "bitsadmin.exe transferring a file.",
    ),
    (
        re.compile(r"msiexec(\.exe)?\b.*\s/i:(https?|ftp)://", re.I),
        "lolbin_msiexec_url",
        "msiexec.exe installing a package directly from a URL.",
    ),
    (
        re.compile(r"wmic(\.exe)?\b.*process\s+call\s+create", re.I),
        "lolbin_wmic_process",
        "wmic.exe creating a process (a common fileless execution path).",
    ),
    (
        re.compile(r"schtasks(\.exe)?\b.*\s/create\b", re.I),
        "lolbin_schtasks_create",
        "schtasks.exe creating a new scheduled task.",
    ),
    (
        re.compile(r"vssadmin(\.exe)?\b.*\s+delete\b.*\s+shadows", re.I),
        "lolbin_vssadmin_delete",
        "vssadmin.exe deleting volume shadow copies (ransomware behaviour).",
    ),
    (
        re.compile(r"bcdedit(\.exe)?\b.*\s/set\b", re.I),
        "lolbin_bcdedit_set",
        "bcdedit.exe modifying boot configuration.",
    ),
    (
        re.compile(r"netsh(\.exe)?\b.*\b(advfirewall|firewall)\b.*\b(disable|set\b)", re.I),
        "lolbin_netsh_firewall",
        "netsh.exe changing or disabling the firewall.",
    ),
    (
        re.compile(r"icacls(\.exe)?\b.*\s/grant\b", re.I),
        "lolbin_icacls_grant",
        "icacls.exe granting extra permissions (often used to weaken a folder).",
    ),
    (
        re.compile(r"(curl|wget)(\.exe)?\b.*\s-o\s+\S*(\\temp\\|\\tmp\\|\\downloads\\)", re.I),
        "lolbin_curl_download",
        "curl/wget downloading a file into a temporary folder.",
    ),
    (
        re.compile(r"cmd(\.exe)?\s+/c\s+.*(powershell|curl|bitsadmin|certutil)", re.I),
        "lolbin_cmd_chain",
        "cmd.exe chaining into another downloader or scripting engine.",
    ),
]


def _normalise(path: str | None) -> str:
    if not path:
        return ""
    return "\\" + str(path).replace("/", "\\").lower().strip("\\") + "\\"


def is_user_writable(path: str | None) -> bool:
    """True when the file lives somewhere a standard user can modify."""
    normalised = _normalise(path)
    if not normalised:
        return False
    if any(marker in normalised for marker in _BENIGN_WRITABLE):
        return False
    return any(marker in normalised for marker in _USER_WRITABLE_MARKERS)


def is_system_path(path: str | None) -> bool:
    normalised = _normalise(path)
    system_root = _normalise(os.environ.get("SystemRoot", r"C:\Windows"))
    program_files = _normalise(os.environ.get("ProgramFiles", r"C:\Program Files"))
    program_files_x86 = _normalise(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
    return normalised.startswith(system_root) or normalised.startswith(
        program_files
    ) or normalised.startswith(program_files_x86)


def lolbin_matches(command: str) -> list[tuple[str, str]]:
    """All matching LOLBin rules as ``(reason_code, explanation)``."""
    if not command:
        return []
    hits: list[tuple[str, str]] = []
    for pattern, code, explanation in LOLBIN_RULES:
        if pattern.search(command):
            hits.append((code, explanation))
    return hits


def _finding(entry: PersistenceEntry, reason: str, title: str, description: str, severity: str) -> RawFinding:
    return RawFinding(
        module=MODULE,
        title=title,
        description=description,
        severity=severity,  # type: ignore[arg-type]
        dedupe_key=make_dedupe_key(MODULE, entry.entry_key or entry.identity(), reason),
        evidence={
            "location": entry.location,
            "location_label": entry.location_label,
            "key_path": entry.key_path,
            "name": entry.name,
            "command": entry.command,
            "path": entry.resolved_path,
            "sha256": entry.sha256,
            "signer": entry.signer,
            "sig_status": entry.sig_status,
        },
        entity_ref=entry.entry_key or entry.identity(),
        guidance_key=reason,
    )


def evaluate(
    entry: PersistenceEntry,
    *,
    is_new: bool = False,
    report_orphan: bool = False,
) -> list[RawFinding]:
    """Apply every flag rule to one entry.

    ``report_orphan`` is decided by :mod:`hth.collectors.persistence.store`,
    which knows the previous scan: a registration whose target has been missing
    for years is historical cruft, while a target that *disappeared* is a real
    signal.
    """
    findings: list[RawFinding] = []
    label = entry.location_label

    # 1. New since the previous scan.
    if is_new:
        findings.append(
            _finding(
                entry,
                "new_entry",
                f"New auto-start entry: {entry.name}",
                f"A new {label} entry appeared since the last scan.",
                "medium" if entry.location in {LOC_LSAPKG, LOC_NATIVE} else "low",
            )
        )

    # 2. Signature problems.
    if entry.sig_status == "unsigned":
        writable = is_user_writable(entry.resolved_path)
        findings.append(
            _finding(
                entry,
                "unsigned_writable" if writable else "unsigned",
                f"Unsigned auto-start entry: {entry.name}",
                (
                    "The executable has no trustworthy signature"
                    + (" and lives in a user-writable folder." if writable else ".")
                ),
                "medium" if writable else "low",
            )
        )
    elif entry.sig_status == "invalid":
        findings.append(
            _finding(
                entry,
                "bad_signature",
                f"Invalid signature on auto-start entry: {entry.name}",
                "The Authenticode signature is present but does not validate (tampered or corrupted).",
                "medium",
            )
        )
    elif entry.sig_status == "untrusted":
        findings.append(
            _finding(
                entry,
                "untrusted_signature",
                f"Untrusted publisher: {entry.name}",
                "The signature chains to a root that is not trusted on this machine.",
                "low",
            )
        )

    # 3. User-writable location combined with an unsigned binary is already
    #    covered above; flag signed-but-writable only at info level to avoid noise.
    if entry.sig_status in {"valid", "untrusted"} and is_user_writable(entry.resolved_path):
        if not is_system_path(entry.resolved_path) and entry.command:
            findings.append(
                _finding(
                    entry,
                    "writable_but_signed",
                    f"Auto-start binary in a user-writable folder: {entry.name}",
                    "The binary is signed, but it lives where any user-level process can replace it.",
                    "info",
                )
            )

    # 4. LOLBin command lines.
    for code, explanation in lolbin_matches(entry.command):
        findings.append(
            _finding(
                entry,
                code,
                f"Suspicious command line in {label}: {entry.name}",
                explanation,
                "medium",
            )
        )

    # 5. Orphaned entry - the target no longer exists (or never did, for a new
    #    entry). Only raised on a transition; see report_orphan above.
    if report_orphan and entry.resolved_path:
        findings.append(
            _finding(
                entry,
                "orphaned",
                f"Orphaned auto-start entry: {entry.name}",
                "The entry points at a file that no longer exists.",
                "low",
            )
        )

    # 6. WMI subscriptions are rare on a home PC, so they are always listed.
    #    Severity stays informational: a stock Windows install already ships
    #    "SCM Event Log Filter", and a new *appearance* is what actually matters
    #    (that is covered by the new-entry rule).
    if entry.location == LOC_WMI:
        findings.append(
            _finding(
                entry,
                "wmi_subscription",
                f"WMI event subscription: {entry.name}",
                "WMI permanent event subscriptions can run code on a trigger. "
                "One is normal on Windows; a new one is not.",
                "info",
            )
        )

    # 7. Shell extensions that point into user-writable folders.
    if entry.location in {LOC_SHELLEXT, LOC_COM} and is_user_writable(entry.resolved_path):
        findings.append(
            _finding(
                entry,
                "writable_shell_extension",
                f"Shell/COM extension in a user-writable folder: {entry.name}",
                "An extension loaded by Explorer or COM lives where a low-privilege process can rewrite it.",
                "medium",
            )
        )

    # 8. IFEO debugger hijacks.
    if entry.location == LOC_IFEO:
        findings.append(
            _finding(
                entry,
                "ifeo_debugger",
                f"Image File Execution Options debugger: {entry.name}",
                "A debugger is attached to this executable. Legitimate uses exist, but it is also a classic hijack.",
                "medium",
            )
        )

    # 9. Browser extensions with broad permissions.
    #    Thresholds are deliberately high: every content blocker needs access to
    #    all sites, so "<all_urls>" alone must never be reported as high risk.
    if entry.location == LOC_EXTENSION:
        score = int(entry.raw.get("risk_score") or 0)
        reasons = ", ".join(entry.raw.get("risk_reasons") or [])
        if score >= 5:
            findings.append(
                _finding(
                    entry,
                    "broad_extension_permissions",
                    f"Browser extension with broad permissions: {entry.name}",
                    f"Requests permissions commonly abused by data-stealing extensions: {reasons}.",
                    "medium",
                )
            )
        elif score >= 3:
            findings.append(
                _finding(
                    entry,
                    "notable_extension",
                    f"Browser extension worth reviewing: {entry.name}",
                    f"Permissions requested: {reasons}. Normal for an ad blocker, worth knowing about otherwise.",
                    "low",
                )
            )

    return findings
