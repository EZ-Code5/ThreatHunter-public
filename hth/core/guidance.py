"""Plain-language explanations and fixes for every finding the app can raise.

Each entry answers the three questions a user actually has:

* **what** is this thing,
* **why** does it matter (or not),
* **how** do I fix it (steps, and a copyable command where one exists).

Nothing here executes anything. Commands are shown as text for the user to copy,
because the app's rule is that it never changes a security setting by itself.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Guidance:
    key: str
    what: str
    why: str
    how: tuple[str, ...] = ()
    command: str | None = None
    reference: str | None = None


GUIDANCE: dict[str, Guidance] = {
    # ------------------------------------------------------------------
    # Security posture
    # ------------------------------------------------------------------
    "llmnr_disabled": Guidance(
        key="llmnr_disabled",
        what="LLMNR (Link-Local Multicast Name Resolution) lets any machine on the local network answer a name lookup when DNS fails.",
        why=(
            "If Windows asks the whole LAN 'who is fileserver?', any device can answer - including "
            "an attacker who then pretends to be that machine and collects your password hash. "
            "This is the basis of the Responder attack on shared networks."
        ),
        how=(
            "Open Local Group Policy Editor (gpedit.msc).",
            "Go to Computer Configuration > Administrative Templates > Network > DNS Client.",
            "Enable 'Turn off multicast name resolution'.",
            "Reboot, or run gpupdate /force.",
        ),
        command=(
            'reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient" '
            "/v EnableMulticast /t REG_DWORD /d 0 /f"
        ),
        reference="https://learn.microsoft.com/windows-server/security/kerberos/configuring-kerberos",
    ),
    "wdigest_cleartext": Guidance(
        key="wdigest_cleartext",
        what="WDigest keeps a copy of your password in memory in a form malware can read.",
        why=(
            "With UseLogonCredential=1, tools such as Mimikatz can dump plain-text passwords from "
            "memory. Windows 11 disables this by default, so seeing it enabled is suspicious."
        ),
        how=(
            "Open Registry Editor.",
            "Go to HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest.",
            "Set UseLogonCredential to 0 (or delete the value).",
            "Reboot so the cached credentials are gone.",
        ),
        command=(
            'reg add "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest" '
            "/v UseLogonCredential /t REG_DWORD /d 0 /f"
        ),
    ),
    "uac_enabled": Guidance(
        key="uac_enabled",
        what="User Account Control makes programs ask before they get administrator rights.",
        why="With UAC off, anything you launch runs with full admin rights and malware needs no prompt.",
        how=(
            "Open Control Panel > User Accounts > Change User Account Control settings.",
            "Move the slider to the second position ('Notify me only when apps try to make changes').",
            "Click OK and sign out.",
        ),
        command='reg add "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" /v EnableLUA /t REG_DWORD /d 1 /f',
    ),
    "uac_secure_desktop": Guidance(
        key="uac_secure_desktop",
        what="The UAC prompt should appear on a separate protected desktop.",
        why="Without it, a program already running on your desktop can click its own prompt away.",
        how=(
            "Run secpol.msc.",
            "Local Policies > Security Options > 'User Account Control: Switch to the secure desktop "
            "when prompting for elevation'.",
            "Set it to Enabled.",
        ),
    ),
    "smbv1_disabled": Guidance(
        key="smbv1_disabled",
        what="SMB version 1 is the old Windows file-sharing protocol.",
        why="It is the protocol exploited by WannaCry and EternalBlue and is never needed on Windows 11.",
        how=(
            "Open 'Turn Windows features on or off'.",
            "Clear 'SMB 1.0/CIFS File Sharing Support'.",
            "Reboot.",
        ),
        command="Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol",
    ),
    "rdp_disabled": Guidance(
        key="rdp_disabled",
        what="Remote Desktop is accepting incoming connections.",
        why=(
            "RDP is reachable from the network and is constantly password-guessed. Fine if you use "
            "it deliberately; a risk if you did not turn it on."
        ),
        how=(
            "Settings > System > Remote Desktop > turn off 'Remote Desktop'.",
            "If you do need it, enable Network Level Authentication and use a strong password.",
        ),
        command='reg add "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server" /v fDenyTSConnections /t REG_DWORD /d 1 /f',
    ),
    "winrm_stopped": Guidance(
        key="winrm_stopped",
        what="Windows Remote Management (WinRM) allows commands to be run on this PC remotely.",
        why="It is rarely needed at home and is a favourite lateral-movement path.",
        how=(
            "Open Services (services.msc).",
            "Find 'Windows Remote Management (WS-Management)'.",
            "Set Startup type to Disabled and stop the service.",
        ),
        command="Stop-Service WinRM; Set-Service WinRM -StartupType Disabled",
    ),
    "firewall_profiles": Guidance(
        key="firewall_profiles",
        what="One or more Windows Firewall profiles are switched off.",
        why="A disabled profile exposes listening services to everything on the local network.",
        how=(
            "Open Windows Security > Firewall & network protection.",
            "Open each of Domain, Private and Public and turn the firewall on.",
        ),
        command="Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True",
    ),
    "boot_testsigning": Guidance(
        key="boot_testsigning",
        what="Windows is running in test-signing mode, which allows unsigned kernel drivers to load.",
        why="It removes a major security boundary; developers enable it on purpose, malware enables it quietly.",
        how=(
            "Open a command prompt as administrator.",
            "Run: bcdedit /set testsigning off",
            "Reboot.",
        ),
        command="bcdedit /set testsigning off",
    ),
    "boot_integrity_checks": Guidance(
        key="boot_integrity_checks",
        what="Kernel integrity checks (nointegritychecks) are disabled in the boot configuration.",
        why="This allows driver code that would normally be rejected to load at boot.",
        how=(
            "Open a command prompt as administrator.",
            "Run: bcdedit /set nointegritychecks off",
            "Reboot.",
        ),
        command="bcdedit /set nointegritychecks off",
    ),
    "unsigned_driver": Guidance(
        key="unsigned_driver",
        what="A running kernel driver has no valid digital signature.",
        why=(
            "Drivers run with the highest privilege on the machine. Unsigned ones are rare outside "
            "anti-cheat and hardware utilities, and are a classic rootkit technique."
        ),
        how=(
            "Identify the driver in the finding's evidence.",
            "If you did not install its software recently, disable the device or remove the program.",
            "Check the publisher's site for a signed version.",
        ),
    ),
    "certificate_store": Guidance(
        key="certificate_store",
        what="A certificate was added to or removed from a Windows trust store.",
        why=(
            "A new root or CA certificate changes what Windows will trust. It can be a legitimate "
            "vendor update, a corporate proxy, or a man-in-the-middle. A removal is usually cleanup."
        ),
        how=(
            "Open the Certificates page to see the store, subject, issuer and thumbprint.",
            "If you recognise the vendor or administrator change, acknowledge the finding.",
            "If you did not expect it, remove the certificate in certmgr.msc or ask your administrator.",
        ),
    ),
    "local_watchlist": Guidance(
        key="local_watchlist",
        what="A hash, domain, IP or path you added to the local watchlist appeared on this machine.",
        why=(
            "The watchlist is your own signal, not a feed. It is useful for something you noticed "
            "once and want to find elsewhere, such as a file from a suspicious download or a "
            "domain seen in a browser tab."
        ),
        how=(
            "Open the Watchlist page to review the entry and its note.",
            "Check the evidence for the exact file, process or connection that matched.",
            "If it is normal, remove the entry or mark the finding false-positive.",
            "Nothing on the watchlist is uploaded; it is stored only in the local database.",
        ),
    ),
    "vulnerable_driver": Guidance(
        key="vulnerable_driver",
        what="A driver file that is running matches a known-vulnerable driver published by the LOLDrivers project.",
        why=(
            "A signed but vulnerable driver can be abused by an attacker to disable security "
            "software or gain kernel privileges (bring-your-own-vulnerable-driver). The signature "
            "only proves who wrote it, not that it is safe."
        ),
        how=(
            "Read the driver name and publisher in the finding's evidence.",
            "If it belongs to hardware or software you use, check the vendor for an updated driver.",
            "If you do not recognise it, remove the program that installed it and reboot.",
            "Do not delete files in System32 by hand; uninstall the owner or update the driver.",
        ),
    ),
    "outlook_rules": Guidance(
        key="outlook_rules",
        what="An Outlook inbox rule automatically acts on incoming mail, such as forwarding, deleting or running a script.",
        why=(
            "Attackers and malicious add-ins add rules to hide replies, forward mail to an "
            "outside address or run a script. A rule you did not create is a persistence signal."
        ),
        how=(
            "Open Outlook > File > Manage Rules & Alerts and compare each rule with this list.",
            "Delete or disable a rule you do not recognise; check who has access to the mailbox.",
            "If mail was forwarded externally, change the account password and review sent items.",
        ),
    ),
    "winsock_provider": Guidance(
        key="winsock_provider",
        what="A Winsock provider is a DLL Windows loads into programs that use the network.",
        why=(
            "A provider outside the Windows directory, or one that is unsigned, can intercept "
            "connections or persist without a service. Some VPN and security products install "
            "legitimate providers, so check the signer and the install source."
        ),
        how=(
            "Read the provider name, path and signer in the finding's evidence.",
            "If it belongs to software you use, update or reinstall that product.",
            "If you do not recognise it, uninstall the owner or use the vendor's LSP removal tool.",
            "Do not delete DLLs by hand; a broken Winsock catalog can stop networking.",
        ),
    ),
    "lsa_protection": Guidance(
        key="lsa_protection",
        what="LSA protection (RunAsPPL) stops non-protected processes from reading the Local Security Authority.",
        why="It blocks the most common credential-dumping technique. Off is not a failure on every build, but on is better.",
        how=(
            "Open Registry Editor.",
            "Go to HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa.",
            "Add RunAsPPL (DWORD) = 1 and reboot.",
        ),
        command='reg add "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa" /v RunAsPPL /t REG_DWORD /d 1 /f',
    ),
    "autorun_policy": Guidance(
        key="autorun_policy",
        what="AutoRun decides whether inserted media launch something automatically.",
        why="USB sticks with an autorun payload were a classic infection route; Windows 11 disables it by policy.",
        how=("Leave the default alone. If this reports enabled, check Settings > Bluetooth & devices > AutoPlay.",),
    ),

    # ------------------------------------------------------------------
    # Defender
    # ------------------------------------------------------------------
    "defender_realtime": Guidance(
        key="defender_realtime",
        what="Real-time protection scans files the moment they are opened or written.",
        why="It is the single most important thing Defender does. Malware disables it first.",
        how=(
            "Open Windows Security > Virus & threat protection.",
            "Under 'Virus & threat protection settings', turn Real-time protection on.",
            "If the toggle is greyed out, run an elevated audit and check for a management policy.",
        ),
    ),
    "defender_service": Guidance(
        key="defender_service",
        what="The Defender antivirus service is not running.",
        why="With the service stopped, the machine has no active antivirus at all.",
        how=(
            "Open Services (services.msc) and start 'Microsoft Defender Antivirus Service'.",
            "If it will not start, check Windows Security for an error and run a Defender repair.",
        ),
    ),
    "defender_behaviour_monitor": Guidance(
        key="defender_behaviour_monitor",
        what="Behaviour monitoring watches what programs *do*, not just what they contain.",
        why="It catches fileless and never-seen-before malware that signatures miss.",
        how=("Windows Security > Virus & threat protection settings > turn behaviour monitoring on.",),
    ),
    "defender_ioav": Guidance(
        key="defender_ioav",
        what="IOAV scans files as they are downloaded and opened from email or the web.",
        why="Disabling it blinds Defender to the most common delivery path: the browser.",
        how=("Windows Security > Virus & threat protection settings > turn on 'Scan downloaded files and attachments'.",),
    ),
    "defender_tamper_protection": Guidance(
        key="defender_tamper_protection",
        what="Tamper protection stops other programs from changing Defender settings.",
        why="It is the difference between malware disabling your antivirus and failing to.",
        how=(
            "Windows Security > Virus & threat protection > Manage settings.",
            "Turn Tamper Protection on. It cannot be switched on from the registry.",
        ),
    ),
    "defender_signature_age": Guidance(
        key="defender_signature_age",
        what="The antivirus signature database is out of date.",
        why="New malware is invisible to old signatures.",
        how=(
            "Windows Security > Virus & threat protection > Check for updates.",
            "If it stays stale, check that Windows Update is working.",
        ),
        command="Update-MpSignature",
    ),
    "defender_exclusions": Guidance(
        key="defender_exclusions",
        what="Defender has been told to ignore specific files, folders, processes or extensions.",
        why=(
            "Legitimate exclusions exist, but adding them is also the first thing malware does so its "
            "files are never scanned. Review every entry."
        ),
        how=(
            "Open an elevated PowerShell.",
            "List them: Get-MpPreference | Select-Object -ExpandProperty ExclusionPath",
            "Remove ones you did not add: Remove-MpPreference -ExclusionPath '<path>'",
        ),
        command="Get-MpPreference | Select-Object ExclusionPath,ExclusionExtension,ExclusionProcess",
    ),
    "defender_pua": Guidance(
        key="defender_pua",
        what="Potentially unwanted application protection blocks adware and bundleware.",
        why="It is off by default in some builds and catches a lot of real-world junk.",
        how=("Windows Security > App & browser control > Reputation-based protection > turn on 'Block potentially unwanted apps'.",),
        command="Set-MpPreference -PUAProtection Enabled",
    ),
    "defender_asr": Guidance(
        key="defender_asr",
        what="Attack Surface Reduction rules block behaviours malware relies on (Office spawning PowerShell, script downloads, and so on).",
        why="ASR is free, local, and stops whole classes of attack before signature matching matters.",
        how=(
            "Windows Security > App & browser control > Exploit protection > Attack surface reduction.",
            "Enable the rules in Block mode, or deploy them with Intune/Group Policy.",
        ),
    ),
    "defender_cloud": Guidance(
        key="defender_cloud",
        what="Cloud-delivered protection sends file metadata to Microsoft for a second opinion.",
        why="It substantially improves detection of new malware.",
        how=("Windows Security > Virus & threat protection settings > turn on cloud-delivered protection and automatic sample submission.",),
    ),
    "defender_controlled_folder_access": Guidance(
        key="defender_controlled_folder_access",
        what="Controlled folder access blocks unauthorised programs from changing your Documents, Pictures and Desktop.",
        why="It is the strongest built-in defence against ransomware encryption.",
        how=("Windows Security > Virus & threat protection > Ransomware protection > Manage ransomware protection.",),
    ),
    "defender_recent_detections": Guidance(
        key="defender_recent_detections",
        what="Defender reported detections recently.",
        why="Even blocked malware tells you something tried to run.",
        how=("Windows Security > Protection history to see what was blocked and where it came from.",),
    ),

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------
    "unsigned_writable": Guidance(
        key="unsigned_writable",
        what="Something starts automatically from a folder your user account can write to, and its binary is not signed.",
        why=(
            "Auto-start plus user-writable plus unsigned is the shape of most user-level malware. "
            "It is not proof of anything, but it is exactly what a dropper looks like."
        ),
        how=(
            "Open the Persistence page and locate the entry in this finding.",
            "Check the signer and path: if you did not install it, use Disable (it is reversible).",
            "If you do not recognise the program at all, run a threat scan before disabling.",
        ),
    ),
    "unsigned": Guidance(
        key="unsigned",
        what="An auto-start entry points at a file with no digital signature.",
        why="Many legitimate small tools are unsigned, so this alone is only a prompt to look.",
        how=("Check the path and command in the finding. If it is software you installed, mark it as a false positive.",),
    ),
    "bad_signature": Guidance(
        key="bad_signature",
        what="A file has a signature, but it does not validate.",
        why="That usually means the file was modified after signing, which legitimate software never does.",
        how=(
            "Quarantine the file from the Findings page.",
            "Reinstall the program from its official installer.",
        ),
    ),
    "untrusted_signature": Guidance(
        key="untrusted_signature",
        what="The file is signed, but by a certificate your machine does not trust.",
        why="Self-signed certificates are cheap to make; this is a weak signal on its own.",
        how=("Check the publisher name. If you do not recognise it, treat the file with suspicion.",),
    ),
    "new_entry": Guidance(
        key="new_entry",
        what="An auto-start entry appeared that was not there during the previous scan.",
        why="Normal after installing or updating software. Not normal when you installed nothing.",
        how=(
            "Check the date and the program in the finding.",
            "If it matches something you installed, acknowledge it.",
            "If not, disable it (reversible) and run a threat scan.",
        ),
    ),
    "writable_but_signed": Guidance(
        key="writable_but_signed",
        what="A signed program starts automatically from a folder any user can write to.",
        why="The signature is genuine, but the file itself could be replaced by a lower-privileged process.",
        how=("Usually informational (installed per-user apps do this). Reinstall system-wide if you care.",),
    ),
    "lolbin_powershell_encoded": Guidance(
        key="lolbin_powershell_encoded",
        what="PowerShell is launching a base64-encoded command from an auto-start entry.",
        why="Encoding is how attackers hide what a command actually does. Legitimate installers rarely do this in a Run key.",
        how=(
            "Decode the command to see what it does (ask if unsure - do not just run it).",
            "Disable the auto-start entry and run a threat scan.",
        ),
    ),
    "lolbin_mshta_url": Guidance(
        key="lolbin_mshta_url",
        what="mshta.exe is loading a remote HTML application.",
        why="HTA files execute code with full user rights. This is a common dropper pattern.",
        how=("Disable the entry, then check the URL's domain against the threat scan results.",),
    ),
    "lolbin_regsvr32_scrobj": Guidance(
        key="lolbin_regsvr32_scrobj",
        what="regsvr32 is being used to run a scriptlet (the 'Squiblydoo' technique).",
        why="It bypasses application allow-listing and is almost never legitimate.",
        how=("Disable the entry and scan the machine.",),
    ),
    "lolbin_vssadmin_delete": Guidance(
        key="lolbin_vssadmin_delete",
        what="Volume shadow copies are being deleted from an auto-start entry.",
        why="This is ransomware's signature move: it removes your ability to restore encrypted files.",
        how=("Treat this as high priority: disconnect from the network and run a full scan.",),
    ),
    "orphaned": Guidance(
        key="orphaned",
        what="An auto-start entry points at a file that is no longer there.",
        why="Usually leftovers from uninstalled software. Occasionally it means something deleted its own binary.",
        how=("If you recognise the program, accept the change on the Changes page or disable the entry.",),
    ),
    "wmi_subscription": Guidance(
        key="wmi_subscription",
        what="A WMI permanent event subscription exists, so code can run when a trigger fires.",
        why="Windows ships one by default (SCM Event Log Filter). A *new* one is a serious persistence technique.",
        how=("Compare the name with the default. If it is not the SCM Event Log filter, investigate before deleting anything.",),
    ),
    "writable_shell_extension": Guidance(
        key="writable_shell_extension",
        what="An Explorer or COM extension loads from a folder a normal user can write to.",
        why="Whatever can write that file gets code execution inside Explorer.",
        how=("Identify the program, reinstall it if legitimate, otherwise quarantine the DLL.",),
    ),
    "ifeo_debugger": Guidance(
        key="ifeo_debugger",
        what="A debugger is attached to a system executable through Image File Execution Options.",
        why="Legitimate for debugging; also used to hijack a trusted program so it runs malware instead.",
        how=("Check the Debugger path. If you did not set it up, remove the key under HKLM\\...\\Image File Execution Options.",),
    ),
    "broad_extension_permissions": Guidance(
        key="broad_extension_permissions",
        what="A browser extension asks for powerful permissions (all sites, cookies, request interception, native messaging).",
        why="These are the permissions data-stealing extensions need. Ad blockers legitimately need some of them.",
        how=(
            "Open the browser's extension page and review this extension.",
            "If you do not actively use it, remove it.",
            "If you trust it, mark the finding as a false positive.",
        ),
    ),
    "notable_extension": Guidance(
        key="notable_extension",
        what="A browser extension requests broad access to the pages you visit.",
        why="Normal for an ad blocker; worth knowing about otherwise.",
        how=("Check you installed it deliberately. Remove anything you do not recognise.",),
    ),

    # ------------------------------------------------------------------
    # Threat scan
    # ------------------------------------------------------------------
    "ioc_hash": Guidance(
        key="ioc_hash",
        what="The file's SHA-256 appears in a threat-intel feed.",
        why="This is a direct match against known-bad files, not a heuristic.",
        how=(
            "Quarantine the file from the Findings page (it is encrypted and reversible).",
            "If it is software you need, reinstall it from the official source.",
            "Then run a full scan to see whether anything else arrived with it.",
        ),
    ),
    "yara": Guidance(
        key="yara",
        what="A YARA rule matched this file's content.",
        why="Rules describe patterns of malicious code or behaviour. Some rules also match legitimate tools.",
        how=(
            "Read the rule name and tags in the evidence.",
            "Check the file's signature and publisher.",
            "If it is software you use, mute the rule on the Threat scan page; otherwise quarantine.",
        ),
    ),
    "yara_memory": Guidance(
        key="yara_memory",
        what="A YARA rule matched inside the memory of a running process.",
        why="Fileless malware lives only in memory, so this can be the only trace of it.",
        how=(
            "Note the process name and rule.",
            "Run a full scan and check the process's auto-start entries.",
            "If the process is a legitimate tool with an embedded script engine, mark it as a false positive.",
        ),
    ),
    "ioc_ip": Guidance(
        key="ioc_ip",
        what="This machine has an open connection to an address on a threat-intel blocklist.",
        why="A live connection to a known command-and-control address is one of the strongest signals available.",
        how=(
            "Identify the process in the finding.",
            "Disconnect from the network if you do not recognise it.",
            "Scan the machine and review the process's persistence entries.",
        ),
    ),
    "ioc_domain": Guidance(
        key="ioc_domain",
        what="This machine recently resolved a domain that appears in a threat-intel feed.",
        why="Something asked for that name, which means something tried to reach it.",
        how=("Find which process made the lookup (check the DNS and network findings together) and scan.",),
    ),
    "new_endpoint": Guidance(
        key="new_endpoint",
        what="A process connected to an external address that has not been seen before.",
        why="Informational: new destinations are normal, but a new one right after a suspicious file appears is worth checking.",
        how=("If you recognise the process and service, ignore it. Otherwise check the process's signature and origin.",),
    ),
    "file_malicious": Guidance(
        key="file_malicious",
        what="The file checker concluded this file is malicious (feed hit or three or more engines).",
        why="Multiple independent detections or a known-malware record is about as certain as this gets.",
        how=("Quarantine it, then check whether it was ever run (Event logs page).",),
    ),
    "file_suspicious": Guidance(
        key="file_suspicious",
        what="Something about this file is off: a broken signature, or one or two engines flagged it.",
        why="Often a false positive, but worth confirming before you run it.",
        how=("Upload nothing; instead check the publisher and where you got the file. Quarantine if unsure.",),
    ),

    # ------------------------------------------------------------------
    # Network
    # ------------------------------------------------------------------
    "new_device": Guidance(
        key="new_device",
        what="A device joined your local network for the first time.",
        why="Usually a phone, a guest, or an IoT gadget. It is how you would notice an unexpected device.",
        how=(
            "Identify it by vendor and open ports on the Network page.",
            "Give it a name and mark it trusted so it stops being reported.",
            "If you cannot identify it, change your Wi-Fi password and check the router's client list.",
        ),
    ),
    "risky_ports": Guidance(
        key="risky_ports",
        what="A device exposes remote-access or file-sharing ports (Telnet, SMB, RDP, VNC).",
        why="On a PC you control this may be intentional. On a camera, TV or plug it usually means weak firmware.",
        how=(
            "Open the device's own settings and disable the service you do not use.",
            "For cameras and IoT, update the firmware and change the default password.",
            "If it is your own PC and you need the port, mark the device trusted.",
        ),
    ),
    "vendor_changed": Guidance(
        key="vendor_changed",
        what="The same MAC address is now reported with a different manufacturer.",
        why="Either the vendor database changed or a device is spoofing a MAC address.",
        how=("Confirm the device is still the one you expect. If not, investigate it on the router.",),
    ),

    # ------------------------------------------------------------------
    # Change watcher
    # ------------------------------------------------------------------
    "modified": Guidance(
        key="modified",
        what="A file you asked the app to watch changed.",
        why="For the hosts file or a PowerShell profile, a change is how persistence is installed.",
        how=(
            "Open the file and check what changed.",
            "If you made the change, press Accept to update the baseline.",
            "If not, restore it and scan the machine.",
        ),
    ),
    "added": Guidance(
        key="added",
        what="A new file appeared in a watched folder.",
        why="Watched folders are the ones attackers use for startup and redirection tricks.",
        how=("Check what the file is. Accept it if you put it there.",),
    ),
    "removed": Guidance(
        key="removed",
        what="A watched file disappeared.",
        why="Could be a cleanup, could be something hiding evidence (the hosts file, a profile script).",
        how=("Confirm you removed it. If not, restore it from backup and scan.",),
    ),

    # ------------------------------------------------------------------
    # Event logs
    # ------------------------------------------------------------------
    "log_cleared": Guidance(
        key="log_cleared",
        what="The Windows Security event log was cleared.",
        why="This is anti-forensics: wiping the log removes the record of what happened before it.",
        how=(
            "Ask yourself whether you or a cleanup tool did this.",
            "If not, treat the machine as potentially compromised: run a full elevated audit and a full scan.",
        ),
    ),
    "service_installed": Guidance(
        key="service_installed",
        what="A new Windows service was installed.",
        why="Services run at boot with high privilege, which makes them a persistence target. Most 7045 events are normal installs.",
        how=("Check the service name and binary path in the evidence, and confirm it matches software you installed.",),
    ),
    "account_created": Guidance(
        key="account_created",
        what="A local user account was created.",
        why="Attackers add accounts to keep access after a reboot.",
        how=("Open Local Users and Groups (lusrmgr.msc) and remove any account you did not create.",),
    ),
    "admin_group_changed": Guidance(
        key="admin_group_changed",
        what="A member was added to a privileged local group.",
        why="Adding an account to Administrators is privilege escalation.",
        how=("Check the member in lusrmgr.msc and remove it if you did not add it.",),
    ),
    "task_created": Guidance(
        key="task_created",
        what="A scheduled task was created.",
        why="Scheduled tasks are a common way to survive reboots. Cross-check the Persistence page.",
        how=("Open Task Scheduler, find the task and check its action and author.",),
    ),
    "task_deleted": Guidance(
        key="task_deleted",
        what="A scheduled task was deleted.",
        why="Expected after uninstalling software; otherwise it can mean something is removing its tracks.",
        how=("Confirm you or an installer did this. If not, look for what was deleted.",),
    ),
    "sysmon_shell_from_office": Guidance(
        key="sysmon_shell_from_office",
        what="Sysmon caught a program starting from a temporary or download folder, or a document "
        "reader/browser launching a shell.",
        why=(
            "Documents and web pages should not start PowerShell or cmd. That chain is how a "
            "malicious attachment or drive-by download gets code running."
        ),
        how=(
            "Open the finding's evidence: it names the child process, the parent and the command line.",
            "If you did not open a document or page at that time, treat it as suspicious.",
            "Quarantine the parent file (usually in Downloads) and run a full scan.",
        ),
    ),

    # ------------------------------------------------------------------
    # Listening ports on this PC
    # ------------------------------------------------------------------
    "listener_backdoor_port": Guidance(
        key="listener_backdoor_port",
        what="A program on this PC is accepting connections on a port commonly used by remote-shell tools.",
        why=(
            "Ports such as 4444 and 31337 are defaults in backdoors and reverse-shell examples. "
            "Some legitimate software uses them too, so the process matters more than the number."
        ),
        how=(
            "Check the process and its path in the finding.",
            "If you did not install it, quarantine the binary and run a full scan.",
            "If it is a development tool you started deliberately, mark the finding as a false positive.",
        ),
    ),
    "listener_user_writable": Guidance(
        key="listener_user_writable",
        what="A program running from a folder any user can write to is accepting network connections.",
        why="Anything that can replace that file gets code execution with the network already open.",
        how=(
            "Identify the program from the path.",
            "If you did not install it, quarantine it and scan.",
            "If it belongs to software you use, reinstall it system-wide so it lives in Program Files.",
        ),
    ),
    "listener_unsigned_exposed": Guidance(
        key="listener_unsigned_exposed",
        what="An unsigned program is listening on an address reachable from the network.",
        why="Unsigned software on an unexpected port is the shape of a listener planted by malware.",
        how=(
            "Check the process, path and port.",
            "Stop the process, quarantine the binary, and run a full scan.",
        ),
    ),
    "listener_new": Guidance(
        key="listener_new",
        what="A program started accepting network connections since the previous scan.",
        why="Normal after launching an app or a service. Worth a look when you did not start anything.",
        how=(
            "Identify the process and port.",
            "If you recognise it, ignore this finding; it is informational.",
        ),
    ),

    # ------------------------------------------------------------------
    # Software updates
    # ------------------------------------------------------------------
    "software_updates": Guidance(
        key="software_updates",
        what="Applications installed on this PC have a newer version available in winget.",
        why=(
            "Old versions accumulate bug fixes and security fixes. winget can read the installed "
            "and current versions, so this list is a fact rather than a guess. Out of date is "
            "still not the same as compromised."
        ),
        how=(
            "Open the Software page to see the apps and their package IDs.",
            "Update from the vendor, or press Update on the Software page (winget, after a "
            "confirmation). Updates are not reversible from the app.",
            "Uninstall games and launchers you no longer use - fewer old programs is the cheapest fix.",
        ),
    ),

    # ------------------------------------------------------------------
    # OTX direct lookups
    # ------------------------------------------------------------------
    "otx_known_peer": Guidance(
        key="otx_known_peer",
        what="AlienVault OTX has one or more community pulses for a destination this PC talked to.",
        why=(
            "Pulses are contributed by researchers and can describe malware, phishing or scanning. "
            "They are a useful lead, but shared addresses and stale pulses exist, so a hit is not "
            "proof that the process is malicious."
        ),
        how=(
            "Open the World map and find the peer in 'Recent peers'; the pulse names and tags are "
            "in its OTX cell.",
            "Identify the process talking to it. A browser or Windows component to a CDN can be a "
            "false positive; an unfamiliar process deserves a file check.",
            "Use 'Check with ThreatHunter' on the process's binary and run a full scan if it is unknown.",
            "Mark the finding as a false positive if the process and destination are expected.",
        ),
    ),
    "otx_known_domain": Guidance(
        key="otx_known_domain",
        what="AlienVault OTX has one or more community pulses for a domain this PC resolved.",
        why=(
            "DNS history shows what this machine looked up, but not which program did it. A pulse "
            "is a lead: domains are shared, sinkholed and sometimes listed after they expire."
        ),
        how=(
            "Open Observed domains and check the first-seen time, resolved IPs and pulse names.",
            "Correlate with the process: run a threat scan and look at the DNS/network findings.",
            "If you do not recognise the domain, check the resolved address's country and the "
            "process that was active at that time.",
        ),
    ),

    # ------------------------------------------------------------------
    # Ransomware canary
    # ------------------------------------------------------------------
    "ransomware_note": Guidance(
        key="ransomware_note",
        what="A file named like a ransom note appeared in a watched folder.",
        why=(
            "Ransomware drops a text file explaining how to pay. Seeing one means files in that "
            "folder have probably already been encrypted."
        ),
        how=(
            "Disconnect from the network immediately - encryption often continues over shares.",
            "Do not reboot: memory may still hold the key.",
            "Photograph the note, check which folders are affected, and restore from a backup.",
            "If you have no backup, the files are usually not recoverable without paying; report it.",
        ),
    ),
    "ransomware_extension": Guidance(
        key="ransomware_extension",
        what="Files in a watched folder were renamed with a ransomware extension (.locked, .encrypted…).",
        why="That rename is the moment the original file was replaced with encrypted content.",
        how=(
            "Disconnect from the network and leave the machine running.",
            "Identify the process doing the renaming from the change watcher's evidence.",
            "Restore the folder from a backup taken before this happened.",
        ),
    ),
    "ransomware_burst": Guidance(
        key="ransomware_burst",
        what="A large number of files changed in a watched folder within one scan.",
        why=(
            "Encryption touches everything at once. Legitimate causes exist - extracting an "
            "archive, syncing a folder, installing software - so compare with what you were doing."
        ),
        how=(
            "If you were not copying, extracting or installing anything, treat it as an incident.",
            "Disconnect the network and check for ransom notes or renamed files.",
            "Restore from backup if the contents are damaged.",
        ),
    ),
    "failed_logons": Guidance(
        key="failed_logons",
        what="More than ten failed logons were recorded in the last week.",
        why="Could be a mistyped password, could be someone guessing.",
        how=("Open Event Viewer > Windows Logs > Security and look at event 4625 for the source address.",),
    ),

    # ------------------------------------------------------------------
    # Accounts
    # ------------------------------------------------------------------
    "breach": Guidance(
        key="breach",
        what="This email address appears in a known data breach.",
        why="Breached credentials get reused by attackers within hours, especially if you reuse passwords.",
        how=(
            "Change the password on the breached service.",
            "Change it anywhere you reused it.",
            "Turn on two-factor authentication.",
        ),
        reference="https://haveibeenpwned.com/",
    ),
}

#: Fallbacks for reasons that share a shape (18 LOLBin rules, several defender checks).
_PREFIX_GUIDANCE: dict[str, str] = {
    "lolbin_": "lolbin_powershell_encoded",
    "defender_disable_": "defender_realtime",
}


def for_key(key: str | None, *, module: str | None = None) -> Guidance | None:
    """Look up guidance by key, then by prefix, then fall back per module."""
    if key:
        exact = GUIDANCE.get(key)
        if exact is not None:
            return exact
        for prefix, target in _PREFIX_GUIDANCE.items():
            if key.startswith(prefix):
                return GUIDANCE[target]
        # Stripped variants ("oracle_risky_ports", "modified:..." etc.)
        for candidate in key.split(":"):
            if candidate in GUIDANCE:
                return GUIDANCE[candidate]

    if module:
        for candidate in (f"{module}_default", module):
            if candidate in GUIDANCE:
                return GUIDANCE[candidate]
    return None
