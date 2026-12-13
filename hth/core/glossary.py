"""Plain-language definitions for the terms the app uses.

This is deliberately a page, not an "explain simply" mode: duplicating every
guidance card in two voices is a maintenance trap. Short definitions beside the
technical words are the cheaper 80%.
"""

from __future__ import annotations

TERMS: dict[str, str] = {
    "ASN": "Autonomous System Number: the identifier for a network operator (an ISP, a cloud provider). It helps tell whether two addresses belong to the same organisation.",
    "ASR": "Attack Surface Reduction: a set of Microsoft Defender rules that block common malware behaviours, such as Office starting PowerShell.",
    "ATT&CK": "MITRE ATT&CK is a public catalogue of how real attackers work, grouped into techniques with IDs such as T1547.001. A tag on a finding says which technique it resembles.",
    "Baseline": "A snapshot of the normal state - files, auto-starts, devices - taken on the first scan. Later scans compare against it so only changes are reported.",
    "C2": "Command and Control: the server an attacker uses to send instructions to malware. A connection to a known C2 address is serious.",
    "CIS": "Center for Internet Security. The CIS Windows 11 benchmark is a checklist of hardening settings; this app scores a Level 1 subset of it.",
    "CVE": "Common Vulnerabilities and Exposures: a public ID for one specific software flaw. This app does not map installed software to CVEs because that mapping is unreliable.",
    "DNS": "Domain Name System: turns names such as example.com into IP addresses. The app reads a snapshot of the Windows cache; it does not run a DNS server.",
    "DoH": "DNS over HTTPS: the browser sends DNS queries through an encrypted web connection. It can leave the Windows DNS cache empty, so local DNS history may show nothing.",
    "EDR": "Endpoint Detection and Response: enterprise software that watches a machine continuously. This app is not an EDR; it takes snapshots on demand.",
    "False positive": "A finding that looks suspicious but is actually expected. Marking it false positive also allow-lists the file or indicator so future scans skip it.",
    "Hash": "A fingerprint of a file's contents (SHA-256 here). Two files with the same hash are byte-for-byte identical; the app sends only the hash to reputation services.",
    "IOC": "Indicator of Compromise: an address, domain or file hash known to be associated with malicious activity.",
    "LLMNR": "Link-Local Multicast Name Resolution: a fallback way Windows finds names on the local network. It can be spoofed, so disabling it is a common hardening step.",
    "LOLBin": "Living-off-the-Land Binary: a legitimate Windows program (PowerShell, certutil, mshta…) that attackers abuse because it is already installed and often trusted.",
    "Persistence": "Any mechanism that makes a program start again automatically: Run keys, services, scheduled tasks, WMI subscriptions, Startup folders.",
    "PUA": "Potentially Unwanted Application: software that is not malware but is unwanted, such as bundled adware or aggressive optimisers.",
    "Quarantine": "Moving a file into an encrypted, non-executable store and removing the original. It can be restored; nothing is deleted.",
    "RAT": "Remote Access Trojan: malware that gives someone remote control of the machine, often by opening a listening port or calling out to a C2.",
    "Severity": "How much attention a finding deserves. High means credible danger; Medium needs investigation; Low is a nudge; Info is context with no action implied.",
    "Signature": "A cryptographic publisher signature on a program (Authenticode). A valid signature means the file has not changed since the publisher signed it - not that it is safe.",
    "SNI": "Server Name Indication: the hostname a browser reveals during the TLS handshake. This app does not inspect TLS, so it never sees the page name.",
    "YARA": "A pattern-matching language for files. A YARA rule describes suspicious bytes or strings; a match is a lead that still needs a human decision.",
}
