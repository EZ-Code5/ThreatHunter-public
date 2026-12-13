"""The normalised shape every auto-start source produces.

All sources - registry, scheduled tasks, services, WMI subscriptions, browser
extensions - return :class:`PersistenceEntry` items. Everything downstream
(signature resolution, diffing, flagging, storage) is source-agnostic.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

# Canonical location identifiers used in findings and in the UI filter.
LOC_RUN = "run"
LOC_STARTUP = "startup"
LOC_TASK = "scheduled_task"
LOC_SERVICE = "service"
LOC_WMI = "wmi_subscription"
LOC_WINLOGON = "winlogon"
LOC_IFEO = "ifeo"
LOC_APPINIT = "appinit"
LOC_ACTIVESETUP = "active_setup"
LOC_SHELLEXT = "shell_ext"
LOC_COM = "com_hijack"
LOC_EXTENSION = "browser_extension"
LOC_BOOTEXEC = "boot_execute"
LOC_NETSH = "netsh_helper"
LOC_SECPROV = "security_provider"
LOC_SHELLRUN = "shell_run"
LOC_PRINTMON = "print_monitor"
LOC_LSAPKG = "lsa_package"
LOC_NATIVE = "native_messaging"

LOCATION_LABELS: dict[str, str] = {
    LOC_RUN: "Registry Run key",
    LOC_STARTUP: "Startup folder",
    LOC_TASK: "Scheduled task",
    LOC_SERVICE: "Windows service",
    LOC_WMI: "WMI subscription",
    LOC_WINLOGON: "Winlogon",
    LOC_IFEO: "Image File Execution Options",
    LOC_APPINIT: "AppInit_DLLs",
    LOC_ACTIVESETUP: "Active Setup",
    LOC_SHELLEXT: "Shell extension",
    LOC_COM: "COM hijack",
    LOC_EXTENSION: "Browser extension",
    LOC_BOOTEXEC: "Boot execute",
    LOC_NETSH: "netsh helper DLL",
    LOC_SECPROV: "Security provider",
    LOC_SHELLRUN: "Shell policy Run key",
    LOC_PRINTMON: "Print monitor",
    LOC_LSAPKG: "LSA package",
    LOC_NATIVE: "Native messaging host",
}


@dataclass(slots=True)
class PersistenceEntry:
    """One auto-start artefact, before signature enrichment and diffing."""

    location: str
    name: str
    command: str = ""
    key_path: str | None = None
    resolved_path: str | None = None
    enabled: bool = True
    raw: dict[str, Any] = field(default_factory=dict)
    # Filled in by hth.collectors.persistence.store
    entry_key: str = ""
    sha256: str | None = None
    signer: str | None = None
    sig_status: str | None = None

    def identity(self) -> str:
        """Stable identity across scans, independent of display name casing."""
        parts = [self.location, (self.key_path or "").lower(), self.name.lower()]
        return "|".join(parts)

    def compute_entry_key(self) -> str:
        if not self.entry_key:
            self.entry_key = hashlib.sha256(self.identity().encode()).hexdigest()[:32]
        return self.entry_key

    @property
    def location_label(self) -> str:
        return LOCATION_LABELS.get(self.location, self.location)
