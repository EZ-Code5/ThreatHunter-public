"""Additional auto-start surfaces: Winlogon, IFEO, AppInit, Active Setup,
BootExecute, security providers, netsh helpers, shell extensions and HKCU COM
hijack candidates.

These are the places AutoRuns shows and most home users never look at. Each
reader is independent and returns ``[]`` on failure.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ...core.winapi import registry
from .commandline import resolve_executable
from .models import (
    LOC_ACTIVESETUP,
    LOC_APPINIT,
    LOC_BOOTEXEC,
    LOC_COM,
    LOC_IFEO,
    LOC_LSAPKG,
    LOC_NATIVE,
    LOC_NETSH,
    LOC_PRINTMON,
    LOC_SECPROV,
    LOC_SHELLEXT,
    LOC_WINLOGON,
    PersistenceEntry,
)

_WINLOGON_KEY = r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon"
_WINLOGON_VALUES = ("Shell", "Userinit", "Taskman", "AppSetup", "VmApplet")
_IFEO_KEY = r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
_APPINIT_KEYS = (
    ("HKLM", r"Software\Microsoft\Windows NT\CurrentVersion\Windows"),
    ("HKLM", r"Software\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows"),
)
_ACTIVE_SETUP_KEY = r"Software\Microsoft\Active Setup\Installed Components"
_SESSION_MANAGER = r"SYSTEM\CurrentControlSet\Control\Session Manager"
_SECURITY_PROVIDERS = r"SYSTEM\CurrentControlSet\Control\SecurityProviders"
_PRINT_MONITORS = r"SYSTEM\CurrentControlSet\Control\Print\Monitors"
_LSA = r"SYSTEM\CurrentControlSet\Control\Lsa"
_NATIVE_KEYS = (
    ("HKCU", r"Software\Google\Chrome\NativeMessagingHosts", "Chrome"),
    ("HKLM", r"Software\Google\Chrome\NativeMessagingHosts", "Chrome"),
    ("HKCU", r"Software\Microsoft\Edge\NativeMessagingHosts", "Edge"),
    ("HKLM", r"Software\Microsoft\Edge\NativeMessagingHosts", "Edge"),
    ("HKCU", r"Software\Mozilla\NativeMessagingHosts", "Firefox"),
    ("HKLM", r"Software\Mozilla\NativeMessagingHosts", "Firefox"),
)
_SHELL_OVERLAY = r"Software\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers"
_APPROVED_EXT = r"Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved"


def _entry(
    location: str,
    name: str,
    command: str,
    key_path: str,
    *,
    raw: dict[str, Any] | None = None,
    enabled: bool = True,
) -> PersistenceEntry:
    return PersistenceEntry(
        location=location,
        key_path=key_path,
        name=name,
        command=command,
        resolved_path=resolve_executable(command) if command else None,
        enabled=enabled,
        raw=raw or {},
    )


# --------------------------------------------------------------------------
# Individual surfaces
# --------------------------------------------------------------------------


def _winlogon() -> list[PersistenceEntry]:
    entries: list[PersistenceEntry] = []
    for value_name in _WINLOGON_VALUES:
        value = registry.read_value("HKLM", _WINLOGON_KEY, value_name)
        if value is None or not isinstance(value.value, str) or not value.value.strip():
            continue
        entries.append(
            _entry(
                LOC_WINLOGON,
                value_name,
                value.value,
                f"HKLM\\{_WINLOGON_KEY}",
                raw={"winlogon_value": value_name, "hive": "HKLM", "value_name": value_name},
            )
        )

    notify_path = f"{_WINLOGON_KEY}\\Notify"
    for subkey in registry.subkey_names("HKLM", notify_path):
        dll = registry.read_value("HKLM", f"{notify_path}\\{subkey}", "DllName")
        command = str(dll.value) if dll is not None and isinstance(dll.value, str) else ""
        entries.append(
            _entry(
                LOC_WINLOGON,
                f"Notify\\{subkey}",
                command or subkey,
                f"HKLM\\{notify_path}\\{subkey}",
                raw={"winlogon_value": "Notify", "hive": "HKLM", "value_name": subkey},
            )
        )
    return entries


def _ifeo() -> list[PersistenceEntry]:
    entries: list[PersistenceEntry] = []
    for subkey in registry.subkey_names("HKLM", _IFEO_KEY):
        debugger = registry.read_value("HKLM", f"{_IFEO_KEY}\\{subkey}", "Debugger")
        if debugger is None or not isinstance(debugger.value, str) or not debugger.value.strip():
            continue
        entries.append(
            _entry(
                LOC_IFEO,
                subkey,
                debugger.value,
                f"HKLM\\{_IFEO_KEY}\\{subkey}",
                raw={"image": subkey, "hive": "HKLM"},
            )
        )
    return entries


def _appinit() -> list[PersistenceEntry]:
    entries: list[PersistenceEntry] = []
    for hive, key in _APPINIT_KEYS:
        dlls = registry.read_value(hive, key, "AppInit_DLLs")
        loader = registry.read_value(hive, key, "LoadAppInit_DLLs")
        enabled = True
        if loader is not None:
            try:
                enabled = int(loader.value) == 1
            except (TypeError, ValueError):
                enabled = True
        if dlls is None or not isinstance(dlls.value, str):
            continue
        for dll in [part.strip() for part in dlls.value.replace(",", " ").split() if part.strip()]:
            entries.append(
                _entry(
                    LOC_APPINIT,
                    dll,
                    dll,
                    f"{hive}\\{key}",
                    enabled=enabled,
                    raw={
                        "hive": hive,
                        "value_name": "AppInit_DLLs",
                        "load_appinit": enabled,
                        "loader_value": loader.value if loader is not None else None,
                    },
                )
            )
    return entries


def _active_setup() -> list[PersistenceEntry]:
    entries: list[PersistenceEntry] = []
    for subkey in registry.subkey_names("HKLM", _ACTIVE_SETUP_KEY):
        stub = registry.read_value("HKLM", f"{_ACTIVE_SETUP_KEY}\\{subkey}", "StubPath")
        if stub is None or not isinstance(stub.value, str) or not stub.value.strip():
            continue
        entries.append(
            _entry(
                LOC_ACTIVESETUP,
                subkey,
                stub.value,
                f"HKLM\\{_ACTIVE_SETUP_KEY}\\{subkey}",
                raw={"component": subkey, "hive": "HKLM"},
            )
        )
    return entries


def _boot_execute() -> list[PersistenceEntry]:
    value = registry.read_value("HKLM", _SESSION_MANAGER, "BootExecute")
    if value is None or not isinstance(value.value, list):
        return []
    return [
        _entry(
            LOC_BOOTEXEC,
            "BootExecute",
            str(command),
            f"HKLM\\{_SESSION_MANAGER}",
            raw={"hive": "HKLM", "value_name": "BootExecute"},
        )
        for command in value.value
        if str(command).strip()
    ]


def _security_providers() -> list[PersistenceEntry]:
    value = registry.read_value("HKLM", _SECURITY_PROVIDERS, "SecurityProviders")
    if value is None or not isinstance(value.value, str):
        return []
    providers = [part.strip() for part in value.value.split(",") if part.strip()]
    return [
        _entry(
            LOC_SECPROV,
            provider,
            provider,
            f"HKLM\\{_SECURITY_PROVIDERS}",
            raw={"hive": "HKLM", "value_name": "SecurityProviders"},
        )
        for provider in providers
    ]


def _system_dll(name: str) -> str | None:
    """Resolve a DLL named by a print monitor or LSA package value."""
    text = os.path.expandvars(name.strip().strip('"'))
    if not text:
        return None
    candidate = Path(text)
    names = [candidate.name]
    if candidate.suffix.lower() != ".dll":
        names.append(f"{candidate.name}.dll")
    if candidate.is_absolute():
        return str(candidate) if candidate.is_file() else None

    windows = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    directories = (
        windows / "System32",
        windows / "System32" / "spool" / "drivers" / "x64" / "3",
        windows / "System32" / "spool" / "drivers" / "x64" / "4",
        windows / "SysWOW64",
        windows / "SysWOW64" / "spool" / "drivers" / "w32x86" / "3",
    )
    for filename in names:
        for directory in directories:
            path = directory / filename
            if path.is_file():
                return str(path)
    return None


def _print_monitors() -> list[PersistenceEntry]:
    """Print monitors load a DLL into the spooler on every print operation.

    Windows ships several, so the first scan is a baseline; a new monitor (or one
    pointing outside the driver store) is the signal.
    """
    entries: list[PersistenceEntry] = []
    for subkey in registry.subkey_names("HKLM", _PRINT_MONITORS):
        key_path = f"{_PRINT_MONITORS}\\{subkey}"
        values = {value.name: value.value for value in registry.read_values("HKLM", key_path)}
        driver = str(values.get("Driver") or "").strip()
        resolved = _system_dll(driver) if driver else None
        entries.append(
            _entry(
                LOC_PRINTMON,
                subkey.strip(),
                resolved or driver,
                f"HKLM\\{key_path}",
                raw={
                    "hive": "HKLM",
                    "driver": driver,
                    "monitor": subkey.strip(),
                },
            )
        )
    return entries


def _lsa_packages() -> list[PersistenceEntry]:
    """Security, authentication and notification packages loaded by LSASS."""
    entries: list[PersistenceEntry] = []
    for value_name in (
        "Security Packages",
        "Authentication Packages",
        "Notification Packages",
    ):
        value = registry.read_value("HKLM", _LSA, value_name)
        if value is None:
            continue
        raw_packages = value.value if isinstance(value.value, (list, tuple)) else [value.value]
        for item in raw_packages:
            package = str(item).strip().strip('"').strip()
            if not package:
                continue
            resolved = _system_dll(package)
            entries.append(
                _entry(
                    LOC_LSAPKG,
                    f"{value_name}: {package}",
                    resolved or package,
                    f"HKLM\\{_LSA}",
                    raw={
                        "hive": "HKLM",
                        "value_name": value_name,
                        "package": package,
                        "resolved": resolved,
                    },
                )
            )
    return entries


def _manifest_executable(manifest: str) -> str | None:
    """Read the executable path from a Chrome/Edge/Firefox native-host manifest."""
    try:
        data = json.loads(Path(manifest).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    value = str(data.get("path") or "").strip()
    if not value:
        return None
    value = os.path.expandvars(value)
    if not os.path.isabs(value):
        value = str(Path(manifest).parent / value)
    return os.path.normpath(value)


def _native_messaging_hosts() -> list[PersistenceEntry]:
    entries: list[PersistenceEntry] = []
    for hive, key, browser in _NATIVE_KEYS:
        for subkey in registry.subkey_names(hive, key):
            key_path = f"{key}\\{subkey}"
            value = registry.read_value(hive, key_path, "")
            if value is None or not isinstance(value.value, str) or not value.value.strip():
                continue
            manifest = os.path.expandvars(value.value.strip().strip('"'))
            executable = _manifest_executable(manifest)
            entries.append(
                _entry(
                    LOC_NATIVE,
                    subkey.strip(),
                    executable or manifest,
                    f"{hive}\\{key_path}",
                    raw={
                        "hive": hive,
                        "browser": browser,
                        "manifest": manifest,
                        "executable": executable,
                    },
                )
            )
    return entries


def _netsh_helpers() -> list[PersistenceEntry]:
    entries: list[PersistenceEntry] = []
    for value in registry.read_values("HKLM", "Software\\Microsoft\\NetSh"):
        if not isinstance(value.value, str) or not value.value.strip():
            continue
        entries.append(
            _entry(
                LOC_NETSH,
                value.name,
                value.value,
                "HKLM\\Software\\Microsoft\\NetSh",
                raw={"hive": "HKLM", "value_name": value.name},
            )
        )
    return entries


def _resolve_clsid(clsid: str) -> str | None:
    for hive in ("HKLM", "HKCU"):
        value = registry.read_value(hive, f"Software\\Classes\\CLSID\\{clsid}\\InprocServer32", "")
        if value is not None and isinstance(value.value, str) and value.value.strip():
            return os.path.expandvars(value.value.strip().strip('"'))
    return None


def _shell_overlays() -> list[PersistenceEntry]:
    entries: list[PersistenceEntry] = []
    for hive in ("HKLM", "HKCU"):
        for subkey in registry.subkey_names(hive, _SHELL_OVERLAY):
            overlay_name = subkey.strip()
            clsid_value = registry.read_value(hive, f"{_SHELL_OVERLAY}\\{subkey}", "")
            clsid = (
                str(clsid_value.value).strip()
                if clsid_value is not None and isinstance(clsid_value.value, str)
                else ""
            )
            server = _resolve_clsid(clsid) if clsid else None
            entries.append(
                _entry(
                    LOC_SHELLEXT,
                    overlay_name,
                    server or f"CLSID {clsid}",
                    f"{hive}\\{_SHELL_OVERLAY}\\{subkey}",
                    raw={"clsid": clsid, "hive": hive, "server": server, "kind": "overlay"},
                )
            )
    return entries


def _approved_shell_extensions() -> list[PersistenceEntry]:
    entries: list[PersistenceEntry] = []
    for value in registry.read_values("HKLM", _APPROVED_EXT):
        clsid = value.name if value.name != "(Default)" else ""
        if not clsid:
            continue
        server = _resolve_clsid(clsid)
        description = value.value if isinstance(value.value, str) else ""
        entries.append(
            _entry(
                LOC_SHELLEXT,
                description or clsid,
                server or f"CLSID {clsid}",
                f"HKLM\\{_APPROVED_EXT}",
                raw={"clsid": clsid, "hive": "HKLM", "server": server, "kind": "approved"},
            )
        )
    return entries


def _com_hijack_candidates() -> list[PersistenceEntry]:
    """HKCU COM servers only, filtered to what is actually suspicious.

    Enumerating every CLSID would produce thousands of legitimate rows, so only
    servers whose DLL is missing or that live in a user-writable folder are
    kept.
    """
    entries: list[PersistenceEntry] = []
    base = "Software\\Classes\\CLSID"
    for clsid in registry.subkey_names("HKCU", base):
        value = registry.read_value("HKCU", f"{base}\\{clsid}\\InprocServer32", "")
        if value is None or not isinstance(value.value, str) or not value.value.strip():
            continue
        dll = os.path.expandvars(value.value.strip().strip('"'))
        lowered = "\\" + dll.replace("/", "\\").lower()
        writable = any(
            marker in lowered
            for marker in (
                "\\appdata\\",
                "\\temp\\",
                "\\programdata\\",
                "\\users\\",
            )
        )
        missing = not Path(dll).exists()
        if not (writable or missing):
            continue
        entries.append(
            _entry(
                LOC_COM,
                f"HKCU\\{base}\\{clsid}",
                dll,
                f"HKCU\\{base}\\{clsid}\\InprocServer32",
                raw={
                    "clsid": clsid,
                    "hive": "HKCU",
                    "hijack_candidate": True,
                    "missing": missing,
                    "user_writable": writable,
                },
            )
        )
    return entries


_READERS: list[tuple[str, Callable[[], list[PersistenceEntry]]]] = [
    ("winlogon", _winlogon),
    ("ifeo", _ifeo),
    ("appinit", _appinit),
    ("active_setup", _active_setup),
    ("boot_execute", _boot_execute),
    ("security_providers", _security_providers),
    ("lsa_packages", _lsa_packages),
    ("native_messaging", _native_messaging_hosts),
    ("print_monitors", _print_monitors),
    ("netsh_helpers", _netsh_helpers),
    ("shell_overlays", _shell_overlays),
    ("approved_shell_extensions", _approved_shell_extensions),
    ("com_hijack", _com_hijack_candidates),
]


def enumerate_entries(ctx: Any) -> list[PersistenceEntry]:
    """Run every reader, isolating failures."""
    entries: list[PersistenceEntry] = []
    for name, reader in _READERS:
        try:
            found = reader()
        except Exception as exc:  # noqa: BLE001 - a single bad key must not stop the scan
            ctx.note(f"autoruns reader {name} failed: {type(exc).__name__}: {exc}")
            continue
        entries.extend(found)
    return entries
