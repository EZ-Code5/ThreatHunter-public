"""Winsock catalog / LSP provider inspection.

Windows keeps the installed transport and namespace providers under
``HKLM\\SYSTEM\\CurrentControlSet\\Services\\Winsock2\\Parameters``. A layered
service provider (LSP) or namespace provider loads a DLL into every process that
uses Winsock, so a user-writable, unsigned or non-system provider is a real
persistence and traffic-interception signal.

Read-only: this collector only opens registry keys and reads DLL paths.
"""

from __future__ import annotations

import os
from typing import Any

from ..core.findings import resolve_clean_check
from ..core.models import CollectorContext, CollectorResult, RawFinding
from ..core.signatures import resolve as resolve_signatures
from ..core.winapi import registry
from .common import state_finding, upsert_state

MODULE = "winsock"
CHECK = "winsock_provider"
BASE = r"SYSTEM\CurrentControlSet\Services\Winsock2\Parameters"


def _path_from_packed(blob: bytes) -> str:
    """The provider DLL path is the first NUL-terminated string in the item."""
    end = blob.find(b"\x00")
    raw = blob[:end] if end > 0 else blob
    return raw.decode("ascii", errors="replace").strip().strip('"')


def _protocol_entries() -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []
    for arch in ("Catalog_Entries", "Catalog_Entries64"):
        path = f"{BASE}\\Protocol_Catalog9\\{arch}"
        for name in registry.subkey_names("HKLM", path):
            subkey = f"{path}\\{name}"
            packed = registry.read_value("HKLM", subkey, "PackedCatalogItem")
            label = registry.read_value("HKLM", subkey, "ProtocolName")
            if packed is None or not isinstance(packed.value, (bytes, bytearray)):
                continue
            entries.append(
                {
                    "catalog": "Protocol_Catalog9",
                    "architecture": arch,
                    "entry": name,
                    "name": str(label.value) if label is not None else name,
                    "path": _path_from_packed(bytes(packed.value)),
                }
            )
    return entries


def _namespace_entries() -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []
    for arch in ("Catalog_Entries", "Catalog_Entries64"):
        path = f"{BASE}\\NameSpace_Catalog5\\{arch}"
        for name in registry.subkey_names("HKLM", path):
            subkey = f"{path}\\{name}"
            enabled = registry.read_value("HKLM", subkey, "Enabled")
            if enabled is not None:
                try:
                    if int(enabled.value) == 0:
                        continue
                except (TypeError, ValueError):
                    pass
            library = registry.read_value("HKLM", subkey, "LibraryPath")
            display = registry.read_value("HKLM", subkey, "DisplayString")
            if library is None:
                continue
            entries.append(
                {
                    "catalog": "NameSpace_Catalog5",
                    "architecture": arch,
                    "entry": name,
                    "name": str(display.value) if display is not None else name,
                    "path": str(library.value or "").strip().strip('"'),
                }
            )
    return entries


def catalog_entries() -> list[dict[str, str]]:
    """Every transport and namespace catalog entry, deduplicated by provider."""
    seen: set[tuple[str, str]] = set()
    unique: list[dict[str, str]] = []
    for entry in _protocol_entries() + _namespace_entries():
        key = (entry["name"], os.path.normcase(entry["path"]))
        if key in seen:
            continue
        seen.add(key)
        unique.append(entry)
    return unique


def _system_root() -> str:
    return os.path.normcase(os.path.abspath(os.path.expandvars(r"%SystemRoot%")))


def _classify(entry: dict[str, str], info: Any) -> dict[str, Any] | None:
    expanded = os.path.expandvars(entry["path"])
    if not expanded:
        return None
    absolute = os.path.abspath(expanded)
    outside = not os.path.normcase(absolute).startswith(
        os.path.normcase(_system_root()) + os.sep
    )
    exists = os.path.isfile(absolute)
    signer = getattr(info, "signer", None) if info is not None else None
    status = getattr(info, "status", "unknown") if info is not None else "unknown"
    microsoft = bool(signer and "microsoft" in signer.lower())
    if not exists:
        reason, severity = "library file is missing", "low"
    elif outside:
        reason, severity = "provider DLL is outside the Windows directory", "medium"
    elif status == "unknown":
        # A Microsoft catalog-signed DLL can come back unknown if the signature
        # call fails. Inside the Windows directory, do not invent a finding.
        return None
    elif status in {"unsigned", "invalid"}:
        reason, severity = "provider DLL is unsigned or its signature is invalid", "medium"
    elif signer and not microsoft:
        reason, severity = "third-party signed provider in the Winsock catalog", "low"
    else:
        return None
    return {
        **entry,
        "path": absolute,
        "signer": signer,
        "sig_status": status,
        "reason": reason,
        "severity": severity,
    }


def run(ctx: CollectorContext, params: dict[str, Any] | None = None) -> CollectorResult:
    result = CollectorResult()
    entries = catalog_entries()
    if not entries:
        upsert_state(
            ctx.conn,
            CHECK,
            MODULE,
            "unavailable",
            {"reason": "Winsock catalogs were empty or unreadable"},
        )
        result.unavailable.append("Winsock catalogs (empty or unreadable)")
        return result

    paths = [
        os.path.abspath(os.path.expandvars(entry["path"]))
        for entry in entries
        if entry["path"] and os.path.isfile(os.path.expandvars(entry["path"]))
    ]
    signatures = resolve_signatures(ctx.conn, paths, ctx.run_powershell) if paths else {}
    suspects = []
    for entry in entries:
        info = signatures.get(os.path.abspath(os.path.expandvars(entry["path"])))
        classified = _classify(entry, info)
        if classified is not None:
            suspects.append(classified)

    status = "fail" if suspects else "ok"
    upsert_state(
        ctx.conn,
        CHECK,
        MODULE,
        status,
        {"entries": len(entries), "suspects": len(suspects)},
    )
    result.items = len(entries)
    if not suspects:
        resolve_clean_check(ctx.conn, MODULE, CHECK)
        return result

    severity = "medium" if any(item["severity"] == "medium" for item in suspects) else "low"
    findings: list[RawFinding] = [
        state_finding(
            CHECK,
            MODULE,
            f"Winsock catalog has {len(suspects)} provider(s) worth reviewing",
            "A Winsock provider loads a DLL into network-enabled processes. User-writable, "
            "unsigned or non-system providers can intercept traffic or persist. Some VPN and "
            "security products install legitimate providers, so verify the signer first.",
            severity,
            {"count": len(suspects), "providers": suspects[:20]},
        )
    ]
    result.findings.extend(findings)
    return result
