"""Execution forensics: USB history and Amcache.

Two questions this answers that nothing else on a Windows box answers cheaply:

* **What removable media has been plugged in?** (USBSTOR, always readable)
* **What binaries have run, even if they are gone now?** (Amcache, needs admin)

Amcache is parsed with ``regipy`` from a *copy* of the hive, because the live file
is locked. When the copy is refused the collector says so instead of failing.

Prefetch and ShimCache are deliberately not implemented: both need binary parsers
that change between Windows builds, and shipping a half-working parser would be
worse than saying "not supported".
"""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

from ..core.findings import make_dedupe_key, utcnow
from ..core.models import CollectorContext, CollectorResult, RawFinding
from ..core.winapi import registry

MODULE = "forensics"

USBSTORE_KEY = r"SYSTEM\CurrentControlSet\Enum\USBSTOR"
AMCACHE_PATH = r"C:\Windows\AppCompat\Programs\Amcache.hve"

#: Folders that turn "ran once" into "worth asking about".
_TEMP_MARKERS = ("\\temp\\", "\\downloads\\", "\\appdata\\local\\temp\\")

MAX_AMCACHE_ENTRIES = 5000
MAX_TEMP_FINDINGS = 20


class AmcacheUnavailable(RuntimeError):
    """The optional parser is missing or the copied hive could not be read."""


# --------------------------------------------------------------------------
# USB history
# --------------------------------------------------------------------------


def usb_entries() -> list[dict[str, str]]:
    """Every USB mass-storage device Windows remembers."""
    entries: list[dict[str, str]] = []
    for device in registry.subkey_names("HKLM", USBSTORE_KEY):
        vendor, product = "", ""
        for label in ("FriendlyName", "DeviceDesc"):
            value = registry.read_value("HKLM", f"{USBSTORE_KEY}\\{device}", label)
            if value is not None and isinstance(value.value, str):
                text = value.value.split(";")[-1].strip()
                if text:
                    vendor, product = text, text
                    break
        for instance in registry.subkey_names("HKLM", f"{USBSTORE_KEY}\\{device}"):
            entries.append(
                {
                    "instance_id": f"{device}\\{instance}",
                    "vendor": vendor,
                    "product": product,
                }
            )
    return entries


def sync_usb(ctx: CollectorContext, entries: list[dict[str, str]], *, now: str | None = None) -> list[RawFinding]:
    """Store USB devices and flag the ones never seen before."""
    timestamp = now or utcnow()
    findings: list[RawFinding] = []
    for entry in entries:
        instance = entry["instance_id"]
        row = ctx.conn.execute(
            "SELECT instance_id FROM usb_devices WHERE instance_id = ?", (instance,)
        ).fetchone()
        ctx.conn.execute(
            "INSERT INTO usb_devices (instance_id, vendor, product, first_seen, last_seen)"
            " VALUES (?, ?, ?, ?, ?)"
            " ON CONFLICT(instance_id) DO UPDATE SET last_seen = excluded.last_seen,"
            " vendor = COALESCE(excluded.vendor, usb_devices.vendor),"
            " product = COALESCE(excluded.product, usb_devices.product)",
            (instance, entry.get("vendor"), entry.get("product"), timestamp, timestamp),
        )
        if row is None:
            findings.append(
                RawFinding(
                    module=MODULE,
                    title=f"New USB storage device seen: {entry.get('product') or instance}",
                    description=(
                        "Windows has never recorded this removable device before. "
                        "Normal after plugging in a new stick or phone."
                    ),
                    severity="low",
                    dedupe_key=make_dedupe_key(MODULE, instance, "new_usb"),
                    evidence={"instance_id": instance, **entry},
                    entity_ref=instance,
                )
            )
    return findings


# --------------------------------------------------------------------------
# Amcache
# --------------------------------------------------------------------------


def _sha1_from_fileid(value: object) -> str | None:
    text = str(value or "")
    index = text.lower().find("0000")
    candidate = text[index + 4 : index + 44] if index >= 0 else ""
    if len(candidate) == 40 and all(char in "0123456789abcdefABCDEF" for char in candidate):
        return candidate.lower()
    return None


def read_amcache(copy_path: str | Path) -> list[dict[str, Any]]:
    """Parse an Amcache hive copy into simple records.

    Raises :class:`AmcacheUnavailable` when regipy is missing or the hive cannot
    be opened or read. Returns ``[]`` only for a readable hive with no
    InventoryApplicationFile records.
    """
    try:
        from regipy.registry import RegistryHive
    except Exception as exc:  # pragma: no cover - regipy is optional at runtime
        raise AmcacheUnavailable(
            f"Amcache parser unavailable (regipy: {type(exc).__name__})"
        ) from None

    try:
        hive = RegistryHive(str(copy_path))
        key = hive.get_key(r"\Root\InventoryApplicationFile")
    except Exception as exc:
        raise AmcacheUnavailable(
            f"Amcache hive unreadable ({type(exc).__name__})"
        ) from None

    records: list[dict[str, Any]] = []
    try:
        for subkey in key.iter_subkeys():
            values: dict[str, Any] = {}
            try:
                for value in subkey.get_values():
                    name = str(getattr(value, "name", "") or "").lower()
                    values[name] = getattr(value, "value", None)
            except Exception:
                continue
            path = values.get("lowercaselongpath") or values.get("path")
            if not path:
                continue
            records.append(
                {
                    "path": str(path),
                    "name": values.get("name"),
                    "publisher": values.get("publisher"),
                    "sha1": _sha1_from_fileid(values.get("fileid")),
                    "first_run": values.get("linkdate") or values.get("link_date"),
                }
            )
            if len(records) >= MAX_AMCACHE_ENTRIES:
                break
    except Exception as exc:
        raise AmcacheUnavailable(
            f"Amcache records unreadable ({type(exc).__name__})"
        ) from None
    return records


def _copy_hive(source: str = AMCACHE_PATH, destination: Path | None = None) -> tuple[Path | None, str | None]:
    """Copy the Amcache hive so it can be read while Windows holds it open."""
    try:
        present = Path(source).is_file()
    except PermissionError:
        # Path.is_file() re-raises PermissionError on this Python build, so a
        # plain existence check is not safe here.
        return None, "Amcache needs administrator rights (access denied)"
    if not present:
        return None, "Amcache hive not present on this Windows build"
    target = destination or Path(tempfile.gettempdir()) / f"hth-amcache-{os.getpid()}.hve"
    try:
        shutil.copy2(source, target)
    except (OSError, PermissionError) as exc:
        return None, f"Amcache needs administrator rights ({type(exc).__name__})"
    return target, None


def sync_amcache(ctx: CollectorContext, records: list[dict[str, Any]], *, now: str | None = None) -> list[RawFinding]:
    """Store execution records and flag binaries that ran from temp folders."""
    timestamp = now or utcnow()
    findings: list[RawFinding] = []
    flagged = 0

    for record in records:
        path = str(record["path"])
        exists = Path(path).is_file()
        ctx.conn.execute(
            "INSERT INTO execution_artifacts (path, source, sha1, signer, first_run, last_run,"
            " exists_now, first_seen, last_seen) VALUES (?, 'amcache', ?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(path) DO UPDATE SET sha1 = COALESCE(excluded.sha1, execution_artifacts.sha1),"
            " signer = COALESCE(excluded.signer, execution_artifacts.signer),"
            " last_run = COALESCE(excluded.last_run, execution_artifacts.last_run),"
            " exists_now = excluded.exists_now, last_seen = excluded.last_seen",
            (
                path,
                record.get("sha1"),
                record.get("publisher"),
                str(record.get("first_run") or ""),
                str(record.get("first_run") or ""),
                int(exists),
                timestamp,
                timestamp,
            ),
        )
        lowered = path.lower()
        if not exists and any(marker in lowered for marker in _TEMP_MARKERS) and flagged < MAX_TEMP_FINDINGS:
            flagged += 1
            findings.append(
                RawFinding(
                    module=MODULE,
                    title=f"Program ran from a temporary folder: {Path(path).name}",
                    description=(
                        f"Amcache records that {path} executed. The file is gone. "
                        "Installers and updaters do this legitimately; droppers do too."
                    ),
                    severity="low",
                    dedupe_key=make_dedupe_key(MODULE, path, "run_from_temp"),
                    evidence={
                        "path": path,
                        "sha1": record.get("sha1"),
                        "publisher": record.get("publisher"),
                        "first_run": record.get("first_run"),
                    },
                    entity_ref=path,
                )
            )
    return findings


# --------------------------------------------------------------------------
# Job handler
# --------------------------------------------------------------------------


def run(ctx: CollectorContext, params: dict[str, Any] | None = None) -> CollectorResult:
    """Job handler: USB history plus an optional Amcache pass."""
    options = params or {}
    result = CollectorResult()

    ctx.advance(1, 3, "Reading USB history")
    try:
        usb = usb_entries()
    except Exception as exc:  # noqa: BLE001 - registry access can fail oddly
        usb = []
        result.unavailable.append(f"USB history ({type(exc).__name__})")
    result.findings.extend(sync_usb(ctx, usb))
    result.items += len(usb)
    if not usb and not registry.key_exists("HKLM", USBSTORE_KEY):
        result.notes.append(
            "No USB mass-storage history on this machine (the USBSTOR key does not exist)."
        )

    if options.get("amcache", True):
        ctx.advance(2, 3, "Copying the Amcache hive")
        copy_path, error = _copy_hive()
        if copy_path is None:
            result.unavailable.append(error or "Amcache unavailable")
        else:
            try:
                records = read_amcache(copy_path)
            except AmcacheUnavailable as exc:
                result.unavailable.append(str(exc))
            except Exception as exc:  # noqa: BLE001 - keep USB evidence if parsing breaks
                result.unavailable.append(
                    f"Amcache parsing failed ({type(exc).__name__})"
                )
            else:
                ctx.advance(3, 3, f"Reading {len(records)} execution records")
                result.findings.extend(sync_amcache(ctx, records))
                result.items += len(records)
                if not records:
                    result.notes.append("Amcache contained no application records")
            finally:
                copy_path.unlink(missing_ok=True)
    else:
        result.notes.append("Amcache pass skipped")

    result.notes.append(
        "Prefetch and ShimCache are not implemented: both need per-build binary parsers."
    )
    ctx.note(f"forensics complete: {result.items} record(s)")
    return result


def stats(conn: Any) -> dict[str, int]:
    return {
        "usb": conn.execute("SELECT COUNT(*) FROM usb_devices").fetchone()[0],
        "executed": conn.execute("SELECT COUNT(*) FROM execution_artifacts").fetchone()[0],
    }
