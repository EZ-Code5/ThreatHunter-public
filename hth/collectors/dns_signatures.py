"""Point-in-time Authenticode checks for saved DNS requester paths."""

from __future__ import annotations

import ctypes
import json
import ntpath
import os
import re
import stat
from pathlib import Path

from ..core.findings import utcnow
from ..core.models import CollectorContext
from ..core.winapi.appx import validate_member
from ..core.winapi.signature import SignatureInfo, map_ps_status, verify_batch

MAX_PATHS = 256
BATCH_SIZE = 20  # Keep encoded PowerShell commands below the Windows length limit.


def _probe(image: str) -> tuple[int, int, int, int] | None:
    """Only open ordinary files on fixed local drives, without following links."""
    if os.name != "nt" or not re.fullmatch(r"[A-Za-z]:\\[^:\x00-\x1f]{1,257}", image):
        return None
    # PowerShell treats typographic quotation marks as string delimiters.
    if any(c in image for c in "\u2018\u2019\u201a\u201b") or "/" in image:
        return None
    path = Path(image)
    if str(path) != image or ".." in path.parts or path.is_reserved():
        return None
    try:
        if ctypes.windll.kernel32.GetDriveTypeW(path.anchor) != 3:  # DRIVE_FIXED
            return None
        for part in [*reversed(path.parents), path]:
            info = part.lstat()
            if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                return None
        if stat.S_ISREG(info.st_mode):
            return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns
    except FileNotFoundError:
        raise
    except (OSError, ValueError):
        return None
    return None


def _identity(image: str) -> tuple[int, int, int, int] | None:
    try:
        return _probe(image)
    except FileNotFoundError:
        return None


def _missing(image: str) -> bool:
    try:
        _probe(image)
    except FileNotFoundError:
        return True
    return False


_PACKAGE_SCRIPT = r"""
Import-Module "$PSHOME\Modules\Appx\Appx.psd1" -ErrorAction Stop
Import-Module "$PSHOME\Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1" -ErrorAction Stop
$pkg = Get-AppxPackage | Where-Object {
    $_.PackageFullName -eq '__FULL_NAME__' -and
    $_.InstallLocation -eq '__ROOT__' -and
    $_.Status -eq 'Ok' -and !$_.IsDevelopmentMode -and
    [string]$_.SignatureKind -in @('Store','System')
} | Select-Object -First 1
if ($pkg) {
    $sig = Get-AuthenticodeSignature -LiteralPath (Join-Path $pkg.InstallLocation 'AppxSignature.p7x')
    if ($sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -eq $pkg.Publisher) {
        [pscustomobject]@{root=$pkg.InstallLocation; publisher=$pkg.Publisher} | ConvertTo-Json -Compress
    }
}
"""


def _package(image: str, ctx: CollectorContext) -> tuple[str, str, str | None] | None:
    """Only consider ordinary, registered WindowsApps files with no file signature."""
    path = Path(image)
    root = next((p for p in path.parents if p.parent.name.lower() == "windowsapps"), None)
    if root is None or not ctx.run_powershell:
        return None
    # No arbitrary path text crosses into the command. Restrict package roots to
    # the default WindowsApps directories on the system drive or another volume.
    if not re.fullmatch(r"[A-Za-z]:\\(?:Program Files\\)?WindowsApps\\[A-Za-z0-9_.-]+",
                        str(root), re.IGNORECASE | re.ASCII):
        return None
    unavailable = (root.name, "unavailable", None)
    metadata = [str(root / name) for name in ("AppxSignature.p7x", "AppxBlockMap.xml")]
    before = [_identity(p) for p in metadata]
    if None in before:
        return unavailable
    script = _PACKAGE_SCRIPT.replace("__FULL_NAME__", root.name).replace("__ROOT__", str(root))
    try:
        registration = json.loads(ctx.run_powershell(script) or "null")
        if (not isinstance(registration, dict) or not isinstance(registration.get("root"), str)
                or Path(registration["root"]) != root or not registration.get("publisher")):
            return unavailable
        publisher = map_ps_status("Valid", registration["publisher"]).signer
        matched = validate_member(root, path)
    except (OSError, ValueError, TypeError, AttributeError):
        return unavailable
    if matched is None or before != [_identity(p) for p in metadata]:
        return unavailable
    return root.name, "verified" if matched else "mismatch", publisher


_INSTALLATIONS = r"""
$roots = @()
try {
    Import-Module "$PSHOME\Modules\Appx\Appx.psd1" -ErrorAction Stop
    $roots = @(Get-AppxPackage | Where-Object {
        $_.Status -eq 'Ok' -and !$_.IsDevelopmentMode -and
        [string]$_.SignatureKind -in @('Store','System')
    } | ForEach-Object { [string]$_.InstallLocation })
} catch {}
$office = @()
$bases = @($env:CommonProgramFiles)
if (${env:ProgramFiles(x86)}) {
    $bases += (Join-Path ${env:ProgramFiles(x86)} 'Common Files')
}
foreach ($base in $bases) {
    if (-not $base) { continue }
    $target = Join-Path $base 'Microsoft Shared\ClickToRun\OfficeClickToRun.exe'
    try {
        $item = Get-Item -LiteralPath $target -ErrorAction Stop
        $version = [string]$item.VersionInfo.FileVersion
        if ($version) {
            $office += [pscustomobject]@{path=$target; version=$version}
        }
    } catch {}
}
$service = $null
try {
    $service = [string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\ClickToRunSvc').ImagePath
} catch {}
[pscustomobject]@{roots=$roots; service=$service; office=$office} | ConvertTo-Json -Compress
"""

_APP = re.compile(
    r"([A-Z]:\\(?:Program Files\\)?WindowsApps\\[A-Z0-9.-]+_)"
    r"(\d+\.\d+\.\d+\.\d+)(_[A-Z0-9]+_[A-Z0-9.-]*_[A-Z0-9]+)", re.I | re.ASCII,
)
_OFFICE = re.compile(
    r"([A-Z]:\\Program Files(?: \(x86\))?\\Common Files\\Microsoft Shared\\ClickToRun\\)"
    r"Updates\\(\d+\.\d+\.\d+\.\d+)\\OfficeClickToRun\.exe", re.I | re.ASCII,
)


def _same_windows_path(first: str, second: str) -> bool:
    return ntpath.normcase(ntpath.normpath(first)) == ntpath.normcase(ntpath.normpath(second))


def _service_command(value: object) -> str | None:
    """Extract the executable from a Windows service ImagePath value."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.startswith('"'):
        end = text.find('"', 1)
        if end < 0:
            return None
        command = text[1:end].strip()
        rest = text[end + 1:].strip()
    else:
        parts = text.split(None, 1)
        command = parts[0]
        rest = parts[1].strip() if len(parts) > 1 else ""
    if rest and rest.split(None, 1)[0].lower() != "/service":
        return None
    return command or None


def _installed(image: str, inventory: dict) -> tuple[str, str] | None:
    """Map by package identity and exact member, or a versioned Office service update."""
    office = _OFFICE.fullmatch(image)
    if office:
        target = office[1] + "OfficeClickToRun.exe"
        command = _service_command(inventory.get("service"))
        if command is None or not _same_windows_path(command, target):
            return None
        entries = inventory.get("office")
        if not isinstance(entries, list):
            return None
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            path = entry.get("path")
            if (isinstance(path, str) and _same_windows_path(path, target)
                    and entry.get("version") == office[2]):
                return target, office[2]
        return None
    path = Path(image)
    for parent in path.parents:
        old = _APP.fullmatch(str(parent))
        if not old:
            continue
        candidates = []
        for root in inventory.get("roots") or []:
            new = _APP.fullmatch(str(root))
            if (new and new[1].lower() == old[1].lower() and new[3].lower() == old[3].lower()
                    and new[2] != old[2]):
                candidates.append((str(Path(root) / path.relative_to(parent)), new[2]))
        return candidates[0] if len(candidates) == 1 else None
    return None


def _check_installed(ctx: CollectorContext, missing: list[str]) -> int:
    if not ctx.run_powershell:
        return 0
    try:
        inventory = json.loads(ctx.run_powershell(_INSTALLATIONS) or "null")
    except (OSError, ValueError, TypeError):
        return 0
    if not isinstance(inventory, dict) or not isinstance(inventory.get("roots"), list):
        return 0
    pairs = {old: target for old in missing if (target := _installed(old, inventory))}
    before = {path: _identity(path) for path, _ in pairs.values()}
    try:
        checked = verify_batch([p for p in before if before[p]], ctx.run_powershell,
                               chunk_size=BATCH_SIZE)
    except (OSError, ValueError, TypeError, AttributeError):
        return 0
    checked_at = utcnow()
    count = 0
    for old, (path, version) in pairs.items():
        result = checked.get(path)
        if (not result or not before[path] or before[path] != _identity(path)
                or not _missing(old)):
            continue
        ctx.conn.execute(
            "UPDATE dns_signatures SET current_path=?,current_status=?,current_signer=?,"
            " current_version=?,current_checked_at=? WHERE image=? AND status='missing'",
            (path, result.status, result.signer, version, checked_at, old),
        )
        count += 1
    return count


def refresh(ctx: CollectorContext) -> str:
    """Refresh each distinct path once. Never reuse an earlier verdict on failure."""
    from ..core.jobs import JobCancelled

    paths = [row[0] for row in ctx.conn.execute(
        "SELECT r.image FROM dns_requests r LEFT JOIN dns_signatures s ON s.image=r.image"
        " WHERE r.image != '<unknown process>'"
        " GROUP BY r.image ORDER BY s.checked_at, MAX(r.requested_at) DESC, r.image LIMIT ?",
        (MAX_PATHS + 1,),
    )]
    if not paths:
        return ""
    deferred = len(paths) > MAX_PATHS
    paths = paths[:MAX_PATHS]
    unknown = 0
    verified = 0
    mismatches = 0
    missing = []
    for start in range(0, len(paths), BATCH_SIZE):
        if ctx.cancel_requested and ctx.cancel_requested():
            raise JobCancelled()
        batch = paths[start:start + BATCH_SIZE]
        before = {p: _identity(p) for p in batch}
        local = [p for p in batch if before[p] is not None]
        try:
            checks = verify_batch(local, ctx.run_powershell) if local else {}
        except (OSError, ValueError, TypeError, AttributeError):
            checks = {}
        for image in batch:
            verdict = checks.get(image) if before[image] is not None else None
            package = _package(image, ctx) if verdict and verdict.status == "unsigned" else None
            if verdict is None or before[image] != _identity(image):
                verdict = SignatureInfo("unknown")
                package = None
            name, status, publisher = package or (None, None, None)
            verified += status == "verified"
            mismatches += status == "mismatch"
            status_at_path = verdict.status
            if before[image] is None and _missing(image):
                missing.append(image)
                status_at_path = "missing"
            unknown += status_at_path == "unknown"
            ctx.conn.execute(
                "INSERT INTO dns_signatures(image,status,signer,checked_at,"
                " package_name,package_status,package_publisher) VALUES(?,?,?,?,?,?,?)"
                " ON CONFLICT(image) DO UPDATE SET status=excluded.status,"
                " signer=excluded.signer, checked_at=excluded.checked_at,"
                " package_name=excluded.package_name, package_status=excluded.package_status,"
                " package_publisher=excluded.package_publisher, current_path=NULL,"
                " current_status=NULL, current_signer=NULL, current_version=NULL,"
                " current_checked_at=NULL",
                (image, status_at_path, verdict.signer, utcnow(), name, status, publisher),
            )
    note = f"App signatures: {len(paths) - unknown - len(missing)} results, {unknown} unavailable"
    if missing:
        related = _check_installed(ctx, missing)
        note += f", {len(missing)} original paths missing, {related} installed copies verified"
    if verified:
        note += f", {verified} package{'s' if verified != 1 else ''} verified"
    if mismatches:
        note += f", {mismatches} package mismatches"
    return note + (" (more on next update)" if deferred else "")
