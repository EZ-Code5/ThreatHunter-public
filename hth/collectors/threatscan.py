"""Threat scan: YARA plus threat-intel indicators, across the whole machine.

Four independent phases, each tolerant of failure:

1. **Files** - quick (abused extensions in user-writable folders) or full.
2. **Processes** - every distinct running executable, hashed and matched.
3. **Network** - live TCP/UDP remote addresses against IP indicators.
4. **DNS** - the resolver cache against domain indicators, with local history.

Only the file phase is expensive; it runs on a small thread pool and reports
progress/cancellation through the normal job mechanism. Worker threads never
touch SQLite: they return plain results and the main thread does all writes.
"""

from __future__ import annotations

import json
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psutil

from ..core import scanstate, watchlist
from ..core.findings import make_dedupe_key, utcnow
from ..core.models import CollectorContext, CollectorResult, RawFinding
from ..intel import yaraforge
from ..intel.indicators import (
    IndicatorMatcher,
    is_matchable_ip,
    normalize_value,
    severity_for,
)
from .filescan import hash_file, sniff_type

MODULE = "threatscan"

#: File types most often abused, used by a quick scan.
QUICK_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".sys", ".com", ".pif", ".cpl", ".msi",
    ".js", ".jse", ".vbs", ".vbe", ".hta", ".ps1", ".psm1", ".bat", ".cmd",
    ".lnk", ".iso", ".img", ".vhd", ".vhdx", ".jar", ".docm", ".xlsm", ".one",
    ".pdf", ".rtf", ".zip", ".rar", ".7z",
}

#: Directory names never worth walking.
SKIP_DIR_NAMES = {
    "node_modules", ".git", ".venv", "venv", "__pycache__", "winsxs",
    "$recycle.bin", "system volume information", "msocache", "driverstore",
    "softwaredistribution", "installer", "assembly", "servicing",
}

#: Path fragments that are pure cache churn.
SKIP_PATH_FRAGMENTS = (
    "\\cache\\",
    "\\code cache\\",
    "\\gpucache\\",
    "\\service worker\\",
    "\\temp\\chrome_installer\\",
    "\\steamapps\\",
    "\\epic games\\",
    "\\riot games\\",
    "\\battle.net\\",
    "\\windows\\winsxs\\",
    "\\windows\\installer\\",
    "\\windows\\servicing\\",
)

#: Files up to this size are read once into memory for hashing + YARA.
MEMORY_READ_LIMIT = 16 * 1024 * 1024

#: Safety valves so a scan can never run away.
MAX_FILES = 200_000
MAX_PROCESS_EXES = 400
MAX_DNS_ENTRIES = 5_000
FILE_WORKERS = 4
YARA_TIMEOUT_SECONDS = 20


@dataclass(slots=True)
class FileHit:
    """One inspected file. Plain data so worker threads never touch SQLite."""

    path: str
    size: int = 0
    mtime: float = 0.0
    sha256: str | None = None
    sha1: str | None = None
    md5: str | None = None
    filetype: str = "unknown"
    yara: list[tuple[str, list[str]]] = field(default_factory=list)
    indicators: list[dict[str, Any]] = field(default_factory=list)
    watch: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None

    @property
    def matched(self) -> bool:
        return bool(self.yara or self.indicators or self.watch)


# --------------------------------------------------------------------------
# Paths
# --------------------------------------------------------------------------


def default_roots(settings: dict[str, Any] | None = None) -> list[Path]:
    """Scope folders from the PRD, plus any configured override."""
    settings = settings or {}
    configured = settings.get("scan_paths") or []
    if configured:
        return [Path(os.path.expandvars(str(item))) for item in configured if str(item).strip()]

    candidates: list[Path] = []
    home = os.environ.get("USERPROFILE")
    if home:
        for name in ("Downloads", "Desktop", "Documents"):
            candidates.append(Path(home) / name)
    for variable in ("TEMP", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA"):
        raw = os.environ.get(variable)
        if raw:
            candidates.append(Path(raw))
    local = os.environ.get("LOCALAPPDATA")
    if local:
        candidates.append(Path(local) / "Temp")
    user_start = os.environ.get("APPDATA")
    if user_start:
        candidates.append(Path(user_start) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup")
    all_start = os.environ.get("PROGRAMDATA")
    if all_start:
        candidates.append(Path(all_start) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup")
    return candidates


def _should_skip_dir(name: str) -> bool:
    return name.lower() in SKIP_DIR_NAMES


def _should_skip_path(path: str) -> bool:
    lowered = path.lower()
    return any(fragment in lowered for fragment in SKIP_PATH_FRAGMENTS)


def collect_targets(
    roots: list[Path],
    *,
    quick: bool,
    limit: int = MAX_FILES,
    skiplist: set[str] | None = None,
    progress: Any = None,
) -> list[Path]:
    """Walk the scope and return files to inspect."""
    excluded = {item.lower() for item in (skiplist or set())}
    found: list[Path] = []
    visited: set[str] = set()

    for root in roots:
        if len(found) >= limit:
            break
        stack = [str(root)]
        while stack and len(found) < limit:
            current = stack.pop()
            if current.lower() in visited:
                continue
            visited.add(current.lower())
            try:
                entries = list(os.scandir(current))
            except OSError:
                continue
            for entry in entries:
                if len(found) >= limit:
                    break
                try:
                    if entry.is_dir(follow_symlinks=False):
                        if not _should_skip_dir(entry.name) and not _should_skip_path(entry.path):
                            stack.append(entry.path)
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        continue
                except OSError:
                    continue
                if quick and Path(entry.name).suffix.lower() not in QUICK_EXTENSIONS:
                    continue
                if entry.path.lower() in excluded or _should_skip_path(entry.path):
                    continue
                found.append(Path(entry.path))
                if progress is not None and len(found) % 500 == 0:
                    progress(len(found))
    if progress is not None:
        progress(len(found))
    return found


# --------------------------------------------------------------------------
# Inspection (runs in worker threads)
# --------------------------------------------------------------------------


def _yara_matches(
    rules: Any,
    disabled: set[str],
    *,
    data: bytes | None = None,
    filepath: str | None = None,
) -> list[tuple[str, list[str]]]:
    if rules is None:
        return []
    kwargs: dict[str, Any] = {"timeout": YARA_TIMEOUT_SECONDS}
    if data is not None:
        kwargs["data"] = data
    else:
        kwargs["filepath"] = filepath
    try:
        matches = rules.match(**kwargs)
    except Exception:  # noqa: BLE001 - a yara error must not abort the scan
        return []
    return [
        (str(match.rule), [str(tag) for tag in (getattr(match, "tags", None) or [])])
        for match in matches
        if str(match.rule) not in disabled
    ]


def inspect_file(
    path: str,
    matcher: IndicatorMatcher,
    rules: Any,
    disabled: set[str],
    *,
    max_bytes: int,
    watch: Any = None,
) -> FileHit:
    """Hash and match one file. Never raises."""
    hit = FileHit(path=path)
    try:
        info = os.stat(path)
    except OSError as exc:
        hit.error = f"cannot stat: {exc.strerror or exc}"
        return hit
    hit.size = info.st_size
    hit.mtime = info.st_mtime
    if info.st_size > max_bytes:
        hit.error = f"skipped: larger than {max_bytes // (1024 * 1024)} MB"
        return hit

    if info.st_size <= MEMORY_READ_LIMIT:
        try:
            blob = Path(path).read_bytes()
        except OSError as exc:
            hit.error = f"cannot read: {exc.strerror or exc}"
            return hit
        import hashlib

        hit.sha256 = hashlib.sha256(blob).hexdigest()
        hit.sha1 = hashlib.sha1(blob).hexdigest()  # noqa: S324 - indicator matching
        hit.md5 = hashlib.md5(blob).hexdigest()  # noqa: S324 - indicator matching
        hit.filetype = sniff_type(blob[:0x8006], path=path)
        hit.yara = _yara_matches(rules, disabled, data=blob)
    else:
        try:
            hit.sha256, hit.sha1, hit.md5 = hash_file(path)
            with open(path, "rb") as handle:
                head = handle.read(0x8006)
        except (OSError, ValueError) as exc:
            hit.error = f"cannot read: {exc}"
            return hit
        hit.filetype = sniff_type(head, path=path)
        hit.yara = _yara_matches(rules, disabled, filepath=path)

    for digest in (hit.sha256, hit.md5, hit.sha1):
        for match in matcher.match_hash(digest):
            if match not in hit.indicators:
                hit.indicators.append(match)
    if watch is not None:
        hit.watch = watch.match_file(path, hit.sha256, hit.sha1, hit.md5)
    return hit


# --------------------------------------------------------------------------
# Findings
# --------------------------------------------------------------------------


def _label(hit: FileHit) -> str:
    return Path(hit.path).name


def file_findings(hit: FileHit, *, extra: dict[str, Any] | None = None) -> list[RawFinding]:
    """Build findings for one inspected file (main thread only)."""
    findings: list[RawFinding] = []
    evidence: dict[str, Any] = {
        "path": hit.path,
        "size": hit.size,
        "sha256": hit.sha256,
        "filetype": hit.filetype,
    }
    if extra:
        evidence.update(extra)

    if hit.indicators:
        severity, escalate = severity_for(hit.indicators)
        contexts = sorted({str(match.get("context") or "") for match in hit.indicators if match.get("context")})
        sources = sorted({str(match.get("source") or "") for match in hit.indicators})
        findings.append(
            RawFinding(
                module=MODULE,
                title=f"Known-bad file hash: {_label(hit)}",
                description=(
                    f"This file's hash appears in {', '.join(sources) or 'a threat feed'}"
                    + (f" ({', '.join(contexts[:3])})" if contexts else "")
                    + "."
                ),
                severity=severity,  # type: ignore[arg-type]
                dedupe_key=make_dedupe_key(MODULE, hit.sha256 or hit.path, "ioc_hash"),
                evidence={**evidence, "indicators": hit.indicators[:5], "sources": sources},
                entity_ref=hit.sha256,
                escalate=escalate,
                guidance_key="ioc_hash",
            )
        )

    if hit.watch:
        for item in hit.watch:
            findings.append(
                watchlist.finding_for(
                    item,
                    context=f"file {hit.path}",
                    evidence={
                        "path": hit.path,
                        "sha256": hit.sha256,
                        "size": hit.size,
                    },
                )
            )

    if hit.yara:
        names = [name for name, _ in hit.yara]
        tags = sorted({tag for _, rule_tags in hit.yara for tag in rule_tags})
        findings.append(
            RawFinding(
                module=MODULE,
                title=f"YARA rule matched: {_label(hit)}",
                description=(
                    f"Matched {len(names)} rule(s): {', '.join(names[:5])}"
                    + ("..." if len(names) > 5 else "")
                    + (f" [{', '.join(tags[:5])}]" if tags else "")
                ),
                severity="medium",
                dedupe_key=make_dedupe_key(MODULE, hit.sha256 or hit.path, "yara"),
                evidence={**evidence, "rules": names[:15], "tags": tags[:15]},
                entity_ref=hit.sha256,
                guidance_key="yara",
            )
        )
    return findings


# --------------------------------------------------------------------------
# Phases
# --------------------------------------------------------------------------


def _start_run(ctx: CollectorContext, kind: str) -> int | None:
    try:
        cursor = ctx.conn.execute(
            "INSERT INTO scan_runs (kind, started_at, state, job_id) VALUES (?, ?, 'running', ?)",
            (kind, utcnow(), ctx.job_id),
        )
        return int(cursor.lastrowid or 0)
    except Exception:  # noqa: BLE001 - bookkeeping must never stop a scan
        return None


def _finish_run(
    ctx: CollectorContext,
    scan_id: int | None,
    *,
    state: str,
    seen: int,
    scanned: int,
    expected_findings: int | None = None,
    error: str | None = None,
    notes: list[str] | None = None,
    unavailable: list[str] | None = None,
) -> None:
    if scan_id is None:
        return
    ctx.conn.execute(
        "UPDATE scan_runs SET finished_at = ?, state = ?, files_seen = ?, files_scanned = ?,"
        " error = ?, notes = ?, unavailable = ?, expected_findings = ? WHERE id = ?",
        (
            utcnow(),
            state,
            seen,
            scanned,
            error,
            json.dumps(notes or []),
            json.dumps(unavailable or []),
            expected_findings,
            scan_id,
        ),
    )


def _scan_files(
    ctx: CollectorContext,
    targets: list[Path],
    matcher: IndicatorMatcher,
    rules: Any,
    disabled: set[str],
    *,
    max_bytes: int,
    allow: Any = None,
    watch: Any = None,
) -> tuple[list[RawFinding], int, list[tuple[str, int, float, str | None, int]]]:
    """Inspect files in parallel. Returns findings, count and cache rows."""
    findings: list[RawFinding] = []
    if not targets:
        return findings, 0, []

    matched_names: set[str] = set()
    scanned = 0
    cache_rows: list[tuple[str, int, float, str | None, int]] = []
    with ThreadPoolExecutor(max_workers=FILE_WORKERS, thread_name_prefix="hth-scan") as pool:
        futures = [
            pool.submit(
                inspect_file,
                str(path),
                matcher,
                rules,
                disabled,
                max_bytes=max_bytes,
                watch=watch,
            )
            for path in targets
        ]
        for index, future in enumerate(futures, start=1):
            if ctx.cancel_requested is not None and ctx.cancel_requested() and index % 25 == 0:
                from ..core.jobs import JobCancelled

                pool.shutdown(wait=False, cancel_futures=True)
                raise JobCancelled()
            try:
                hit = future.result()
            except Exception:  # noqa: BLE001 - one bad file must not stop the scan
                continue
            scanned += 1
            if hit.error is None:
                cache_rows.append(
                    (hit.path, hit.size, hit.mtime, hit.sha256, len(hit.yara))
                )
            if hit.matched:
                if allow is not None and allow.blocks_hit(sha256=hit.sha256, path=hit.path):
                    continue
                findings.extend(file_findings(hit))
                for item in hit.watch:
                    watchlist.record_hit(ctx.conn, int(item["id"]))
                matched_names.update(name for name, _ in hit.yara)
            if index % 50 == 0 or index == len(futures):
                # 0-80% of the bar belongs to the file phase.
                ctx.advance(
                    int(80 * index / len(futures)),
                    100,
                    f"Scanning files ({index}/{len(futures)})",
                )

    if matched_names:
        yaraforge.record_match(ctx.conn, sorted(matched_names))
    return findings, scanned, cache_rows


def load_scan_cache(conn: Any) -> dict[str, tuple[int, float, int]]:
    return {
        row["path"]: (int(row["size"]), float(row["mtime"]), int(row["generation"]))
        for row in conn.execute("SELECT path, size, mtime, generation FROM scan_cache")
    }


def filter_unchanged(
    targets: list[Path],
    cache: dict[str, tuple[int, float, int]],
    *,
    generation: int | None = None,
) -> tuple[list[Path], int]:
    """Split targets into changed/new versus unchanged since the last scan.

    A cached file counts as unchanged only when it was analysed under the current
    intelligence generation; otherwise the new feed/rules have never seen it.
    """
    if not cache:
        return targets, 0
    fresh: list[Path] = []
    skipped = 0
    for path in targets:
        try:
            info = os.stat(path)
        except OSError:
            continue
        cached = cache.get(str(path))
        if (
            cached
            and cached[0] == info.st_size
            and abs(cached[1] - info.st_mtime) < 1.0
            and (generation is None or cached[2] >= generation)
        ):
            skipped += 1
            continue
        fresh.append(path)
    return fresh, skipped


def store_scan_cache(
    conn: Any,
    rows: list[tuple[str, int, float, str | None, int]],
    *,
    generation: int = 0,
    scan_id: int | None = None,
    now: str | None = None,
) -> None:
    if not rows:
        return
    timestamp = now or utcnow()
    if scan_id is not None:
        conn.executemany(
            "INSERT INTO scan_file_hits(scan_id,path,sha256,yara_hits,scanned_at)"
            " VALUES(?,?,?,?,?) ON CONFLICT(scan_id,path) DO NOTHING",
            ((scan_id, path, digest, hits, timestamp)
             for path, _, _, digest, hits in rows if hits > 0),
        )
    conn.executemany(
        "INSERT INTO scan_cache (path, size, mtime, sha256, yara_hits, scanned_at, generation)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)"
        " ON CONFLICT(path) DO UPDATE SET size = excluded.size, mtime = excluded.mtime,"
        " sha256 = excluded.sha256, yara_hits = excluded.yara_hits,"
        " scanned_at = excluded.scanned_at, generation = excluded.generation",
        [
            (row[0], row[1], row[2], row[3], row[4], timestamp, generation)
            for row in rows
        ],
    )


def _process_name(pid: int | None) -> str:
    if not pid:
        return "unknown process"
    try:
        return psutil.Process(pid).name()
    except (psutil.Error, OSError):
        return f"pid {pid}"


def _scan_processes(
    ctx: CollectorContext,
    matcher: IndicatorMatcher,
    rules: Any,
    disabled: set[str],
    *,
    max_bytes: int,
    watch: Any = None,
) -> list[RawFinding]:
    findings: list[RawFinding] = []
    seen: set[str] = set()
    candidates: list[tuple[str, str, int]] = []

    for process in psutil.process_iter(["pid", "name", "exe"]):
        info = process.info
        exe = info.get("exe")
        if not exe:
            continue
        key = exe.lower()
        if key in seen:
            continue
        seen.add(key)
        candidates.append((exe, info.get("name") or Path(exe).name, int(info.get("pid") or 0)))
        if len(candidates) >= MAX_PROCESS_EXES:
            break

    for index, (exe, name, pid) in enumerate(candidates, start=1):
        # 80-90% of the bar.
        ctx.advance(
            80 + int(10 * index / max(1, len(candidates))),
            100,
            f"Checking process {name} ({index}/{len(candidates)})",
        )
        hit = inspect_file(
            exe, matcher, rules, disabled, max_bytes=max_bytes, watch=watch
        )
        if hit.matched:
            findings.extend(file_findings(hit, extra={"pid": pid, "process": name}))
            for item in hit.watch:
                watchlist.record_hit(ctx.conn, int(item["id"]))
    return findings


def _scan_network(
    ctx: CollectorContext,
    matcher: IndicatorMatcher,
    allow: Any = None,
    watch: Any = None,
) -> tuple[list[RawFinding], bool]:
    findings: list[RawFinding] = []
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError):
        return findings, False

    seen: set[tuple[str, int, str]] = set()
    for connection in connections:
        remote = connection.raddr
        if not remote or not remote[0]:
            continue
        address = remote[0]
        if allow is not None and allow.blocks_indicator(address):
            continue
        process = _process_name(connection.pid)
        key = (address, int(remote[1]), process)
        if key in seen:
            continue
        seen.add(key)
        watch_hits = watch.match_ip(address) if watch is not None else []
        if not is_matchable_ip(address):
            if watch_hits:
                for item in watch_hits:
                    findings.append(
                        watchlist.finding_for(
                            item,
                            context=f"{process} connection to {address}:{remote[1]}",
                            evidence={
                                "remote_ip": address,
                                "remote_port": int(remote[1]),
                                "process": process,
                                "pid": connection.pid,
                            },
                        )
                    )
                    watchlist.record_hit(ctx.conn, int(item["id"]))
            continue
        matches = matcher.match_ip(address)
        if not matches and not watch_hits:
            continue

        for item in watch_hits:
            findings.append(
                watchlist.finding_for(
                    item,
                    context=f"{process} connection to {address}:{remote[1]}",
                    evidence={
                        "remote_ip": address,
                        "remote_port": int(remote[1]),
                        "process": process,
                        "pid": connection.pid,
                    },
                )
            )
            watchlist.record_hit(ctx.conn, int(item["id"]))
        if not matches:
            continue

        severity, escalate = severity_for(matches)
        contexts = sorted({str(match.get("context") or "") for match in matches if match.get("context")})
        sources = sorted({str(match.get("source") or "") for match in matches})
        findings.append(
            RawFinding(
                module=MODULE,
                title=f"Connection to a known-bad address: {address}",
                description=(
                    f"{process} has an open connection to {address}:{remote[1]}, which appears in "
                    f"{', '.join(sources)}" + (f" ({', '.join(contexts[:3])})" if contexts else "") + "."
                ),
                severity=severity,  # type: ignore[arg-type]
                dedupe_key=make_dedupe_key(MODULE, f"{address}:{remote[1]}:{process}", "ioc_ip"),
                evidence={
                    "remote_ip": address,
                    "remote_port": int(remote[1]),
                    "process": process,
                    "pid": connection.pid,
                    "indicators": matches[:5],
                },
                entity_ref=address,
                escalate=escalate,
                guidance_key="ioc_ip",
            )
        )
    return findings, True


_CACHE_SCRIPT = r"""
$out = [pscustomobject]@{
    cache = @()
    cache_ok = $false
    sysmon = @()
    sysmon_present = $false
    sysmon_readable = $false
}
try {
    $out.cache = @(Get-DnsClientCache -ErrorAction Stop | ForEach-Object {
        [pscustomobject]@{ name = [string]$_.Entry; data = [string]$_.Data }
    })
    $out.cache_ok = $true
} catch { }
"""

_SYSMON_SCRIPT = r"""
try {
    $svc = Get-Service -Name 'Sysmon*' -ErrorAction SilentlyContinue
    $out.sysmon_present = [bool]$svc
} catch { }

try {
    $null = Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction Stop
    $out.sysmon_present = $true
    $out.sysmon_readable = $true
    try {
        Get-WinEvent -FilterHashtable @{
            LogName = 'Microsoft-Windows-Sysmon/Operational'
            Id = 22
            StartTime = (Get-Date).AddDays(-1)
        } -MaxEvents 5000 -ErrorAction Stop | ForEach-Object {
            $data = @{}
            try {
                $xml = [xml]$_.ToXml()
                foreach ($item in $xml.Event.EventData.Data) {
                    $data[[string]$item.Name] = [string]$item.'#text'
                }
            } catch { }
            if (-not $data['QueryName']) {
                $line = ($_.Message -split "`r?`n") | Where-Object { $_ -match '^QueryName:\s*' } | Select-Object -First 1
                if ($line) { $data['QueryName'] = ($line -replace '^QueryName:\s*', '').Trim() }
            }
            if ($data['QueryName']) {
                $out.sysmon += [pscustomobject]@{
                    name  = [string]$data['QueryName']
                    data  = [string]$data['QueryResults']
                    image = [string]$data['Image']
                    time  = $_.TimeCreated.ToUniversalTime().ToString('o')
                    record_id = [string]$_.RecordId
                    status = [string]$data['QueryStatus']
                }
            }
        }
    } catch {
        # An empty event window is a valid read. Other failures are not.
        $out.sysmon_readable = $_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*'
    }
} catch { }
"""

_DNS_JSON = "\nConvertTo-Json -InputObject $out -Compress -Depth 5"
_DNS_SCRIPT = _CACHE_SCRIPT + _SYSMON_SCRIPT + _DNS_JSON


def _first_ip(value: str) -> str:
    """Pull the first address out of a Sysmon QueryResults field."""
    import ipaddress

    for chunk in str(value).replace(",", ";").split(";"):
        for token in chunk.replace("[", "").replace("]", "").split():
            try:
                address = ipaddress.ip_address(token.strip())
            except ValueError:
                continue
            if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
                return str(address.ipv4_mapped)
            return str(address)
    return str(value).strip()[:200]


@dataclass
class _DnsSnapshot:
    cache: list = field(default_factory=list)
    sysmon: list = field(default_factory=list)
    cache_ok: bool = False
    sysmon_ok: bool = False
    observed: int = 0
    attributed: int = 0
    new: int = 0


def _read_dns(ctx: CollectorContext, *, include_sysmon: bool) -> _DnsSnapshot:
    script = _DNS_SCRIPT if include_sysmon else _CACHE_SCRIPT + _DNS_JSON
    raw = ctx.run_powershell(script) if ctx.run_powershell else None
    try:
        data = json.loads(raw or "")
    except (TypeError, ValueError):
        return _DnsSnapshot()
    if isinstance(data, list):  # Legacy cache-only output
        return _DnsSnapshot(cache=data, cache_ok=True)
    if not isinstance(data, dict):
        return _DnsSnapshot()
    result = _DnsSnapshot()
    if isinstance(data.get("cache"), list):
        result.cache = data["cache"]
        result.cache_ok = data.get("cache_ok", True) is True
    if include_sysmon and isinstance(data.get("sysmon"), list):
        result.sysmon = data["sysmon"]
        result.sysmon_ok = data.get("sysmon_readable", bool(result.sysmon)) is True
    return result


def _save_requests(ctx: CollectorContext, events: list) -> int:
    """Keep each attributable event, even when the cache already contains its name."""
    rows = []
    names = set()
    for event in events:
        if not isinstance(event, dict):
            continue
        name = normalize_value("domain", event.get("name"))
        image = str(event.get("image") or "").strip()
        if not name or image in {"", "-", "Unknown", "<unknown>"}:
            continue
        if image.lower() in {"<unknown process>", "unknown process"}:
            image = "<unknown process>"
        try:
            when = datetime.fromisoformat(str(event.get("time") or ""))
            if when.tzinfo is None:
                continue
            stamp = when.astimezone(UTC).isoformat(timespec="microseconds")
        except (ValueError, OverflowError):
            continue
        rows.append((name, stamp, image, str(event.get("record_id") or "")))
        if image != "<unknown process>":
            names.add(name)
    ctx.conn.executemany(
        "INSERT INTO dns_requests(name, requested_at, image, record_id)"
        " VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING", rows,
    )
    return len(names)


def _scan_dns(
    ctx: CollectorContext,
    matcher: IndicatorMatcher,
    allow: Any = None,
    watch: Any = None,
    *,
    snapshot: _DnsSnapshot | None = None,
) -> tuple[list[RawFinding], str]:
    """Match resolver-cache and Sysmon event 22 names against domain indicators.

    Returns ``(findings, status)`` where status is ``ok``, ``empty`` (neither
    source has entries) or ``unavailable`` (both sources failed).
    """
    data = snapshot or _read_dns(ctx, include_sysmon=True)
    if not data.cache and not data.sysmon:
        if not data.cache_ok and not data.sysmon_ok:
            return [], "unavailable"
        return [], "empty"

    findings: list[RawFinding] = []
    seen: set[str] = set()
    timestamp = utcnow()

    events = data.sysmon[:MAX_DNS_ENTRIES]
    data.attributed = _save_requests(ctx, events)
    for entry in data.cache[:MAX_DNS_ENTRIES] + events:
        if not isinstance(entry, dict):
            continue
        name = normalize_value("domain", entry.get("name"))
        if not name or name in seen:
            continue
        seen.add(name)
        if snapshot is not None and not ctx.conn.execute(
            "SELECT 1 FROM dns_history WHERE name=? LIMIT 1", (name,)
        ).fetchone():
            data.new += 1
        address = _first_ip(str(entry.get("data") or ""))
        ctx.conn.execute(
            "INSERT INTO dns_history (name, resolved_ip, first_seen, last_seen)"
            " VALUES (?, ?, ?, ?)"
            " ON CONFLICT(name, resolved_ip) DO UPDATE SET last_seen = excluded.last_seen",
            (name, address, timestamp, timestamp),
        )
        if allow is not None and allow.blocks_indicator(name):
            continue
        watch_hits = watch.match_domain(name) if watch is not None else []
        for item in watch_hits:
            findings.append(
                watchlist.finding_for(
                    item,
                    context=f"DNS lookup {name} -> {address or 'unknown address'}",
                    evidence={"domain": name, "resolved_ip": address},
                )
            )
            watchlist.record_hit(ctx.conn, int(item["id"]))
        matches = matcher.match_domain(name)
        if not matches:
            continue
        severity, escalate = severity_for(matches)
        contexts = sorted({str(match.get("context") or "") for match in matches if match.get("context")})
        sources = sorted({str(match.get("source") or "") for match in matches})
        findings.append(
            RawFinding(
                module=MODULE,
                title=f"DNS lookup of a known-bad domain: {name}",
                description=(
                    f"{name} resolved to {address or 'an address'} and appears in "
                    f"{', '.join(sources)}" + (f" ({', '.join(contexts[:3])})" if contexts else "") + "."
                ),
                severity=severity,  # type: ignore[arg-type]
                dedupe_key=make_dedupe_key(MODULE, name, "ioc_domain"),
                evidence={
                    "domain": name,
                    "resolved_ip": address,
                    "indicators": matches[:5],
                    "sources": sources,
                },
                entity_ref=name,
                escalate=escalate,
                guidance_key="ioc_domain",
            )
        )
    data.observed = len(seen)
    return findings, "ok" if seen else "empty"


def update_domains(ctx: CollectorContext, params: dict[str, Any]) -> CollectorResult:
    """Collect local DNS only, sharing history and matching with threat scans."""
    from ..core.allowlist import Allowlist
    from ..core.jobs import JobCancelled
    from . import dns_signatures

    requested = bool(params.get("sysmon"))
    ctx.advance(1, 3, "Reading DNS cache" + (" and Sysmon events" if requested else ""))
    data = _read_dns(ctx, include_sysmon=requested and ctx.is_elevated)
    if ctx.cancel_requested and ctx.cancel_requested():
        raise JobCancelled()
    result = CollectorResult()
    if not data.cache_ok:
        result.unavailable.append("Windows DNS cache unavailable")
    if requested and not data.sysmon_ok:
        result.unavailable.append("Sysmon DNS log unavailable. Check access and event 22 logging.")
    if data.cache or data.sysmon:
        ctx.advance(2, 3, "Matching domains against local indicators and the watchlist")
        matcher = IndicatorMatcher(
            ctx.conn, max_age_days=int(ctx.settings.get("indicator_max_age_days", 180))
        )
        result.findings, _ = _scan_dns(
            ctx, matcher, Allowlist.load(ctx.conn), watchlist.load(ctx.conn), snapshot=data
        )
    ctx.advance(3, 3, "Verifying requesting applications with Windows")
    signature_note = dns_signatures.refresh(ctx)
    result.items = data.observed
    summary = [
        f"{data.observed} domain{'s' if data.observed != 1 else ''} observed",
        f"{data.new} new", f"{len(result.findings)} local match{'es' if len(result.findings) != 1 else ''}",
    ]
    if data.cache_ok:
        summary.append(f"{len(data.cache)} cache entries")
    if signature_note:
        summary.append(signature_note)
    if requested and data.sysmon_ok:
        summary.append(f"{len(data.sysmon)} Sysmon events")
        summary.append(f"{data.attributed} domains with app details")
    if max(len(data.cache), len(data.sysmon)) >= MAX_DNS_ENTRIES:
        summary.append(f"up to {MAX_DNS_ENTRIES:,} records per source")
    if not data.observed:
        summary.append("History unchanged")
        if not requested:
            summary.append("Try Include Sysmon for the last 24 hours")
    result.notes.append(" · ".join(summary))
    return result


def _scan_process_memory(
    ctx: CollectorContext,
    rules: Any,
    disabled: set[str],
    *,
    max_processes: int = 8,
) -> list[RawFinding]:
    """YARA over process memory. Requires an elevated worker and a rule pack."""
    from ..core.winapi.process_mem import read_process_memory

    findings: list[RawFinding] = []
    if rules is None:
        return findings

    inspected = 0
    for process in psutil.process_iter(["pid", "name"]):
        if inspected >= max_processes:
            break
        if ctx.cancel_requested is not None and ctx.cancel_requested():
            return findings
        info = process.info
        pid = int(info.get("pid") or 0)
        name = str(info.get("name") or f"pid {pid}")
        if pid in {0, 4} or pid == os.getpid():
            continue
        inspected += 1
        matched: set[str] = set()
        for blob in read_process_memory(pid):
            for rule_name, _tags in _yara_matches(rules, disabled, data=blob):
                matched.add(rule_name)
        if not matched:
            continue
        findings.append(
            RawFinding(
                module=MODULE,
                title=f"YARA match in process memory: {name}",
                description=(
                    "Rule(s) matched in the memory of a running process: "
                    + ", ".join(sorted(matched)[:5])
                    + ". Fileless payloads leave no file on disk, so this is worth reviewing."
                ),
                severity="medium",
                dedupe_key=make_dedupe_key(MODULE, f"{pid}:{name}", "yara_memory"),
                evidence={"pid": pid, "process": name, "rules": sorted(matched)[:15]},
                entity_ref=f"{pid}:{name}",
                guidance_key="yara_memory",
            )
        )
    return findings


# --------------------------------------------------------------------------
# Job handler
# --------------------------------------------------------------------------


def run(ctx: CollectorContext, params: dict[str, Any] | None = None) -> CollectorResult:
    """Job handler: ``{"mode": "quick"|"full", "memory": bool}``."""
    settings = ctx.settings
    options = params or {}
    mode = str(options.get("mode") or "quick").lower()
    if mode not in {"quick", "full"}:
        mode = "quick"
    max_bytes = max(1, int(settings.get("scan_size_limit_mb", 64))) * 1024 * 1024

    result = CollectorResult()
    scan_id = _start_run(ctx, f"threatscan-{mode}")

    matcher = IndicatorMatcher(
        ctx.conn, max_age_days=int(settings.get("indicator_max_age_days", 180))
    )
    watch = watchlist.load(ctx.conn)
    if matcher.total == 0:
        result.notes.append(
            "No threat-intel indicators loaded - YARA and the local watchlist still run. "
            "Add an API key and press 'Update feeds' for feed matching."
        )

    rules = yaraforge.load_pack(ctx.conn, rules_dir=ctx.paths.rules_dir)
    disabled = yaraforge.disabled_rules(ctx.conn)
    from ..core.allowlist import Allowlist

    allow = Allowlist.load(ctx.conn)
    if allow.rules:
        disabled = disabled | allow.rules
    if rules is None:
        result.unavailable.append(
            "YARA rule pack is not installed - press 'Update rules' on the Threat scan page."
        )

    findings: list[RawFinding] = []
    seen_files = 0
    scanned_files = 0
    skipped_files = 0

    try:
        ctx.advance(0, 100, "Collecting files")
        targets = collect_targets(
            default_roots(settings),
            quick=mode == "quick",
            limit=int(settings.get("scan_max_files", MAX_FILES)),
            skiplist=set(settings.get("scan_exclusions") or []),
            progress=lambda count: ctx.advance(
                min(5, count // 500), 100, f"Collecting files ({count} found)"
            ),
        )
        seen_files = len(targets)
        current_generation = scanstate.generation(ctx.conn)
        if targets and settings.get("scan_incremental", True):
            targets, skipped_files = filter_unchanged(
                targets, load_scan_cache(ctx.conn), generation=current_generation
            )
        if not targets and not skipped_files:
            result.notes.append("Scan scope contained no matching files.")
        else:
            file_findings_list, scanned_files, cache_rows = _scan_files(
                ctx, targets, matcher, rules, disabled, max_bytes=max_bytes, allow=allow,
                watch=watch,
            )
            findings.extend(file_findings_list)
            result.items += scanned_files
            if cache_rows:
                store_scan_cache(ctx.conn, cache_rows, generation=current_generation, scan_id=scan_id)
            if skipped_files:
                result.notes.append(
                    f"{skipped_files} unchanged file(s) skipped (incremental scan)"
                )

        ctx.advance(80, 100, "Checking running processes")
        findings.extend(_scan_processes(ctx, matcher, rules, disabled, max_bytes=max_bytes, watch=watch))

        if options.get("memory"):
            if ctx.is_elevated:
                ctx.note("scanning process memory (elevated)")
                findings.extend(_scan_process_memory(ctx, rules, disabled))
            else:
                result.unavailable.append(
                    "Process memory scan skipped: it needs an elevated scan."
                )

        ctx.advance(90, 100, "Matching network connections")
        network_findings, network_ok = _scan_network(ctx, matcher, allow, watch)
        findings.extend(network_findings)
        if not network_ok:
            result.unavailable.append("Network connections (access denied for some processes)")

        ctx.advance(94, 100, "Matching DNS cache and Sysmon event 22")
        dns_findings, dns_status = _scan_dns(ctx, matcher, allow, watch)
        findings.extend(dns_findings)
        if dns_status == "unavailable":
            result.unavailable.append(
                "DNS sources (Get-DnsClientCache and Sysmon event 22 unavailable)"
            )
        elif dns_status == "empty":
            result.notes.append(
                "DNS sources are empty (resolver cache empty and no Sysmon event 22 queries), "
                "so the DNS phase had nothing to match."
            )

        ctx.advance(97, 100, "Recording results")
        # Stamp every finding with the run that produced it, so the run detail
        # page is exact even when the finding already existed from an earlier scan.
        for finding in findings:
            finding.scan_ref = scan_id
        result.findings.extend(findings)
        result.notes.append(
            f"{mode} scan: {scanned_files} files, {matcher.total} matchable indicators, "
            f"{len(findings)} findings"
        )
        _finish_run(
            ctx,
            scan_id,
            state="done",
            seen=seen_files,
            scanned=scanned_files,
            expected_findings=len(findings),
            notes=result.notes,
            unavailable=result.unavailable,
        )
        ctx.note(f"threat scan complete ({mode}): {len(findings)} findings")
        return result
    except Exception as exc:
        _finish_run(
            ctx,
            scan_id,
            state="failed",
            seen=seen_files,
            scanned=scanned_files,
            error=str(exc)[:400],
            notes=result.notes,
            unavailable=result.unavailable,
        )
        raise


def recent_runs(conn: Any, limit: int = 10) -> list[Any]:
    return list(conn.execute("SELECT * FROM scan_runs ORDER BY id DESC LIMIT ?", (limit,)))


def stats(conn: Any) -> dict[str, Any]:
    row = conn.execute(
        "SELECT files_scanned, finished_at FROM scan_runs WHERE state = 'done'"
        " ORDER BY id DESC LIMIT 1"
    ).fetchone()
    return {
        "last_scanned": int(row["files_scanned"]) if row else 0,
        "last_finished": row["finished_at"] if row else None,
    }
