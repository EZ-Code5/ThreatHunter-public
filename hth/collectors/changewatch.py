"""Change watcher: baseline sensitive files and report what changed.

Watched by default:

* the hosts file
* both Startup folders (shallow - files only, no recursion)
* PowerShell profile scripts
* every browser profile's **extension manifests only** (Chromium writes LevelDB
  and cache files constantly; watching those recursively would produce an
  unusable alert stream)
* any extra paths the user adds in Settings

A change is reported once, at Low severity, and can be accepted, which refreshes
the stored baseline for that path and resolves the finding.
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..config import get_meta, set_meta
from ..core.findings import make_dedupe_key, utcnow
from ..core.models import CollectorContext, CollectorResult, RawFinding

MODULE = "changewatch"

#: Files bigger than this are compared by size + mtime only.
HASH_LIMIT = 8 * 1024 * 1024
MAX_FILES_PER_ROOT = 5000
MAX_DEPTH = 6

#: Default number of changed files in one root that looks like encryption activity.
DEFAULT_BURST_THRESHOLD = 50

#: Extensions used by known ransomware families.
RANSOM_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".locked",
        ".encrypted",
        ".crypt",
        ".crypted",
        ".enc",
        ".locky",
        ".zepto",
        ".cerber",
        ".crinf",
        ".r5a",
        ".xtbl",
        ".wncry",
        ".wcry",
        ".ryk",
        ".krab",
        ".sage",
        ".phobos",
        ".makop",
        ".conti",
        ".lockbit",
        ".babuk",
        ".djvu",
        ".stop",
    }
)

#: Phrases that only appear in ransom notes. Deliberately specific: a file called
#: "README.md" is not evidence of anything.
RANSOM_NOTE_MARKERS: tuple[str, ...] = (
    "how to decrypt",
    "how_to_decrypt",
    "decrypt instruction",
    "decryption key",
    "restore your files",
    "restore_your_files",
    "recover your files",
    "recover_files",
    "your files are",
    "files have been encrypted",
    "help_decrypt",
    "readme_decrypt",
    "!readme!",
)


@dataclass(slots=True)
class WatchRoot:
    """One watched location."""

    path: str
    mode: str  # file | dir | dir_shallow | manifests
    label: str


@dataclass(slots=True)
class Sighting:
    """The current state of one watched path."""

    kind: str
    size: int
    mtime: float
    sha256: str | None


# --------------------------------------------------------------------------
# Root discovery
# --------------------------------------------------------------------------


def _system_root() -> Path:
    return Path(os.environ.get("SystemRoot") or r"C:\Windows")


def _browser_profiles() -> list[Path]:
    local = os.environ.get("LOCALAPPDATA")
    if not local:
        return []
    profiles: list[Path] = []
    for vendor, product in (
        ("Google", "Chrome"),
        ("Microsoft", "Edge"),
    ):
        user_data = Path(local) / vendor / product / "User Data"
        try:
            if not user_data.is_dir():
                continue
            for child in user_data.iterdir():
                # Chromium keeps dozens of component directories next to the real
                # profiles; only Default and "Profile N" contain extensions.
                if child.is_dir() and (child.name == "Default" or child.name.startswith("Profile ")):
                    profiles.append(child)
        except OSError:
            continue
    return profiles


def default_roots() -> list[WatchRoot]:
    """Every location watched without any configuration."""
    roots: list[WatchRoot] = []

    hosts = _system_root() / "System32" / "drivers" / "etc" / "hosts"
    roots.append(WatchRoot(str(hosts), "file", "hosts file"))

    appdata = os.environ.get("APPDATA")
    programdata = os.environ.get("PROGRAMDATA")
    users = os.environ.get("USERPROFILE")
    startup_suffix = Path("Microsoft") / "Windows" / "Start Menu" / "Programs" / "Startup"
    if appdata:
        roots.append(WatchRoot(str(Path(appdata) / startup_suffix), "dir_shallow", "Startup (user)"))
    if programdata:
        roots.append(
            WatchRoot(str(Path(programdata) / startup_suffix), "dir_shallow", "Startup (all users)")
        )

    if users:
        documents = Path(users) / "Documents"
        for profile in (
            documents / "PowerShell" / "profile.ps1",
            documents / "WindowsPowerShell" / "profile.ps1",
        ):
            roots.append(WatchRoot(str(profile), "file", f"PowerShell profile ({profile.parent.name})"))

    for profile in _browser_profiles():
        browser = "Chrome" if "Chrome" in str(profile) else "Edge"
        roots.append(
            WatchRoot(str(profile), "manifests", f"{browser} extensions ({profile.name})")
        )
    return roots


def extra_roots(conn: Any) -> list[WatchRoot]:
    """User-added paths from the ``watch_paths`` setting."""
    import json

    row = conn.execute("SELECT value FROM settings WHERE key = 'watch_paths'").fetchone()
    if row is None:
        return []
    try:
        configured = json.loads(row["value"])
    except (TypeError, ValueError):
        return []
    roots: list[WatchRoot] = []
    for raw in configured if isinstance(configured, list) else []:
        text = str(raw).strip()
        if not text:
            continue
        path = Path(os.path.expandvars(text))
        mode = "dir" if path.is_dir() else "file"
        roots.append(WatchRoot(str(path), mode, "custom path"))
    return roots


# --------------------------------------------------------------------------
# Walking
# --------------------------------------------------------------------------


def _hash(path: Path) -> str | None:
    try:
        if path.stat().st_size > HASH_LIMIT:
            return None
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def _sighting(path: Path, kind: str = "file") -> Sighting | None:
    try:
        info = path.stat()
    except OSError:
        return None
    return Sighting(kind=kind, size=info.st_size, mtime=info.st_mtime, sha256=_hash(path))


def _iter_manifests(root: Path) -> Iterator[Path]:
    extensions = root / "Extensions"
    try:
        entries = [child for child in extensions.iterdir() if child.is_dir()]
    except OSError:
        return
    for extension in entries:
        try:
            versions = [child for child in extension.iterdir() if child.is_dir()]
        except OSError:
            continue
        for version in versions:
            manifest = version / "manifest.json"
            if manifest.is_file():
                yield manifest


def _iter_root(root: WatchRoot) -> Iterator[tuple[str, Path, str]]:
    """Yield ``(relative path, absolute path, kind)`` for one root."""
    base = Path(root.path)
    if root.mode == "file":
        if base.is_file():
            yield base.name, base, "file"
        return

    if root.mode == "manifests":
        for manifest in _iter_manifests(base):
            try:
                rel = str(manifest.relative_to(base))
            except ValueError:
                continue
            yield rel.replace("\\", "/"), manifest, "manifest"
        return

    if not base.is_dir():
        return

    if root.mode == "dir_shallow":
        try:
            children = sorted(child for child in base.iterdir() if child.is_file())
        except OSError:
            return
        for child in children:
            if child.name.lower() in {"desktop.ini", "thumbs.db"}:
                continue
            yield child.name, child, "file"
        return

    # Recursive, bounded.
    seen = 0
    for current, dirnames, filenames in os.walk(base):
        depth = str(current).count(os.sep) - str(base).count(os.sep)
        if depth >= MAX_DEPTH:
            dirnames[:] = []
        for name in filenames:
            if seen >= MAX_FILES_PER_ROOT:
                return
            path = Path(current) / name
            try:
                rel = str(path.relative_to(base))
            except ValueError:
                continue
            seen += 1
            yield rel.replace("\\", "/"), path, "file"


def _collect(root: WatchRoot) -> dict[str, Sighting]:
    current: dict[str, Sighting] = {}
    for rel, path, kind in _iter_root(root):
        sighting = _sighting(path, kind)
        if sighting is not None:
            current[rel] = sighting
    return current


# --------------------------------------------------------------------------
# Scan
# --------------------------------------------------------------------------


def is_ransom_note(name: str) -> bool:
    """True for filenames that are ransom notes and not ordinary documentation."""
    lowered = name.lower()
    return any(marker in lowered for marker in RANSOM_NOTE_MARKERS)


def has_ransom_extension(name: str) -> bool:
    return Path(name).suffix.lower() in RANSOM_EXTENSIONS


def ransomware_findings(
    root: WatchRoot,
    changed: list[str],
    *,
    threshold: int = DEFAULT_BURST_THRESHOLD,
    baseline: bool = False,
    day: str | None = None,
) -> list[RawFinding]:
    """Ransomware indicators inside one watched root.

    ``baseline`` suppresses only the *burst* rule: on a first scan hundreds of
    files are new by definition. A note or an encrypted extension is reported even
    then, because those are states, not changes.
    """
    stamp = day or utcnow()[:10]
    findings: list[RawFinding] = []

    notes = [name for name in changed if is_ransom_note(Path(name).name)]
    if notes:
        findings.append(
            RawFinding(
                module=MODULE,
                title=f"Ransom note appeared in {root.label}",
                description=(
                    "A file named like a ransom note was created or modified: "
                    + ", ".join(notes[:3])
                    + ". Treat this as an active incident: disconnect the network and check the "
                    "affected folder before doing anything else."
                ),
                severity="high",
                dedupe_key=make_dedupe_key(MODULE, f"{root.path}|note", stamp),
                evidence={"root": root.path, "files": notes[:10], "count": len(notes)},
                entity_ref=f"{root.path}|ransom_note",
                guidance_key="ransomware_note",
                escalate=True,
            )
        )

    encrypted = [name for name in changed if has_ransom_extension(name)]
    if encrypted:
        suffixes = sorted({Path(name).suffix.lower() for name in encrypted})
        findings.append(
            RawFinding(
                module=MODULE,
                title=f"Encrypted file extensions appeared in {root.label}",
                description=(
                    f"{len(encrypted)} file(s) now end in {', '.join(suffixes)}. That is the "
                    "signature of ransomware renaming your documents. Disconnect the network now."
                ),
                severity="high",
                dedupe_key=make_dedupe_key(MODULE, f"{root.path}|encrypted", stamp),
                evidence={
                    "root": root.path,
                    "suffixes": suffixes,
                    "files": encrypted[:10],
                    "count": len(encrypted),
                },
                entity_ref=f"{root.path}|ransom_encrypted",
                guidance_key="ransomware_extension",
                escalate=True,
            )
        )

    if not baseline and len(changed) >= max(1, threshold):
        findings.append(
            RawFinding(
                module=MODULE,
                title=f"{len(changed)} files changed at once in {root.label}",
                description=(
                    "A burst of modifications in a single scan is how encryption looks from the "
                    "outside. If you were not copying, extracting or installing something, stop "
                    "and check the folder."
                ),
                severity="high",
                dedupe_key=make_dedupe_key(MODULE, f"{root.path}|burst", stamp),
                evidence={
                    "root": root.path,
                    "count": len(changed),
                    "threshold": threshold,
                    "examples": changed[:10],
                },
                entity_ref=f"{root.path}|ransom_burst",
                guidance_key="ransomware_burst",
                escalate=True,
            )
        )
    return findings


def _finding(root: WatchRoot, rel: str, reason: str, title: str, description: str) -> RawFinding:
    entity = f"{root.path}|{rel}"
    return RawFinding(
        module=MODULE,
        title=title,
        description=description,
        severity="low",
        dedupe_key=make_dedupe_key(MODULE, entity, reason),
        evidence={
            "root": root.path,
            "path": str(Path(root.path) / rel) if root.mode != "file" else root.path,
            "relative_path": rel,
            "change": reason,
            "label": root.label,
        },
        entity_ref=entity,
        guidance_key=reason,
    )


def run(ctx: CollectorContext, params: dict[str, Any] | None = None) -> CollectorResult:
    """Job handler: snapshot every watched root and diff against the baseline."""
    result = CollectorResult()
    roots = default_roots() + extra_roots(ctx.conn)
    timestamp = utcnow()
    findings: list[RawFinding] = []
    watched = 0

    for index, root in enumerate(roots, start=1):
        if ctx.cancel_requested is not None and ctx.cancel_requested():
            from ..core.jobs import JobCancelled

            raise JobCancelled()
        ctx.advance(index, len(roots), f"Checking {root.label}")

        current = _collect(root)
        watched += len(current)
        previous = {
            row["rel_path"]: row
            for row in ctx.conn.execute(
                "SELECT rel_path, size, mtime, sha256, state FROM baseline WHERE root = ?",
                (root.path,),
            )
        }
        # The first scan of a location is a baseline: reporting every existing
        # file as "new" would train the user to ignore the page (same reasoning
        # as the persistence auditor's baseline scan). An empty folder leaves no
        # rows behind, so the fact that a root was baselined is stored in
        # app_meta - otherwise a burst in an empty folder would never be noticed.
        marker = f"watch_baseline:{root.path}"
        first_scan = get_meta(ctx.conn, marker) is None and not previous
        set_meta(ctx.conn, marker, timestamp)
        changed_paths: list[str] = []

        for rel, sighting in current.items():
            row = previous.get(rel)
            if row is None:
                changed_paths.append(rel)
                if not first_scan:
                    findings.append(
                        _finding(
                            root,
                            rel,
                            "added",
                            f"New file in watched location: {rel}",
                            f"{rel} appeared under {root.label} since the last scan.",
                        )
                    )
            elif _changed(row, sighting):
                changed_paths.append(rel)
                findings.append(
                    _finding(
                        root,
                        rel,
                        "modified",
                        f"Watched file changed: {rel}",
                        f"{rel} under {root.label} was modified since the last baseline.",
                    )
                )
            _upsert(ctx.conn, root, rel, sighting, timestamp, state="present")

        for rel, row in previous.items():
            if rel in current:
                continue
            if row["state"] == "missing":
                continue
            changed_paths.append(rel)
            findings.append(
                _finding(
                    root,
                    rel,
                    "removed",
                    f"Watched file removed: {rel}",
                    f"{rel} under {root.label} is gone. Accept this if you removed it yourself.",
                )
            )
            ctx.conn.execute(
                "UPDATE baseline SET state = 'missing', last_seen = ? WHERE root = ? AND rel_path = ?",
                (timestamp, root.path, rel),
            )

        # Ransomware canary: notes, encrypted extensions, and mass modification.
        findings.extend(
            ransomware_findings(
                root,
                changed_paths,
                threshold=int(
                    ctx.settings.get("ransomware_burst_threshold", DEFAULT_BURST_THRESHOLD)
                ),
                baseline=first_scan,
            )
        )

    result.items = watched
    result.findings.extend(findings)
    ctx.note(f"change watcher: {len(roots)} roots, {watched} files, {len(findings)} changes")
    return result


def _changed(row: Any, sighting: Sighting) -> bool:
    """Compare a stored row with the current sighting."""
    if row["sha256"] and sighting.sha256:
        return row["sha256"] != sighting.sha256
    if int(row["size"]) != sighting.size:
        return True
    return abs(float(row["mtime"]) - sighting.mtime) > 1.0


def _upsert(
    conn: Any,
    root: WatchRoot,
    rel: str,
    sighting: Sighting,
    timestamp: str,
    *,
    state: str,
) -> None:
    conn.execute(
        "INSERT INTO baseline (root, rel_path, kind, size, mtime, sha256, state, first_seen, last_seen)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
        " ON CONFLICT(root, rel_path) DO UPDATE SET kind = excluded.kind, size = excluded.size,"
        " mtime = excluded.mtime, sha256 = excluded.sha256, state = excluded.state,"
        " last_seen = excluded.last_seen",
        (root.path, rel, sighting.kind, sighting.size, sighting.mtime, sighting.sha256, state,
         timestamp, timestamp),
    )


# --------------------------------------------------------------------------
# Accept / list
# --------------------------------------------------------------------------


def accept_change(conn: Any, root: str, rel_path: str) -> str:
    """Re-baseline one path and resolve its findings. Returns a short message."""
    path = Path(root) if Path(root).name == rel_path else Path(root) / rel_path
    timestamp = utcnow()
    sighting = _sighting(path) if path.is_file() else None
    entity = f"{root}|{rel_path}"

    if sighting is None:
        conn.execute("DELETE FROM baseline WHERE root = ? AND rel_path = ?", (root, rel_path))
        message = f"Stopped watching {rel_path} (the file is gone)."
    else:
        conn.execute(
            "UPDATE baseline SET size = ?, mtime = ?, sha256 = ?, state = 'accepted',"
            " accepted_at = ?, last_seen = ? WHERE root = ? AND rel_path = ?",
            (
                sighting.size,
                sighting.mtime,
                sighting.sha256,
                timestamp,
                timestamp,
                root,
                rel_path,
            ),
        )
        message = f"Baseline updated for {rel_path}."

    conn.execute(
        "UPDATE findings SET status = 'resolved', auto_resolved = 0, decision_at = ?"
        " WHERE module = ? AND entity_ref = ?"
        " AND status NOT IN ('false_positive')",
        (timestamp, MODULE, entity),
    )
    return message


def stats(conn: Any) -> dict[str, int]:
    total = conn.execute("SELECT COUNT(*) FROM baseline WHERE state != 'missing'").fetchone()[0]
    roots = conn.execute("SELECT COUNT(DISTINCT root) FROM baseline").fetchone()[0]
    pending = conn.execute(
        "SELECT COUNT(*) FROM findings WHERE module = ? AND status = 'new'", (MODULE,)
    ).fetchone()[0]
    return {"files": total, "roots": roots, "pending": pending}


def watched_roots(conn: Any) -> list[Any]:
    """Per-root counts for the UI."""
    return list(
        conn.execute(
            "SELECT root, COUNT(*) AS files, MAX(last_seen) AS last_seen FROM baseline"
            " WHERE state != 'missing' GROUP BY root ORDER BY root"
        )
    )


__all__ = [
    "WatchRoot",
    "accept_change",
    "default_roots",
    "extra_roots",
    "run",
    "stats",
    "watched_roots",
]
