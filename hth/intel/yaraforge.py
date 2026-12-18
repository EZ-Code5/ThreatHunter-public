"""YARA Forge rule pack: download, verify, compile once, cache the result.

The pack is compiled a single time and saved with ``Rules.save()`` so a scan
loads a binary blob in milliseconds instead of recompiling thousands of rules.

Safety rules from the PRD:

* HTTPS only, from the GitHub Releases API of ``YARAHQ/yara-forge``,
* the payload must be a valid ZIP,
* only ``.yar`` / ``.yara`` entries are extracted, and zip-slip is rejected,
* a rule that fails to compile is dropped rather than failing the whole pack.
"""

from __future__ import annotations

import io
import json
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

import httpx
import yara

from ..core.findings import utcnow
from .base import USER_AGENT, build_client

LATEST_RELEASE_URL = "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest"

ASSETS = {
    "core": "yara-forge-rules-core.zip",
    "extended": "yara-forge-rules-extended.zip",
}

#: Refuse anything implausibly large before reading it into memory.
MAX_PACK_BYTES = 200 * 1024 * 1024

_ALLOWED_SUFFIXES = {".yar", ".yara"}

PACK_FILENAME = "yara-forge-{package}.yarc"
META_VERSION = "yara_pack_version"
META_RULES = "yara_rule_count"
META_COMPILED = "yara_pack_compiled_at"
META_PACKAGE = "yara_package"
META_SOURCE = "yara_pack_source"


@dataclass(slots=True)
class YaraPack:
    """Metadata about the currently installed rule pack."""

    version: str = ""
    rule_count: int = 0
    compiled_at: str = ""
    package: str = "core"
    path: str = ""
    dropped_files: int = 0

    @property
    def installed(self) -> bool:
        return bool(self.path) and Path(self.path).is_file()


class YaraError(Exception):
    """Raised when a pack cannot be downloaded, verified or compiled."""


def _safe_members(archive: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    """Return only rule files, rejecting absolute paths and traversal."""
    members: list[zipfile.ZipInfo] = []
    for info in archive.infolist():
        if info.is_dir():
            continue
        name = info.filename.replace("\\", "/")
        pure = PurePosixPath(name)
        if pure.is_absolute() or ".." in pure.parts:
            continue
        if pure.suffix.lower() not in _ALLOWED_SUFFIXES:
            continue
        members.append(info)
    return members


def _download_https(
    client: httpx.Client, url: str, *, max_hops: int = 5
) -> httpx.Response:
    """Follow redirects manually, refusing anything that leaves HTTPS.

    GitHub serves release assets through a 302 to ``objects.githubusercontent.com``.
    A blanket ``follow_redirects=True`` would also follow a redirect to plain HTTP,
    which the PRD forbids.
    """
    from urllib.parse import urljoin

    current = url
    for _ in range(max_hops):
        if not current.lower().startswith("https://"):
            raise YaraError("refusing a non-HTTPS download URL")
        try:
            response = client.get(
                current, headers={"User-Agent": USER_AGENT}, timeout=120.0
            )
        except httpx.HTTPError as exc:
            raise YaraError(f"download failed: {type(exc).__name__}") from exc

        if response.status_code in {301, 302, 303, 307, 308}:
            location = response.headers.get("location")
            if not location:
                raise YaraError("redirect without a Location header")
            current = urljoin(current, location)
            if not current.lower().startswith("https://"):
                raise YaraError("refusing a redirect away from HTTPS")
            continue
        return response
    raise YaraError("too many redirects while downloading the rule pack")


def download_pack(client: httpx.Client, package: str = "core") -> tuple[bytes, str]:
    """Fetch the latest pack. Returns ``(zip_bytes, release_tag)``."""
    asset_name = ASSETS.get(package)
    if asset_name is None:
        raise YaraError(f"unknown rule package: {package}")

    try:
        response = client.get(LATEST_RELEASE_URL, headers={"Accept": "application/vnd.github+json"})
    except httpx.HTTPError as exc:
        raise YaraError(f"release lookup failed: {type(exc).__name__}") from exc
    if response.status_code != 200:
        raise YaraError(f"release lookup returned HTTP {response.status_code}")

    try:
        payload = response.json()
    except ValueError as exc:
        raise YaraError("release lookup returned invalid JSON") from exc

    tag = str(payload.get("tag_name") or "unknown")
    url = next(
        (
            str(asset.get("browser_download_url"))
            for asset in payload.get("assets") or []
            if asset.get("name") == asset_name
        ),
        None,
    )
    if not url:
        raise YaraError(f"{asset_name} is not attached to release {tag}")
    if not url.lower().startswith("https://"):
        raise YaraError("refusing a non-HTTPS download URL")

    archive = _download_https(client, url)
    if archive.status_code != 200:
        raise YaraError(f"download returned HTTP {archive.status_code}")
    if len(archive.content) > MAX_PACK_BYTES:
        raise YaraError("rule pack is implausibly large")
    return archive.content, tag


def extract_rules(zip_bytes: bytes) -> dict[str, str]:
    """Return ``{filename: source}`` for the rule files in the archive."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(zip_bytes))
    except zipfile.BadZipFile as exc:
        raise YaraError("download is not a valid zip archive") from exc

    sources: dict[str, str] = {}
    with archive:
        for info in _safe_members(archive):
            try:
                blob = archive.read(info)
            except (zipfile.BadZipFile, OSError):
                continue
            text = blob.decode("utf-8", errors="replace")
            if "rule " not in text:
                continue
            key = PurePosixPath(info.filename.replace("\\", "/")).name
            sources[key] = text
    if not sources:
        raise YaraError("the archive contained no .yar/.yara rule files")
    return sources


def _compiles(text: str) -> bool:
    try:
        yara.compile(source=text)
    except yara.Error:
        return False
    return True


def compile_rules(sources: dict[str, str]) -> tuple[yara.Rules, int]:
    """Compile the pack, dropping individual files that do not compile."""
    try:
        return yara.compile(sources=sources, includes=False), 0
    except yara.Error:
        pass

    # Slow path: find the offenders, then compile the rest together.
    good: dict[str, str] = {}
    dropped = 0
    for name, text in sources.items():
        if _compiles(text):
            good[name] = text
        else:
            dropped += 1
    if not good:
        raise YaraError("no rule file in the pack could be compiled")

    try:
        return yara.compile(sources=good, includes=False), dropped
    except yara.Error:
        pass

    # Identifier collisions between files: keep only what works together.
    accepted: dict[str, str] = {}
    for name, text in good.items():
        trial = dict(accepted)
        trial[name] = text
        try:
            yara.compile(sources=trial, includes=False)
        except yara.Error:
            dropped += 1
            continue
        accepted = trial
    if not accepted:
        raise YaraError("no rule file in the pack could be compiled")
    return yara.compile(sources=accepted, includes=False), dropped


def _rule_index(rules: yara.Rules) -> list[tuple[str, str, list[str]]]:
    """``(name, namespace, tags)`` for every rule in the pack."""
    indexed: list[tuple[str, str, list[str]]] = []
    try:
        for rule in rules:
            indexed.append(
                (
                    str(getattr(rule, "identifier", "")),
                    str(getattr(rule, "namespace", "") or ""),
                    [str(tag) for tag in (getattr(rule, "tags", []) or [])],
                )
            )
    except Exception:  # pragma: no cover - defensive against yara-python versions
        return indexed
    return indexed


def update_pack(
    conn: Any,
    *,
    package: str = "core",
    client: httpx.Client | None = None,
    rules_dir: Path,
    progress=None,
) -> YaraPack:
    """Download, compile and install the rule pack."""
    rules_dir.mkdir(parents=True, exist_ok=True)
    rules_dir_resolved = rules_dir.resolve()

    if progress is not None:
        progress(1, 4, "Looking up the latest YARA Forge release")
    owned_client = client is None
    http = client or build_client()
    try:
        zip_bytes, tag = download_pack(http, package)
        if progress is not None:
            progress(2, 4, "Extracting rule files")
        sources = extract_rules(zip_bytes)
        if progress is not None:
            progress(3, 4, f"Compiling {len(sources)} rule files")
        rules, dropped = compile_rules(sources)
    finally:
        if owned_client:
            http.close()

    pack_path = (rules_dir / PACK_FILENAME.format(package=package)).resolve()
    if rules_dir_resolved not in pack_path.parents:
        raise YaraError("refusing to write the compiled pack outside the rules directory")
    rules.save(str(pack_path))

    indexed = _rule_index(rules)
    names = [name for name, _, _ in indexed]
    # Rules that vanished from the pack are removed; rules that are still there
    # keep whatever enabled/disabled state the user chose.
    if names:
        placeholders = ",".join("?" * len(names))
        conn.execute(f"DELETE FROM yara_rules WHERE name NOT IN ({placeholders})", names)
    else:
        conn.execute("DELETE FROM yara_rules")
    conn.executemany(
        "INSERT INTO yara_rules (name, namespace, tags, enabled, matches)"
        " VALUES (?, ?, ?, 1, 0)"
        " ON CONFLICT(name) DO UPDATE SET namespace = excluded.namespace,"
        " tags = excluded.tags",
        [(name, namespace, json.dumps(tags)) for name, namespace, tags in indexed],
    )

    meta = {
        META_VERSION: tag,
        META_RULES: str(len(indexed)),
        META_COMPILED: utcnow(),
        META_PACKAGE: package,
        META_SOURCE: PACK_FILENAME.format(package=package),
    }
    for key, value in meta.items():
        conn.execute(
            "INSERT INTO app_meta (key, value) VALUES (?, ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )

    if progress is not None:
        progress(4, 4, "Rule pack installed")

    from ..core import scanstate

    scanstate.bump(conn)
    return YaraPack(
        version=tag,
        rule_count=len(indexed),
        compiled_at=meta[META_COMPILED],
        package=package,
        path=str(pack_path),
        dropped_files=dropped,
    )


def installed_pack(conn: Any, *, rules_dir: Path, package: str = "core") -> YaraPack:
    """Read the current pack metadata without touching the filesystem twice."""
    meta = {
        row["key"]: row["value"]
        for row in conn.execute(
            "SELECT key, value FROM app_meta WHERE key IN (?, ?, ?)",
            (META_VERSION, META_RULES, META_COMPILED),
        )
    }
    path = rules_dir / PACK_FILENAME.format(package=package)
    return YaraPack(
        version=meta.get(META_VERSION, ""),
        rule_count=int(meta.get(META_RULES, "0") or 0),
        compiled_at=meta.get(META_COMPILED, ""),
        package=package,
        path=str(path),
    )


def load_pack(conn: Any, *, rules_dir: Path, package: str = "core") -> yara.Rules | None:
    """Load the compiled pack, or ``None`` when it has not been installed."""
    pack = installed_pack(conn, rules_dir=rules_dir, package=package)
    if not pack.installed:
        return None
    try:
        return yara.load(pack.path)
    except (yara.Error, OSError):
        return None


def disabled_rules(conn: Any) -> set[str]:
    return {
        row["name"]
        for row in conn.execute("SELECT name FROM yara_rules WHERE enabled = 0")
    }


def set_rule_enabled(conn: Any, name: str, enabled: bool) -> bool:
    from ..core import scanstate

    row = conn.execute("SELECT enabled FROM yara_rules WHERE name = ?", (name,)).fetchone()
    if row is None:
        return False
    if bool(row[0]) != enabled:
        conn.execute("UPDATE yara_rules SET enabled = ? WHERE name = ?", (int(enabled), name))
        scanstate.bump(conn)
    return True


def enable_all(conn: Any) -> None:
    from ..core import scanstate

    if conn.execute("UPDATE yara_rules SET enabled = 1 WHERE enabled = 0").rowcount:
        scanstate.bump(conn)


def record_match(conn: Any, names: list[str]) -> None:
    """Bump match counters so the UI can show which rules fire on this machine."""
    if not names:
        return
    now = utcnow()
    conn.executemany(
        "UPDATE yara_rules SET matches = matches + 1, last_matched = ? WHERE name = ?",
        [(now, name) for name in names],
    )


def _rule_clause(
    *, only_matched: bool = False, query: str | None = None
) -> tuple[str, list[Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if only_matched:
        clauses.append("matches > 0")
    text = (query or "").strip()
    if text:
        pattern = f"%{text}%"
        clauses.append("(name LIKE ? OR namespace LIKE ? OR tags LIKE ?)")
        params.extend([pattern, pattern, pattern])
    return (" WHERE " + " AND ".join(clauses) if clauses else ""), params


def rule_count(conn: Any, *, only_matched: bool = False, query: str | None = None) -> int:
    clause, params = _rule_clause(only_matched=only_matched, query=query)
    return int(
        conn.execute(f"SELECT COUNT(*) FROM yara_rules{clause}", params).fetchone()[0]
    )


def rule_rows(
    conn: Any,
    *,
    only_matched: bool = False,
    query: str | None = None,
    limit: int = 500,
    offset: int = 0,
) -> list[Any]:
    clause, params = _rule_clause(only_matched=only_matched, query=query)
    params.extend([max(1, int(limit)), max(0, int(offset))])
    return list(
        conn.execute(
            f"SELECT * FROM yara_rules{clause}"
            " ORDER BY matches DESC, name LIMIT ? OFFSET ?",
            params,
        )
    )
