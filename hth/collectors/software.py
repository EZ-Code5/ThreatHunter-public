"""Installed software with updates available, from ``winget upgrade``.

This is the honest version of "am I running something old?": winget already
knows the installed and current versions, so no CVE-to-CPE matching is needed.
It only ever *reads*; nothing is installed, upgraded or downloaded by this
module, and it works unelevated.

Caveats the UI repeats:

* "out of date" is not "vulnerable" - we have no patch data,
* ``Unknown`` means winget cannot read the installed version,
* a package that is pinned or installed outside winget may not appear.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from ..core.findings import auto_close, make_dedupe_key, utcnow
from ..core.models import CollectorContext, CollectorResult, RawFinding
from ..core.winapi import registry

MODULE = "software"

COMMAND: tuple[str, ...] = (
    "winget",
    "upgrade",
    "--include-unknown",
    "--accept-source-agreements",
    "--disable-interactivity",
)

SUMMARY_ENTITY = "winget:upgrades"

MAX_ROWS = 500
MAX_EXAMPLES = 10

#: winget prints these as the source column; they distinguish a five-column row
#: from a four-column one where the name overflowed its column.
SOURCES = {"winget", "msstore"}


@dataclass(slots=True)
class Package:
    name: str
    package_id: str
    installed: str
    available: str
    source: str | None = None


#: Comparators that winget prints before a pinned version.
_COMPARATORS = {"<", "<=", ">", ">=", "=", "~"}

_VERSION_RE = re.compile(r"^\d+(?:\.\d+)+(?:[-+._a-z0-9]*)?$", re.IGNORECASE)
_YEAR_RE = re.compile(r"^\d{4,}$")
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")


def _is_version(token: str) -> bool:
    """A token that belongs to the version columns, not the package id.

    Kept tight on purpose: ``7zip.7zip`` starts with a digit but is an id, so a
    version must have at least one ``digits.digits`` group.
    """
    lowered = token.strip().strip("()").lower()
    if lowered in {"unknown", "n/a"}:
        return True
    candidate = lowered[1:] if lowered.startswith("v") else lowered
    return bool(_VERSION_RE.match(candidate) or _YEAR_RE.match(candidate))


def parse_upgrade_table(text: str) -> list[Package]:
    """Parse the table printed by ``winget upgrade``.

    Works from the right: the source is the last token when it is a known one,
    the available version is next, then the installed version (which may be two
    tokens, ``< 1.2.3``), then the package id - the first token that is not
    version-shaped. Everything to its left is the product name.

    This handles the cases that break column splitting: a long product name
    overflowing its column, and a version exactly as wide as its column (Teams
    prints with single spaces between the last three columns).
    """
    rows: list[Package] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or set(line) <= {"-", " "}:
            continue
        if line.lower().startswith("name ") and "available" in line.lower():
            continue
        lowered = line.lower()
        if (
            "upgrades available" in lowered
            or "no installed package" in lowered
            or "no applicable upgrade" in lowered
        ):
            continue

        parts = line.split()
        if len(parts) < 4:
            continue

        source: str | None = None
        if parts[-1].lower() in SOURCES:
            source = parts.pop()
            if len(parts) < 4:
                continue
        available = parts.pop()

        index: int | None = None
        for position in range(len(parts) - 1, 0, -1):
            token = parts[position]
            if token in _COMPARATORS or _is_version(token):
                continue
            index = position
            break
        if index is None:
            continue

        package_id = parts[index]
        name = " ".join(parts[:index]).strip()
        installed_tokens = parts[index + 1 :]
        if not name or not package_id or not _ID_RE.match(package_id):
            continue
        # A real row ends in a version-shaped installed value and available
        # version; this keeps prose warnings out of the table.
        last_installed = installed_tokens[-1].strip("()") if installed_tokens else ""
        if not _is_version(last_installed) or not _is_version(available):
            continue
        installed = " ".join(installed_tokens).strip()
        rows.append(
            Package(
                name=name,
                package_id=package_id,
                installed=installed or "Unknown",
                available=available or "Unknown",
                source=source,
            )
        )
        if len(rows) >= MAX_ROWS:
            break
    return rows


def is_recognised(text: str) -> bool:
    """Whether the output is a winget upgrade answer rather than an error."""
    lowered = (text or "").lower()
    return (
        "upgrades available" in lowered
        or "no installed package" in lowered
        or "no applicable upgrade" in lowered
        or "name" in lowered and "available" in lowered
    )


def sync(conn: Any, packages: list[Package], *, now: str | None = None) -> int:
    """Replace the stored snapshot with this one; return how many are new."""
    timestamp = now or utcnow()
    previously = {
        row["package_id"]
        for row in conn.execute("SELECT package_id FROM software")
    }
    for package in packages:
        conn.execute(
            "INSERT INTO software (package_id, name, installed, available, source,"
            " first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(package_id) DO UPDATE SET name = excluded.name,"
            " installed = excluded.installed, available = excluded.available,"
            " source = excluded.source, last_seen = excluded.last_seen",
            (
                package.package_id,
                package.name,
                package.installed,
                package.available,
                package.source,
                timestamp,
                timestamp,
            ),
        )
    ids = [package.package_id for package in packages]
    if ids:
        placeholders = ",".join("?" * len(ids))
        conn.execute(f"DELETE FROM software WHERE package_id NOT IN ({placeholders})", ids)
    else:
        conn.execute("DELETE FROM software")
    return len(set(ids) - previously)


def summary_finding(packages: list[Package]) -> list[RawFinding]:
    """One Low finding for the whole list, plus resolution when it empties."""
    key = make_dedupe_key(MODULE, SUMMARY_ENTITY, "updates_available")
    if not packages:
        return []
    examples = [
        {
            "name": package.name,
            "installed": package.installed,
            "available": package.available,
        }
        for package in packages[:MAX_EXAMPLES]
    ]
    return [
        RawFinding(
            module=MODULE,
            title="Applications with updates available",
            description=(
                f"{len(packages)} installed application(s) have a newer version in winget, "
                f"including {packages[0].name}. Out of date is not the same as exploited, but "
                "updating removes known bugs and fixes."
            ),
            severity="low",
            dedupe_key=key,
            evidence={
                "count": len(packages),
                "examples": examples,
                "source": "winget upgrade",
            },
            entity_ref=SUMMARY_ENTITY,
            guidance_key="software_updates",
        )
    ]


def resolve_when_empty(conn: Any) -> None:
    """Close the summary finding when nothing is out of date any more."""
    key = make_dedupe_key(MODULE, SUMMARY_ENTITY, "updates_available")
    auto_close(conn, key)


def run(ctx: CollectorContext, params: dict[str, Any] | None = None) -> CollectorResult:
    """Job handler: read the winget upgrade list and store it."""
    result = CollectorResult()
    ctx.advance(1, 2, "Asking winget for available updates")
    raw = ctx.run_command(list(COMMAND)) if ctx.run_command else None
    if not raw:
        result.unavailable.append("winget (not installed, blocked by policy, or timed out)")
        return result
    if not is_recognised(raw):
        result.unavailable.append("winget returned output this app does not understand")
        return result

    packages = parse_upgrade_table(raw)
    if not packages and not any(
        phrase in raw.lower() for phrase in ("no installed package", "no applicable upgrade")
    ):
        result.unavailable.append("winget returned no readable rows or explicit empty result")
        return result
    ctx.advance(2, 2, f"Recording {len(packages)} update(s)")
    added = sync(ctx.conn, packages)
    findings = summary_finding(packages)
    if not packages:
        resolve_when_empty(ctx.conn)

    result.findings.extend(findings)
    result.items = len(packages)
    result.notes.append(
        f"{len(packages)} application(s) with updates available"
        + (f", {added} new since the last check" if added else "")
    )
    ctx.note(f"software inventory: {len(packages)} upgrade(s) available")
    return result


# --------------------------------------------------------------------------
# UI helpers
# --------------------------------------------------------------------------


def rows(
    conn: Any,
    *,
    limit: int = 500,
    query: str | None = None,
    only_unknown: bool = False,
) -> list[Any]:
    sql = "SELECT * FROM software WHERE 1 = 1"
    params: list[Any] = []
    if query:
        pattern = f"%{query.strip()}%"
        sql += " AND (name LIKE ? OR package_id LIKE ?)"
        params.extend([pattern, pattern])
    if only_unknown:
        sql += " AND installed IN ('Unknown', '')"
    sql += " ORDER BY name COLLATE NOCASE LIMIT ?"
    params.append(limit)
    return list(conn.execute(sql, params))


def stats(conn: Any) -> dict[str, Any]:
    total = conn.execute("SELECT COUNT(*) FROM software").fetchone()[0]
    unknown = conn.execute(
        "SELECT COUNT(*) FROM software WHERE installed IN ('Unknown', '')"
    ).fetchone()[0]
    last = conn.execute(
        "SELECT finished_at, state, message FROM jobs WHERE kind = 'software'"
        " AND state = 'done' UNION ALL"
        " SELECT s.finished_at, s.state, s.message FROM job_steps s JOIN jobs j ON s.job_id=j.id"
        " WHERE j.kind='refresh' AND s.key='software' AND s.state='done'"
        " ORDER BY finished_at DESC LIMIT 1"
    ).fetchone()
    return {
        "total": total,
        "unknown": unknown,
        "known": total - unknown,
        "last_run": last,
    }


# --------------------------------------------------------------------------
# Full installed inventory (Windows Add/Remove Programs)
# --------------------------------------------------------------------------

UNINSTALL_KEYS: tuple[tuple[str, str], ...] = (
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
)

_SKIP_RELEASE = {"update", "hotfix", "security update", "service pack"}


def normalize_name(name: str) -> str:
    """Loose comparison key for ARP names and winget package names."""
    text = name.lower()
    for token in ("(x64)", "(x86)", "64-bit", "32-bit", "™", "®"):
        text = text.replace(token, " ")
    text = "".join(char if char.isalnum() or char in " .+-" else " " for char in text)
    return " ".join(text.split())


def _format_install_date(raw: str) -> str:
    text = raw.strip()
    if len(text) == 8 and text.isdigit():
        return f"{text[:4]}-{text[4:6]}-{text[6:]}"
    return text


def _entry_from_values(values: dict[str, Any]) -> dict[str, Any] | None:
    name = str(values.get("DisplayName") or "").strip()
    if not name:
        return None
    if str(values.get("SystemComponent") or "").strip() in {"1", "True", "true"}:
        return None
    if values.get("ParentKeyName") or values.get("ParentDisplayName"):
        return None
    if str(values.get("ReleaseType") or "").strip().lower() in _SKIP_RELEASE:
        return None
    if name.lower().startswith(("update for ", "security update for ", "hotfix for ")):
        return None
    return {
        "name": name,
        "version": str(values.get("DisplayVersion") or "").strip(),
        "publisher": str(values.get("Publisher") or "").strip(),
        "location": str(values.get("InstallLocation") or "").strip(),
        "installed": _format_install_date(str(values.get("InstallDate") or "")),
    }


def installed_apps() -> list[dict[str, Any]]:
    """Every classic desktop application registered in Add/Remove Programs.

    Portable apps and some Store packages do not register here; the page says so.
    Read-only, no elevation, no network.
    """
    found: dict[str, dict[str, Any]] = {}
    for hive, path in UNINSTALL_KEYS:
        for subkey in registry.subkey_names(hive, path):
            values = {
                value.name: value.value
                for value in registry.read_values(hive, f"{path}\\{subkey}")
            }
            entry = _entry_from_values(values)
            if entry is None:
                continue
            key = normalize_name(entry["name"])
            existing = found.get(key)
            if existing is None or (not existing["version"] and entry["version"]):
                found[key] = entry
    return sorted(found.values(), key=lambda item: item["name"].lower())


def match_update(
    app_name: str, updates: list[Any], used: set[str] | None = None
) -> Any | None:
    """The winget upgrade row for an ARP name, when the names line up."""
    target = normalize_name(app_name)
    for update in updates:
        if used and update["package_id"] in used:
            continue
        if normalize_name(str(update["name"])) == target:
            return update
    return None


def build_inventory(apps: list[dict[str, Any]], updates: list[Any]) -> list[dict[str, Any]]:
    """Merge Add/Remove Programs with the winget upgrade snapshot.

    Every installed app gets a row. A winget upgrade row that matches no ARP
    entry (MSIX/Store packages and the like) is appended so it is not lost.
    ``status`` is ``outdated``, ``current`` or ``unknown``; only winget's own
    answer is used, no external version comparison.
    """
    used: set[str] = set()
    rows: list[dict[str, Any]] = []
    for app in apps:
        update = match_update(app["name"], updates, used)
        if update is not None:
            used.add(str(update["package_id"]))
        version = str(app.get("version") or "")
        update_installed = str(update["installed"] or "") if update is not None else ""
        if update is None:
            status = "current"
        elif (
            version.strip().lower() in {"", "unknown"}
            and update_installed.strip().lower() in {"", "unknown"}
        ):
            status = "unknown"
        else:
            status = "outdated"
        rows.append(
            {
                "name": app["name"],
                "version": version,
                "publisher": app.get("publisher", ""),
                "install_date": app.get("installed", ""),
                "location": app.get("location", ""),
                "package_id": str(update["package_id"]) if update is not None else "",
                "source": str(update["source"] or "") if update is not None else "",
                "update": update,
                "status": status,
                "origin": "arp",
            }
        )

    for update in updates:
        if str(update["package_id"]) in used:
            continue
        version = str(update["installed"] or "")
        rows.append(
            {
                "name": str(update["name"]),
                "version": version,
                "publisher": "",
                "install_date": "",
                "location": "",
                "package_id": str(update["package_id"]),
                "source": str(update["source"] or ""),
                "update": update,
                "status": "unknown" if version.strip().lower() in {"", "unknown"} else "outdated",
                "origin": "winget",
            }
        )
    return sorted(rows, key=lambda item: item["name"].lower())


def filter_inventory(
    rows: list[dict[str, Any]],
    *,
    query: str | None = None,
    needs_update: bool = False,
    only_unknown: bool = False,
) -> list[dict[str, Any]]:
    selected = rows
    if needs_update:
        selected = [row for row in selected if row["update"] is not None]
    if only_unknown:
        selected = [row for row in selected if row["status"] == "unknown"]
    text = (query or "").strip().lower()
    if text:
        selected = [
            row
            for row in selected
            if text in row["name"].lower()
            or text in str(row["publisher"]).lower()
            or text in str(row["version"]).lower()
            or text in str(row["package_id"]).lower()
        ]
    return selected

