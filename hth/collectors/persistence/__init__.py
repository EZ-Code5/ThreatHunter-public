"""Persistence auditor: enumerate, diff, flag and store auto-start artefacts.

Sources are independent on purpose. If `Get-CimInstance` is blocked, or WMI
access is denied for a standard user, that single source reports "unavailable"
and everything else still works.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from ...core import watchlist
from ...core.models import CollectorContext, CollectorResult, RawFinding
from ...core.signatures import resolve as resolve_signatures
from . import store
from .models import PersistenceEntry

SOURCE_LABELS = {
    "runkeys": "Registry Run keys",
    "startup": "Startup folders",
    "tasks": "Scheduled tasks",
    "services": "Windows services",
    "wmi": "WMI subscriptions",
    "autoruns": "Autoruns locations",
    "extensions": "Browser extensions",
}


def _collect(ctx: CollectorContext) -> tuple[list[PersistenceEntry], list[str]]:
    """Run every configured source, tolerating individual failures."""
    entries: list[PersistenceEntry] = []
    unavailable: list[str] = []

    enabled = {
        "tasks": ctx.settings.get("persistence_include_tasks", True),
        "services": ctx.settings.get("persistence_include_services", True),
        "wmi": ctx.settings.get("persistence_include_wmi", True),
        "extensions": ctx.settings.get("persistence_include_extensions", True),
    }

    from . import autoruns, extensions, runkeys, services, startup, tasks, wmi

    sources: list[tuple[str, Callable[[CollectorContext], list[PersistenceEntry]]]] = [
        ("runkeys", runkeys.enumerate_entries),
        ("startup", startup.enumerate_entries),
        ("autoruns", autoruns.enumerate_entries),
    ]
    if enabled["tasks"]:
        sources.append(("tasks", tasks.enumerate_entries))
    if enabled["services"]:
        sources.append(("services", services.enumerate_entries))
    if enabled["wmi"]:
        sources.append(("wmi", wmi.enumerate_entries))
    if enabled["extensions"]:
        sources.append(("extensions", extensions.enumerate_entries))

    for index, (name, function) in enumerate(sources, start=1):
        ctx.advance(index, len(sources) + 2, f"Enumerating {SOURCE_LABELS.get(name, name)}")
        try:
            found = function(ctx)
        except Exception as exc:  # noqa: BLE001 - one bad source must not kill the scan
            unavailable.append(f"{SOURCE_LABELS.get(name, name)}: {type(exc).__name__}: {exc}")
            ctx.note(f"{name} source failed: {exc}")
            continue
        entries.extend(found)
        ctx.note(f"{name}: {len(found)} entries")
    return entries, unavailable


def _enrich(ctx: CollectorContext, entries: list[PersistenceEntry]) -> None:
    """Resolve signatures and hashes for every entry that points at a file."""
    paths = [entry.resolved_path for entry in entries if entry.resolved_path]
    unique_paths = list(dict.fromkeys(paths))
    ctx.advance(len(SOURCE_LABELS), len(SOURCE_LABELS) + 2, "Checking signatures")

    signatures = resolve_signatures(ctx.conn, unique_paths, ctx.run_powershell)
    hash_cache: dict[str, str | None] = {}
    for entry in entries:
        if not entry.resolved_path:
            continue
        info = signatures.get(entry.resolved_path)
        if info is not None:
            entry.signer = info.signer
            entry.sig_status = info.status
        if entry.resolved_path not in hash_cache:
            hash_cache[entry.resolved_path] = store.file_sha256(entry.resolved_path)
        entry.sha256 = hash_cache[entry.resolved_path]


def run(ctx: CollectorContext, params: dict[str, Any] | None = None) -> CollectorResult:
    """Job handler: full persistence audit."""
    result = CollectorResult()
    entries, unavailable = _collect(ctx)
    result.unavailable.extend(unavailable)

    _enrich(ctx, entries)

    watch = watchlist.load(ctx.conn)
    watch_findings: list[RawFinding] = []
    for entry in entries:
        hits = []
        seen_ids: set[int] = set()
        for item in watch.match_path(entry.resolved_path) + watch.match_hash(entry.sha256):
            if int(item["id"]) in seen_ids:
                continue
            seen_ids.add(int(item["id"]))
            hits.append(item)
        for item in hits:
            watch_findings.append(
                watchlist.finding_for(
                    item,
                    context=f"auto-start entry {entry.name}",
                    evidence={
                        "name": entry.name,
                        "path": entry.resolved_path,
                        "sha256": entry.sha256,
                        "location": entry.location,
                    },
                )
            )
            watchlist.record_hit(ctx.conn, int(item["id"]))

    ctx.advance(len(SOURCE_LABELS) + 1, len(SOURCE_LABELS) + 2, "Diffing against the last scan")
    is_baseline = not ctx.conn.execute("SELECT 1 FROM persistence_entries LIMIT 1").fetchone()
    count, findings = store.sync(ctx.conn, entries, scan_id=None, baseline=is_baseline)
    result.items = count
    result.findings.extend(watch_findings)
    result.findings.extend(findings)

    if is_baseline:
        result.notes.append(
            f"First scan: {count} entries recorded as the baseline without raising "
            "'new entry' findings."
        )

    disabled = sum(1 for entry in entries if not entry.enabled)
    if disabled:
        result.notes.append(f"{disabled} entries are currently disabled by this app")

    ctx.note(f"persistence audit complete: {count} entries, {len(findings)} findings")
    return result


def disable_entry(ctx: CollectorContext, entry_id: int) -> int:
    """Dispatch a disable request to the source-specific implementation."""
    row = ctx.conn.execute("SELECT * FROM persistence_entries WHERE id = ?", (entry_id,)).fetchone()
    if row is None:
        raise ValueError(f"unknown persistence entry: {entry_id}")
    raw = json.loads(row["raw"] or "{}")

    from ...core import actions
    from . import runkeys, startup, tasks

    location = row["location"]
    if location in {"run", "shell_run"}:
        action_id = runkeys.disable(ctx, row)
    elif location == "startup":
        action_id = startup.disable(ctx, row)
    elif location == "scheduled_task":
        action_id = tasks.disable(ctx, row)
    elif location == "service":
        raise NotImplementedError(
            "Services are intentionally not disabled by this app: a stopped service can break Windows. "
            "Use 'Details' to inspect it instead."
        )
    else:
        raise NotImplementedError(f"disable is not supported for {location} entries")

    ctx.conn.execute(
        "UPDATE persistence_entries SET disabled_action_id = ? WHERE id = ?",
        (action_id, entry_id),
    )
    actions.add_allowlist_entry(
        ctx.conn, "path", raw.get("resolved_path") or row["resolved_path"] or row["name"],
        reason=f"disabled persistence entry {row['name']}",
    )
    return action_id


__all__ = ["CollectorResult", "RawFinding", "disable_entry", "run"]
