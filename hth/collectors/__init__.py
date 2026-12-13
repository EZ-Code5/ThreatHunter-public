"""Read-only collectors. Each one must work alone, elevated or not."""

from __future__ import annotations

from collections.abc import Callable

from ..core.hardening import run as run_hardening
from ..core.models import CollectorContext, CollectorResult
from . import (
    accounts,
    certificates,
    changewatch,
    cis,
    connections,
    defender,
    defender_action,
    driver_intel,
    eventlog,
    filecheck,
    forensics,
    listeners,
    network,
    otx_lookup,
    outlook_rules,
    persistence,
    refresh,
    security_baseline,
    software,
    software_uninstall,
    software_update,
    threatscan,
    winsock,
)

CollectorFn = Callable[[CollectorContext, dict], CollectorResult]


def update_feeds(ctx: CollectorContext, params: dict) -> CollectorResult:
    """Job handler: refresh threat-intel indicators from every configured feed."""
    from ..intel.update import update_all

    summary = update_all(ctx.conn, settings=ctx.settings, progress=ctx.advance)
    result = CollectorResult(items=summary.total_indicators)
    for feed in summary.results:
        if feed.status == "error":
            result.unavailable.append(f"{feed.name}: {feed.error or 'failed'}")
        elif feed.status == "not_configured":
            result.unavailable.append(f"{feed.name}: not configured")
        else:
            result.notes.append(f"{feed.name}: {feed.count} indicators")
    if summary.expired:
        result.notes.append(f"expired {summary.expired} old indicators")
    return result


def update_yara(ctx: CollectorContext, params: dict) -> CollectorResult:
    """Job handler: download, compile and install the YARA Forge pack."""
    from ..intel import yaraforge

    package = str(params.get("package") or ctx.settings.get("yara_package") or "core")
    pack = yaraforge.update_pack(
        ctx.conn,
        package=package,
        rules_dir=ctx.paths.rules_dir,
        progress=ctx.advance,
    )
    result = CollectorResult(items=pack.rule_count)
    result.notes.append(
        f"YARA Forge {pack.version}: {pack.rule_count} rules"
        + (f", {pack.dropped_files} file(s) dropped" if pack.dropped_files else "")
    )
    return result


def update_geoip(ctx: CollectorContext, params: dict) -> CollectorResult:
    """Job handler: download and import the offline country database."""
    from ..intel import geoip

    status, error = geoip.update(
        ctx.conn,
        force=True,
        on_batch=lambda total: ctx.advance(1, 2, f"Importing geo database: {total:,} ranges"),
    )
    result = CollectorResult(items=status.ranges)
    if error:
        result.unavailable.append(error)
    else:
        result.notes.append(
            f"DB-IP {status.database}: {status.ranges:,} ranges, updated {status.updated}"
        )
    return result


# Job kind -> handler. The key is what the UI posts and what lands in jobs.kind.
COLLECTORS: dict[str, CollectorFn] = {
    "defender": defender.run,
    "defender_action": defender_action.run,
    "security_baseline": security_baseline.run,
    "winsock": winsock.run,
    "outlook_rules": outlook_rules.run,
    "certificates": certificates.run,
    "persistence": persistence.run,
    "changewatch": changewatch.run,
    "filecheck": filecheck.run,
    "threatscan": threatscan.run,
    "feeds": update_feeds,
    "yara_update": update_yara,
    "driver_intel": driver_intel.run,
    "geo_update": update_geoip,
    "network": network.run,
    "listeners": listeners.run,
    "software": software.run,
    "software_update": software_update.run,
    "software_uninstall": software_uninstall.run,
    "connections": connections.run,
    "otx_peers": otx_lookup.run_peers,
    "otx_domains": otx_lookup.run_domains,
    "accounts": accounts.run,
    "eventlog": eventlog.run,
    "forensics": forensics.run,
    "cis": cis.run,
    "refresh": refresh.run,
}

# Human labels for the UI and the audit trail.
COLLECTOR_LABELS: dict[str, str] = {
    "defender": "Microsoft Defender health",
    "defender_action": "Microsoft Defender action",
    "security_baseline": "Boot, driver and protocol posture",
    "winsock": "Winsock and LSP providers",
    "outlook_rules": "Outlook inbox rules",
    "certificates": "Windows certificate stores",
    "persistence": "Persistence auditor",
    "changewatch": "Change watcher",
    "filecheck": "File checker",
    "threatscan": "Threat scan",
    "feeds": "Threat-intel feeds",
    "yara_update": "YARA rule pack",
    "driver_intel": "Known-vulnerable driver database",
    "geo_update": "IP geolocation database",
    "hardening": "Reversible hardening",
    "network": "Home network scan",
    "listeners": "Listening ports on this PC",
    "software": "Installed software updates",
    "software_update": "Install a software update",
    "software_uninstall": "Uninstall an application",
    "connections": "Global connection map",
    "otx_peers": "OTX peer lookup",
    "otx_domains": "OTX domain lookup",
    "accounts": "Account breach check",
    "eventlog": "Event log hunting",
    "forensics": "Execution forensics",
    "cis": "CIS Windows 11 benchmark",
    "refresh": "Refresh & scan",
    "audit": "Full security audit",
}

# Everything that a full audit runs, in a sensible order. The file checker is
# on-demand only (it needs a path), so it is not part of the sequence.
AUDIT_SEQUENCE: tuple[str, ...] = (
    "defender",
    "security_baseline",
    "winsock",
    "outlook_rules",
    "certificates",
    "cis",
    "persistence",
    "changewatch",
    "listeners",
    "eventlog",
)


def run_audit(ctx: CollectorContext, params: dict) -> CollectorResult:
    """Run every collector in sequence, isolating individual failures."""
    result = CollectorResult()
    for kind in AUDIT_SEQUENCE:
        try:
            result.extend(COLLECTORS[kind](ctx, params))
        except Exception as exc:  # noqa: BLE001 - one broken module must not stop the audit
            result.unavailable.append(f"{COLLECTOR_LABELS.get(kind, kind)} failed: {exc}")
            ctx.note(f"{kind} failed: {exc}")

    from ..core.maintenance import prune

    removed = prune(ctx.conn, ctx.settings)
    total = sum(removed.values())
    if total:
        result.notes.append(f"retention removed {total} expired row(s)")
    return result


COLLECTORS["audit"] = run_audit
COLLECTORS["hardening"] = run_hardening

__all__ = ["AUDIT_SEQUENCE", "COLLECTORS", "COLLECTOR_LABELS", "run_audit"]
