"""User-requested AlienVault OTX checks for the map and observed domains.

Nothing here runs on a timer. The user presses "Check peers with OTX" (or the
same button on the domains page); the values are cached by :mod:`hth.intel.lookups`
so a second click costs nothing. Pulse data is community-submitted, so a hit is
reported as a lead - Low, or Medium when several pulses agree - never High.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from ..core.findings import make_dedupe_key
from ..core.models import CollectorContext, CollectorResult, RawFinding
from ..intel import lookups
from ..intel.base import RateLimiter, build_client
from ..intel.otx import AlienVaultOTX, PulseLookup
from ..security import secrets

MODULE = "otx"

PEER_LIMIT = 30
DOMAIN_LIMIT = 25
LOOKUPS_PER_MINUTE = 20

PEER_ENTITY = "otx:peers"
DOMAIN_ENTITY = "otx:domains"


def provider(client: Any = None) -> AlienVaultOTX | None:
    """An OTX client for an explicit check, or ``None`` without a key."""
    key = secrets.get_secret("otx_api_key")
    if not key:
        return None
    return AlienVaultOTX(
        key, client=client, limiter=RateLimiter(LOOKUPS_PER_MINUTE)
    )


def _summary(
    ctx: CollectorContext,
    *,
    kind: str,
    entity: str,
    label: str,
    checked: int,
    found: list[dict[str, Any]],
) -> list[RawFinding]:
    key = make_dedupe_key(MODULE, entity, "known")
    if not found:
        if checked:
            ctx.conn.execute(
                "UPDATE findings SET status = 'resolved'"
                " WHERE dedupe_key = ? AND status NOT IN ('resolved', 'false_positive')",
                (key,),
            )
        return []

    tags = {tag for item in found for tag in (item.get("tags") or [])}
    suspicious_tags = tags & {"c2", "malware", "ransomware", "botnet", "apt", "trojan"}
    # Pulse count alone is not a confidence signal: OTX collects plenty of
    # junk pulses. A malware-family tag is what moves this above Low.
    severity = "medium" if suspicious_tags else "low"
    examples = [
        {
            "value": item.get("value"),
            "pulses": item.get("count"),
            "names": (item.get("names") or [])[:3],
            "tags": (item.get("tags") or [])[:6],
        }
        for item in found[:8]
    ]
    plural = "" if len(found) == 1 else "s"
    title = f"{len(found)} {label}{plural} known to AlienVault OTX"
    return [
        RawFinding(
            module=MODULE,
            title=title,
            description=(
                f"OTX returned at least one community pulse for {len(found)} of the "
                f"{checked} {label}{'' if checked == 1 else 's'} checked. Pulse data is "
                "contributed by researchers and can include shared or stale addresses; "
                "treat it as a lead and confirm the process and destination before acting."
            ),
            severity=severity,
            dedupe_key=key,
            evidence={
                "checked": checked,
                "found": len(found),
                "examples": examples,
                "source": "AlienVault OTX direct lookup",
            },
            entity_ref=entity,
            guidance_key="otx_known_peer" if kind == "ip" else "otx_known_domain",
            allow_downgrade=True,
        )
    ]


def check(
    ctx: CollectorContext,
    *,
    kind: str,
    values: list[str],
    lookup_fn: Callable[[str, str], PulseLookup],
    entity: str,
    label: str,
    limit: int,
) -> CollectorResult:
    """Look up a bounded list, honour the cache, and summarise the hits."""
    result = CollectorResult()
    pending = [value for value in values if lookups.fresh(ctx.conn, kind, value) is None]
    pending = pending[:limit]
    if not pending:
        result.notes.append(f"OTX: all {len(values)} {label} were checked recently")
        return result

    found: list[dict[str, Any]] = []
    errors = 0
    checked = 0
    for index, value in enumerate(pending, start=1):
        if ctx.cancel_requested is not None and ctx.cancel_requested():
            from ..core.jobs import JobCancelled

            raise JobCancelled()
        ctx.advance(index, len(pending), f"OTX lookup: {value}")
        answer = lookup_fn(kind, value)
        lookups.save(ctx.conn, kind, value, answer)
        checked += 1
        if answer.found:
            found.append({"value": value, "count": answer.count, "names": answer.names,
                          "tags": answer.tags, "reputation": answer.reputation})
        elif answer.status in {"error", "rate_limited"}:
            errors += 1

    result.items = checked
    result.findings.extend(
        _summary(ctx, kind=kind, entity=entity, label=label, checked=checked, found=found)
    )
    result.notes.append(
        f"OTX checked {checked} {label}{'' if checked == 1 else 's'}: "
        f"{len(found)} with pulses, {errors} error(s)"
    )
    if errors and not found:
        result.unavailable.append(
            "OTX lookups failed; check the API key and rate limit in Settings"
        )
    ctx.note(f"OTX {label}: {len(found)} of {checked} known")
    return result


def _peer_values(ctx: CollectorContext) -> list[str]:
    return [
        str(row["remote_ip"])
        for row in ctx.conn.execute(
            "SELECT DISTINCT remote_ip FROM map_peers ORDER BY last_seen DESC LIMIT ?",
            (PEER_LIMIT * 3,),
        )
    ]


def _domain_values(ctx: CollectorContext) -> list[str]:
    return [
        str(row["name"])
        for row in ctx.conn.execute(
            "SELECT name, MAX(last_seen) AS seen FROM dns_history"
            " GROUP BY name ORDER BY seen DESC LIMIT ?",
            (DOMAIN_LIMIT * 4,),
        )
    ]


def _client() -> Any:
    return build_client(timeout=20.0)


def run_peers(ctx: CollectorContext, params: dict[str, Any] | None = None) -> CollectorResult:
    """Job handler: check the mapped public peers with OTX."""
    with _client() as client:
        otx = provider(client)
        if otx is None:
            result = CollectorResult()
            result.unavailable.append(
                "AlienVault OTX key is not configured (Settings → API keys)"
            )
            return result
        values = _peer_values(ctx)
        if not values:
            result = CollectorResult()
            result.notes.append("no mapped peers to check - refresh the map first")
            return result
        return check(
            ctx,
            kind="ip",
            values=values,
            lookup_fn=otx.lookup,
            entity=PEER_ENTITY,
            label="public peer",
            limit=PEER_LIMIT,
        )


def run_domains(ctx: CollectorContext, params: dict[str, Any] | None = None) -> CollectorResult:
    """Job handler: check recently observed domains with OTX."""
    with _client() as client:
        otx = provider(client)
        if otx is None:
            result = CollectorResult()
            result.unavailable.append(
                "AlienVault OTX key is not configured (Settings → API keys)"
            )
            return result
        values = _domain_values(ctx)
        if not values:
            result = CollectorResult()
            result.notes.append("no observed domains yet - run a threat scan to fill DNS history")
            return result
        return check(
            ctx,
            kind="domain",
            values=values,
            lookup_fn=otx.lookup,
            entity=DOMAIN_ENTITY,
            label="observed domain",
            limit=DOMAIN_LIMIT,
        )
