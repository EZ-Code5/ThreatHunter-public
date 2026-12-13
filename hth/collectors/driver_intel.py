"""Job handler: refresh the local LOLDrivers hash cache.

The download is explicit (a button on the Threat scan page) and is the only
network action in this module. It stores hashes locally in the data cache; the
security baseline then matches running drivers against it offline.
"""

from __future__ import annotations

from typing import Any

from ..core.models import CollectorContext, CollectorResult
from ..intel import loldrivers

MODULE = "driver_intel"


def run(ctx: CollectorContext, params: dict[str, Any] | None = None) -> CollectorResult:
    result = CollectorResult()
    ctx.advance(1, 2, "Downloading the LOLDrivers database")
    try:
        payload = loldrivers.fetch()
    except Exception as exc:  # noqa: BLE001 - one failed download must not break a scan
        result.unavailable.append(f"LOLDrivers: {type(exc).__name__}: {exc}")
        return result

    ctx.advance(2, 2, "Storing known-vulnerable driver hashes")
    try:
        count = loldrivers.save_cache(payload, paths=ctx.paths)
    except OSError as exc:
        result.unavailable.append(f"LOLDrivers cache could not be written: {exc}")
        return result

    result.items = count
    result.notes.append(
        f"LOLDrivers: {count} known-vulnerable driver hashes cached locally."
    )
    ctx.note(f"driver intel: {count} hashes")
    return result
