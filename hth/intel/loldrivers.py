"""LOLDrivers: a compact offline cache of known-vulnerable driver hashes.

The project publishes a ~36 MB ``drivers.json``. Downloading and parsing that on
every posture scan would be wasteful, so the update job distils it to a small
cache of SHA-256 -> metadata. The scan only hashes the running driver files and
looks them up locally; nothing about the machine leaves the PC.

This is detection-only. The app never blocks a driver, removes a driver or
changes the Windows driver blocklist.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from .. import config
from .base import build_client, utcnow

SOURCE_URL = "https://www.loldrivers.io/api/drivers.json"
CACHE_FILENAME = "loldrivers.json"
MAX_DOWNLOAD = 120 * 1024 * 1024

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def cache_path(paths: Any | None = None) -> Path:
    base = Path(getattr(paths, "cache_dir", config.PATHS.cache_dir))
    return base / CACHE_FILENAME


def build_cache(payload: list[Any], *, now: str | None = None) -> dict[str, Any]:
    """Distil the provider payload into ``{sha256: metadata}``."""
    drivers: dict[str, dict[str, Any]] = {}
    for entry in payload:
        if not isinstance(entry, dict):
            continue
        tags = entry.get("Tags") or []
        if isinstance(tags, list):
            name = str(tags[0]) if tags else str(entry.get("Id") or "")
        else:
            name = str(tags).split(",")[0].strip()
        commands = entry.get("Commands") if isinstance(entry.get("Commands"), dict) else {}
        meta = {
            "name": name.strip() or "unknown driver",
            "category": str(entry.get("Category") or ""),
            "verified": str(entry.get("Verified") or "").upper() == "TRUE",
            "mitre": str(entry.get("MitreID") or ""),
            "usecase": str(commands.get("Usecase") or ""),
            "description": str(commands.get("Description") or "")[:240],
        }
        for sample in entry.get("KnownVulnerableSamples") or []:
            if not isinstance(sample, dict):
                continue
            digest = str(sample.get("SHA256") or "").strip().lower()
            if _SHA256_RE.match(digest):
                drivers.setdefault(digest, meta)
    return {
        "source": SOURCE_URL,
        "updated_at": now or utcnow(),
        "drivers": drivers,
    }


def save_cache(payload: list[Any], *, paths: Any | None = None) -> int:
    """Write the compact cache atomically and return its hash count."""
    data = build_cache(payload)
    target = cache_path(paths)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
    temporary.replace(target)
    return len(data["drivers"])


def load_cache(paths: Any | None = None) -> dict[str, Any]:
    """Return the cache, or ``{}`` when it is absent/corrupt."""
    try:
        parsed = json.loads(cache_path(paths).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(parsed, dict) or not isinstance(parsed.get("drivers"), dict):
        return {}
    return parsed


def lookup(digest: str | None, *, paths: Any | None = None) -> dict[str, Any] | None:
    """Metadata for a file SHA-256, when it is in the cache."""
    if not digest:
        return None
    value = load_cache(paths).get("drivers", {}).get(digest.lower())
    return value if isinstance(value, dict) else None


def stats(paths: Any | None = None) -> dict[str, Any]:
    data = load_cache(paths)
    drivers = data.get("drivers") if isinstance(data.get("drivers"), dict) else {}
    updated_at = data.get("updated_at")
    age_days: int | None = None
    if updated_at:
        try:
            parsed = datetime.fromisoformat(str(updated_at))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=UTC)
            age_days = max(0, (datetime.now(UTC) - parsed).days)
        except ValueError:
            age_days = None
    available = bool(drivers)
    return {
        "available": available,
        "hashes": len(drivers),
        "updated_at": updated_at,
        "age_days": age_days,
        "stale": (not available) or age_days is None or age_days > 30,
        "source": data.get("source") or SOURCE_URL,
    }


def fetch(*, transport: httpx.BaseTransport | None = None) -> list[Any]:
    """Download the provider JSON. Network errors propagate to the job."""
    client = build_client(timeout=180.0, transport=transport)
    try:
        response = client.get(SOURCE_URL)
        response.raise_for_status()
        if len(response.content) > MAX_DOWNLOAD:
            raise ValueError("LOLDrivers download is unexpectedly large")
        payload = response.json()
    finally:
        client.close()
    if not isinstance(payload, list):
        raise ValueError("LOLDrivers returned an unexpected JSON shape")
    return payload
