"""Feed orchestration: fetch every configured provider into ``indicators``.

Each provider is independent. A missing key marks that source
``not_configured``; a network failure marks it ``error`` and leaves the previously
cached indicators in place, so scans keep working offline.
"""

from __future__ import annotations

import hashlib
import sqlite3
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from ..security import secrets
from . import indicators as store
from .base import utcnow
from .feodo import FeodoTracker
from .indicators import Indicator
from .openphish import OpenPhish
from .otx import AlienVaultOTX
from .threatfox import ThreatFox
from .urlhaus import URLhaus

#: Feeds that need an abuse.ch Auth-Key.
_ABUSECH_SOURCES = {"threatfox", "feodo", "urlhaus"}


@dataclass(slots=True)
class FeedResult:
    """Outcome for one provider."""

    name: str
    status: str  # ok | not_configured | error
    count: int = 0
    error: str | None = None


@dataclass(slots=True)
class FeedSummary:
    """Outcome for the whole update run."""

    results: list[FeedResult] = field(default_factory=list)
    expired: int = 0
    total_indicators: int = 0

    @property
    def ok(self) -> bool:
        return any(result.status == "ok" for result in self.results)


def _providers(settings: dict) -> list[object]:
    otx_key = secrets.get_secret("otx_api_key")
    abuse_key = secrets.get_secret("abusech_auth_key")
    return [
        AlienVaultOTX(otx_key),
        ThreatFox(abuse_key),
        FeodoTracker(abuse_key),
        URLhaus(abuse_key, enabled=bool(settings.get("enable_urlhaus", True))),
        OpenPhish(enabled=bool(settings.get("enable_openphish", True))),
    ]


def _mark_source(
    conn: sqlite3.Connection,
    name: str,
    *,
    kind: str,
    status: str,
    count: int = 0,
    error: str | None = None,
) -> None:
    conn.execute(
        "INSERT INTO sources (name, kind, status, last_ok, last_error, item_count, updated_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)"
        " ON CONFLICT(name) DO UPDATE SET status = excluded.status,"
        " last_ok = COALESCE(excluded.last_ok, sources.last_ok),"
        " last_error = excluded.last_error, item_count = excluded.item_count,"
        " updated_at = excluded.updated_at",
        (
            name,
            kind,
            status,
            utcnow() if status == "ok" else None,
            error,
            count,
            utcnow(),
        ),
    )


def _modified_since(conn: sqlite3.Connection) -> str | None:
    """Incremental window for OTX: last sync minus a day, max seven days back."""
    row = conn.execute("SELECT value FROM app_meta WHERE key = 'otx_last_sync'").fetchone()
    if row is None:
        return None
    try:
        last = datetime.fromisoformat(row["value"])
    except ValueError:
        return None
    floor = datetime.now(UTC) - timedelta(days=7)
    start = max(last - timedelta(days=1), floor)
    return start.strftime("%Y-%m-%dT%H:%M:%S")


def _file_hash_state(conn: sqlite3.Connection) -> bytes:
    """Fingerprint file matches, ignoring refreshed timestamps and non-file indicators."""
    signature = hashlib.sha256()
    for row in conn.execute(
        "SELECT type, value, source, context, confidence, expires_at <= ?"
        " FROM indicators WHERE type IN ('md5','sha1','sha256')"
        " ORDER BY type, value, source, context", (utcnow(),)
    ):
        signature.update(repr(tuple(row)).encode("utf-8"))
    return signature.digest()


def update_all(conn: sqlite3.Connection, *, settings: dict, progress=None) -> FeedSummary:
    """Fetch every provider and store the results."""
    summary = FeedSummary()
    providers = _providers(settings)
    modified_since = _modified_since(conn)
    previous_hashes = _file_hash_state(conn)

    for index, provider in enumerate(providers, start=1):
        name = getattr(provider, "name", type(provider).__name__)
        kind = "abusech" if name in _ABUSECH_SOURCES else "phishing" if name == "openphish" else "otx"
        if progress is not None:
            progress(index, len(providers) + 1, f"Updating {name}")

        if not getattr(provider, "configured", False):
            summary.results.append(FeedResult(name=name, status="not_configured"))
            _mark_source(conn, name, kind=kind, status="not_configured", count=0)
            continue

        try:
            if name == "otx":
                fetched: list[Indicator] = provider.fetch(modified_since=modified_since)
            else:
                fetched = provider.fetch()
        except Exception as exc:  # noqa: BLE001 - one feed must not stop the others
            summary.results.append(FeedResult(name=name, status="error", error=str(exc)[:200]))
            _mark_source(conn, name, kind=kind, status="error", error=str(exc)[:200])
            continue

        if not fetched:
            # An empty response is not automatically an error (a quiet week is
            # possible), but it must not wipe the cache either.
            summary.results.append(FeedResult(name=name, status="ok", count=0))
            _mark_source(conn, name, kind=kind, status="ok", count=0)
            continue

        stored = store.upsert_many(conn, fetched, ttl_days=int(settings.get("indicator_max_age_days", 180)))
        summary.results.append(FeedResult(name=name, status="ok", count=stored))
        _mark_source(conn, name, kind=kind, status="ok", count=stored)

    summary.expired = store.expire(conn)
    summary.total_indicators = sum(store.counts(conn).values())

    # Re-inspect unchanged files on a new, changed, revived or removed hash.
    if previous_hashes != _file_hash_state(conn):
        from ..core import scanstate

        scanstate.bump(conn)

    if any(result.status == "ok" for result in summary.results if result.name == "otx"):
        conn.execute(
            "INSERT INTO app_meta (key, value) VALUES ('otx_last_sync', ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (utcnow(),),
        )
    if progress is not None:
        progress(len(providers) + 1, len(providers) + 1, "Indicators updated")
    return summary


def source_rows(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    """Feed status for the UI."""
    return list(conn.execute("SELECT * FROM sources ORDER BY name"))
