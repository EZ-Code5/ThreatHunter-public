"""Shared plumbing: HTTP client, rate limiting and the lookup cache.

Design rules from the PRD that live here:

* **Hash lookups only.** Nothing in this package accepts a file path or bytes; the
  API takes a SHA-256 string.
* **Respect provider limits.** :class:`RateLimiter` blocks before a call rather
  than getting the key throttled or banned.
* **Cache aggressively.** VirusTotal's free tier is 4 requests/minute and 500/day;
  a hash is looked up once and remembered in ``file_verdicts``.
"""

from __future__ import annotations

import json
import sqlite3
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

USER_AGENT = "HomeThreatHunter/0.2 (personal, non-commercial use)"

#: How long a cached answer stays valid, per status.
CACHE_TTL_HOURS: dict[str, int] = {"ok": 24, "not_found": 24 * 7, "error": 0}

__all__ = [
    "CACHE_TTL_HOURS",
    "HashIntel",
    "ProviderError",
    "RateLimiter",
    "RetryPolicy",
    "USER_AGENT",
    "build_client",
    "cache_get",
    "cache_put",
    "utcnow",
]

#: Statuses worth another attempt. Everything else is a real answer.
RETRY_STATUS = frozenset({429, 500, 502, 503, 504})

MAX_RETRY_DELAY = 30.0


class RetryPolicy:
    """Exponential backoff for throttled or transiently failing providers.

    The app rate-limits proactively, but a provider can still answer 429 (the
    quota is shared with other tools) or 503. Retrying twice, honouring
    ``Retry-After`` when it is sent, turns those into a slow success instead of a
    lost lookup.
    """

    def __init__(
        self,
        attempts: int = 3,
        base_delay: float = 2.0,
        *,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.attempts = max(1, attempts)
        self.base_delay = max(0.0, base_delay)
        self.sleep = sleep
        self.waits: list[float] = []

    def call(
        self, func: Callable[[], httpx.Response], *, retry_transport: bool = False,
    ) -> httpx.Response:
        for attempt in range(self.attempts):
            try:
                response = func()
            except (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError):
                if not retry_transport or attempt + 1 == self.attempts:
                    raise
                delay = min(MAX_RETRY_DELAY, self.base_delay * 2**attempt)
            else:
                if response.status_code not in RETRY_STATUS or attempt + 1 == self.attempts:
                    return response
                delay = self._delay(response, attempt)
                response.close()
            self.waits.append(delay)
            self.sleep(delay)
        raise AssertionError("RetryPolicy requires at least one attempt")

    def _delay(self, response: httpx.Response, attempt: int) -> float:
        header = response.headers.get("retry-after")
        if header:
            try:
                value = float(header.strip())
            except ValueError:
                value = -1.0
            if 0.0 <= value <= MAX_RETRY_DELAY:
                return value
        return min(MAX_RETRY_DELAY, self.base_delay * (2**attempt))


class ProviderError(Exception):
    """Raised for unexpected provider responses; callers turn it into a status."""


@dataclass(slots=True)
class HashIntel:
    """One provider's opinion about one SHA-256."""

    source: str
    status: str = "not_configured"
    #: ``ok`` | ``not_found`` | ``not_configured`` | ``rate_limited`` | ``error``
    found: bool = False
    positives: int | None = None
    total: int | None = None
    names: list[str] = field(default_factory=list)
    family: str | None = None
    tags: list[str] = field(default_factory=list)
    first_seen: str | None = None
    report_url: str | None = None
    error: str | None = None

    @property
    def configured(self) -> bool:
        return self.status != "not_configured"

    def as_payload(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "found": self.found,
            "positives": self.positives,
            "total": self.total,
            "names": self.names[:10],
            "family": self.family,
            "tags": self.tags[:20],
            "first_seen": self.first_seen,
            "report_url": self.report_url,
            "error": self.error,
        }


def utcnow() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class RateLimiter:
    """Sliding-window limiter that sleeps instead of failing.

    ``sleep`` is injectable so tests do not actually wait.
    """

    def __init__(
        self,
        per_minute: int,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.per_minute = max(1, per_minute)
        self._clock = clock
        self._sleep = sleep
        self._calls: deque[float] = deque()
        self.total_waited = 0.0

    def _trim(self, now: float) -> None:
        while self._calls and now - self._calls[0] >= 60.0:
            self._calls.popleft()

    def acquire(self) -> None:
        """Block until a call is allowed, then record it."""
        self._trim(self._clock())
        if len(self._calls) >= self.per_minute:
            wait = 60.0 - (self._clock() - self._calls[0]) + 0.05
            if wait > 0:
                self.total_waited += wait
                self._sleep(wait)
            self._trim(self._clock())
        self._calls.append(self._clock())


def build_client(
    *,
    timeout: float = 15.0,
    transport: httpx.BaseTransport | None = None,
) -> httpx.Client:
    """HTTP client with sane defaults. ``transport`` is for tests."""
    return httpx.Client(
        timeout=httpx.Timeout(timeout, connect=5.0),
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        follow_redirects=False,
        transport=transport,
    )


# --------------------------------------------------------------------------
# Cache
# --------------------------------------------------------------------------


def cache_get(
    conn: sqlite3.Connection,
    sha256: str,
    source: str,
    *,
    now: datetime | None = None,
) -> HashIntel | None:
    """Return a fresh cached answer, or ``None``."""
    row = conn.execute(
        "SELECT status, found, payload, fetched_at FROM file_verdicts WHERE sha256 = ? AND source = ?",
        (sha256.lower(), source),
    ).fetchone()
    if row is None:
        return None

    ttl_hours = CACHE_TTL_HOURS.get(row["status"], 0)
    if ttl_hours <= 0:
        return None
    try:
        fetched = datetime.fromisoformat(row["fetched_at"])
    except ValueError:
        return None
    reference = now or datetime.now(UTC)
    if fetched + timedelta(hours=ttl_hours) <= reference:
        return None

    try:
        payload = json.loads(row["payload"] or "{}")
    except ValueError:
        payload = {}
    return HashIntel(
        source=source,
        status=row["status"],
        found=bool(row["found"]),
        positives=payload.get("positives"),
        total=payload.get("total"),
        names=list(payload.get("names") or []),
        family=payload.get("family"),
        tags=list(payload.get("tags") or []),
        first_seen=payload.get("first_seen"),
        report_url=payload.get("report_url"),
        error=payload.get("error"),
    )


def cache_put(
    conn: sqlite3.Connection,
    sha256: str,
    intel: HashIntel,
    *,
    now: str | None = None,
) -> None:
    """Store one provider answer. Errors are not cached (TTL 0)."""
    conn.execute(
        "INSERT INTO file_verdicts (sha256, source, status, found, payload, fetched_at)"
        " VALUES (?, ?, ?, ?, ?, ?)"
        " ON CONFLICT(sha256, source) DO UPDATE SET status = excluded.status,"
        " found = excluded.found, payload = excluded.payload, fetched_at = excluded.fetched_at",
        (
            sha256.lower(),
            intel.source,
            intel.status,
            int(intel.found),
            json.dumps(intel.as_payload(), default=str),
            now or utcnow(),
        ),
    )
