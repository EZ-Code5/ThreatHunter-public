"""abuse.ch ThreatFox: recent indicators of compromise.

``POST get_iocs`` with ``days`` returns hashes, ``ip:port`` pairs, domains and
URLs, each tagged with a malware family and a confidence level.
"""

from __future__ import annotations

import httpx

from .base import RateLimiter, RetryPolicy, build_client
from .indicators import Indicator

BASE_URL = "https://threatfox-api.abuse.ch/api/v1/"

#: ThreatFox ioc_type -> ours.
_TYPE_MAP = {
    "md5_hash": "md5",
    "sha1_hash": "sha1",
    "sha256_hash": "sha256",
    "ip:port": "ipv4",
    "domain": "domain",
    "url": "url",
}


class ThreatFox:
    """Recent IOCs from abuse.ch ThreatFox."""

    name = "threatfox"
    secret_name = "abusech_auth_key"

    def __init__(
        self,
        auth_key: str | None,
        *,
        client: httpx.Client | None = None,
        limiter: RateLimiter | None = None,
        retry: RetryPolicy | None = None,
        days: int = 7,
    ) -> None:
        self.auth_key = auth_key
        self.client = client or build_client()
        self.limiter = limiter or RateLimiter(30)
        self.retry = retry or RetryPolicy()
        self.days = days

    @property
    def configured(self) -> bool:
        return bool(self.auth_key)

    def fetch(self) -> list[Indicator]:
        """Return recent IOCs. Never raises."""
        if not self.auth_key:
            return []

        self.limiter.acquire()
        try:
            # ThreatFox expects a JSON body; form-encoded requests come back as
            # "no_json" with an empty result set.
            response = self.retry.call(
                lambda: self.client.post(
                    BASE_URL,
                    json={"query": "get_iocs", "days": self.days},
                    headers={"Auth-Key": self.auth_key},
                )
            )
        except httpx.HTTPError:
            return []
        if response.status_code != 200:
            return []
        try:
            payload = response.json()
        except ValueError:
            return []
        if str(payload.get("query_status") or "") != "ok":
            return []

        out: list[Indicator] = []
        for entry in payload.get("data") or []:
            if not isinstance(entry, dict):
                continue
            kind = _TYPE_MAP.get(str(entry.get("ioc_type") or "").lower())
            if kind is None:
                continue
            raw = str(entry.get("ioc") or "")
            if kind == "ipv4" and ":" in raw:
                raw = raw.split(":", 1)[0]  # "ip:port" -> ip
            confidence = _confidence(entry.get("confidence_level"))
            out.append(
                Indicator(
                    type=kind,
                    value=raw,
                    source="threatfox",
                    context=str(entry.get("malware") or entry.get("threat_type") or "")[:120],
                    confidence=confidence,
                    first_seen=entry.get("first_seen"),
                    last_seen=entry.get("last_seen"),
                )
            )
        return out


def _confidence(level: object) -> int:
    """ThreatFox reports 0-100; be conservative when it is absent or a string."""
    try:
        value = int(str(level))
    except (TypeError, ValueError):
        return 50
    return max(0, min(100, value))
