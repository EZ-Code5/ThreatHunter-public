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
        """Return recent IOCs. Raises a sanitised error on failure."""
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
        except httpx.HTTPError as exc:
            raise RuntimeError(
                f"ThreatFox transport error ({type(exc).__name__})"
            ) from None
        if response.status_code in (401, 403):
            raise RuntimeError(
                f"ThreatFox authentication failed (HTTP {response.status_code}). "
                "Check the abuse.ch key."
            )
        if response.status_code != 200:
            raise RuntimeError(f"ThreatFox feed returned HTTP {response.status_code}")
        try:
            payload = response.json()
        except ValueError:
            raise RuntimeError("ThreatFox returned invalid data (unreadable JSON)") from None
        if not isinstance(payload, dict):
            raise RuntimeError("ThreatFox returned invalid data (expected a JSON object)")
        query_status = str(payload.get("query_status") or "").strip().lower()
        if query_status in {
            "unauthorized", "illegal_auth_key", "unknown_auth_key",
            "missing_auth_key", "invalid_auth_key",
        }:
            raise RuntimeError(
                "ThreatFox authentication failed (rejected Auth-Key). "
                "Check the abuse.ch key."
            )
        if query_status in {"no_result", "no_results"}:
            return []
        if query_status != "ok":
            raise RuntimeError(
                f"ThreatFox returned invalid data (query_status: {query_status[:40] or 'missing'})"
            )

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
