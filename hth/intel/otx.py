"""AlienVault OTX: subscribed pulses.

Pulls indicators from every pulse the API key is subscribed to, paging through
results and supporting ``modified_since`` for incremental updates. The pulse name
is kept as the indicator context so a finding can say *why* a hash is flagged.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from urllib.parse import quote

import httpx

from .base import RateLimiter, RetryPolicy, build_client
from .indicators import Indicator, is_matchable_ip, normalize_value

BASE_URL = "https://otx.alienvault.com/api/v1"

#: OTX indicator types -> ours.
_TYPE_MAP = {
    "filehash-md5": "md5",
    "filehash-sha1": "sha1",
    "filehash-sha256": "sha256",
    "ipv4": "ipv4",
    "ipv6": "ipv6",
    "domain": "domain",
    "hostname": "domain",
    "url": "url",
}

#: OTX pulse tags that justify a higher base confidence.
_HIGH_CONFIDENCE_TAGS = {"malware", "ransomware", "c2", "botnet", "apt", "trojan"}


@dataclass(slots=True)
class PulseLookup:
    """The answer to one direct OTX lookup."""

    status: str  # found | clean | error | rate_limited | not_configured
    count: int = 0
    names: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    reputation: int | None = None
    error: str | None = None

    @property
    def found(self) -> bool:
        return self.status == "found"

    def detail(self) -> dict[str, object]:
        return {
            "count": self.count,
            "names": self.names,
            "tags": self.tags,
            "reputation": self.reputation,
        }


def _parse_lookup(payload: dict) -> PulseLookup:
    pulse_info = payload.get("pulse_info")
    if not isinstance(pulse_info, dict):
        pulse_info = {}
    pulses = [item for item in (pulse_info.get("pulses") or []) if isinstance(item, dict)]
    names = [str(item.get("name") or "unnamed pulse")[:120] for item in pulses[:5]]
    tags = sorted(
        {
            str(tag).lower()
            for item in pulses
            for tag in (item.get("tags") or [])
            if str(tag).strip()
        }
    )[:30]
    try:
        count = int(pulse_info.get("count") or len(pulses))
    except (TypeError, ValueError):
        count = len(pulses)
    reputation = payload.get("reputation")
    if not isinstance(reputation, int):
        reputation = None
    return PulseLookup(
        status="found" if count else "clean",
        count=count,
        names=names,
        tags=tags,
        reputation=reputation,
    )


class AlienVaultOTX:
    """Subscribed-pulse indicator feed."""

    name = "otx"
    secret_name = "otx_api_key"

    def __init__(
        self,
        api_key: str | None,
        *,
        client: httpx.Client | None = None,
        limiter: RateLimiter | None = None,
        retry: RetryPolicy | None = None,
        max_pages: int = 25,
    ) -> None:
        self.api_key = api_key
        self.client = client or build_client()
        self.limiter = limiter or RateLimiter(60)
        self.retry = retry or RetryPolicy()
        self.max_pages = max_pages

    @property
    def configured(self) -> bool:
        return bool(self.api_key)

    def fetch(self, *, modified_since: str | None = None) -> list[Indicator]:
        """Return every indicator from the subscribed pulses. Raises on failure."""
        if not self.api_key:
            return []

        indicators: list[Indicator] = []
        page = 1
        while page <= self.max_pages:
            params: dict[str, str | int] = {"limit": 50, "page": page}
            if modified_since:
                params["modified_since"] = modified_since

            self.limiter.acquire()
            try:
                response = self.retry.call(
                    lambda p=params: self.client.get(
                        f"{BASE_URL}/pulses/subscribed",
                        params=p,
                        headers={"X-OTX-API-KEY": self.api_key},
                    )
                )
            except httpx.HTTPError as exc:
                raise RuntimeError(
                    f"OTX transport error ({type(exc).__name__})"
                ) from None
            if response.status_code in (401, 403):
                raise RuntimeError(
                    f"OTX authentication failed (HTTP {response.status_code}). "
                    "Check the OTX API key."
                )
            if response.status_code != 200:
                raise RuntimeError(f"OTX feed returned HTTP {response.status_code}")
            try:
                payload = response.json()
            except ValueError:
                raise RuntimeError("OTX returned invalid data (unreadable JSON)") from None
            if not isinstance(payload, dict):
                raise RuntimeError(
                    "OTX returned invalid data (expected a JSON object)"
                )

            results = payload.get("results") or []
            if not isinstance(results, list):
                raise RuntimeError("OTX returned invalid data (results is not a list)")
            for pulse in results:
                indicators.extend(_parse_pulse(pulse))

            if not payload.get("next") or not results:
                break
            page += 1

        return indicators

    def lookup(self, kind: str, value: str) -> PulseLookup:
        """Direct lookup of one IP or domain. Never raises."""
        if not self.api_key:
            return PulseLookup(status="not_configured", error="no OTX API key")
        if kind == "ip":
            try:
                version = ipaddress.ip_address(value).version
            except ValueError:
                return PulseLookup(status="error", error="not an IP address")
            section = "IPv4" if version == 4 else "IPv6"
            path = f"{BASE_URL}/indicators/{section}/{quote(value, safe='')}/general"
        elif kind == "domain":
            name = value.strip().lower().rstrip(".")
            if not name:
                return PulseLookup(status="error", error="empty domain")
            path = f"{BASE_URL}/indicators/domain/{quote(name, safe='')}/general"
        else:
            return PulseLookup(status="error", error=f"unsupported lookup kind: {kind}")

        self.limiter.acquire()
        try:
            response = self.retry.call(
                lambda: self.client.get(path, headers={"X-OTX-API-KEY": self.api_key})
            )
        except httpx.HTTPError as exc:
            return PulseLookup(status="error", error=f"network error: {exc}")
        if response.status_code == 404:
            return PulseLookup(status="clean")
        if response.status_code in {401, 403}:
            return PulseLookup(status="error", error="OTX rejected the API key")
        if response.status_code == 429:
            return PulseLookup(status="rate_limited", error="OTX rate limit")
        if response.status_code != 200:
            return PulseLookup(status="error", error=f"HTTP {response.status_code}")
        try:
            payload = response.json()
        except ValueError:
            return PulseLookup(status="error", error="unreadable OTX answer")
        return _parse_lookup(payload if isinstance(payload, dict) else {})

    def lookup_ip(self, value: str) -> PulseLookup:
        return self.lookup("ip", value)

    def lookup_domain(self, value: str) -> PulseLookup:
        return self.lookup("domain", value)


def _parse_pulse(pulse: dict) -> list[Indicator]:
    if not isinstance(pulse, dict):
        return []
    name = str(pulse.get("name") or "unknown pulse")[:120]
    tags = {str(tag).lower() for tag in (pulse.get("tags") or [])}
    confidence = 75 if tags & _HIGH_CONFIDENCE_TAGS else 45
    modified = pulse.get("modified")
    out: list[Indicator] = []

    for entry in pulse.get("indicators") or []:
        if not isinstance(entry, dict):
            continue
        kind = _TYPE_MAP.get(str(entry.get("type") or "").lower())
        if kind is None:
            continue
        raw = str(entry.get("indicator") or "")
        value = normalize_value(kind, raw)
        if value is None:
            continue
        if kind in {"ipv4", "ipv6"} and not is_matchable_ip(value):
            continue
        out.append(
            Indicator(
                type=kind,
                value=value,
                source="otx",
                context=name,
                confidence=confidence,
                first_seen=entry.get("created"),
                last_seen=modified,
            )
        )
    return out
