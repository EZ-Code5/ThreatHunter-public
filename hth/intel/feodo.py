"""abuse.ch Feodo Tracker: botnet command-and-control IP blocklist.

These are IPs observed acting as C2, so a live connection to one is the single
highest-signal network finding this application can produce.
"""

from __future__ import annotations

import httpx

from .base import RateLimiter, RetryPolicy, build_client
from .indicators import Indicator, normalize_value

BASE_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"


class FeodoTracker:
    """C2 IP blocklist."""

    name = "feodo"
    secret_name = "abusech_auth_key"

    def __init__(
        self,
        auth_key: str | None,
        *,
        client: httpx.Client | None = None,
        limiter: RateLimiter | None = None,
        retry: RetryPolicy | None = None,
    ) -> None:
        self.auth_key = auth_key
        self.client = client or build_client()
        self.limiter = limiter or RateLimiter(6)
        self.retry = retry or RetryPolicy()

    @property
    def configured(self) -> bool:
        return bool(self.auth_key)

    def fetch(self) -> list[Indicator]:
        """Return the current C2 list. Raises a sanitised error on failure."""
        if not self.auth_key:
            return []

        self.limiter.acquire()
        try:
            response = self.retry.call(
                lambda: self.client.get(BASE_URL, headers={"Auth-Key": self.auth_key})
            )
        except httpx.HTTPError as exc:
            raise RuntimeError(
                f"Feodo transport error ({type(exc).__name__})"
            ) from None
        if response.status_code in (401, 403):
            raise RuntimeError(
                f"Feodo authentication failed (HTTP {response.status_code}). "
                "Check the abuse.ch key."
            )
        if response.status_code != 200:
            raise RuntimeError(f"Feodo feed returned HTTP {response.status_code}")
        try:
            payload = response.json()
        except ValueError:
            raise RuntimeError("Feodo returned invalid data (unreadable JSON)") from None
        if not isinstance(payload, list):
            raise RuntimeError("Feodo returned invalid data (expected a JSON list)")

        out: list[Indicator] = []
        for entry in payload:
            if not isinstance(entry, dict):
                continue
            ip = str(entry.get("ip_address") or "")
            value = normalize_value("ipv4", ip)
            if value is None:
                continue
            malware = str(entry.get("malware") or entry.get("status") or "C2")[:120]
            out.append(
                Indicator(
                    type="ipv4",
                    value=value,
                    source="feodo",
                    context=malware,
                    confidence=90,
                    first_seen=entry.get("first_seen"),
                    last_seen=entry.get("last_online") or entry.get("last_seen"),
                )
            )
        return out
