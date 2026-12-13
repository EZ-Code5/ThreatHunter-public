"""Have I Been Pwned: known breaches for an email address.

Optional and paid: without a key the whole module reports "not configured" and
the rest of the Accounts page still works.
"""

from __future__ import annotations

from urllib.parse import quote

import httpx

from .base import RateLimiter, RetryPolicy, build_client

BASE_URL = "https://haveibeenpwned.com/api/v3"


class HIBP:
    """Breach lookups for email addresses."""

    name = "hibp"
    secret_name = "hibp_api_key"

    def __init__(
        self,
        api_key: str | None,
        *,
        client: httpx.Client | None = None,
        limiter: RateLimiter | None = None,
        retry: RetryPolicy | None = None,
    ) -> None:
        self.api_key = api_key
        self.client = client or build_client()
        self.limiter = limiter or RateLimiter(30)
        self.retry = retry or RetryPolicy()

    @property
    def configured(self) -> bool:
        return bool(self.api_key)

    def breaches(self, email: str) -> tuple[list[dict], str | None]:
        """Return ``(breaches, error)``. An empty list with no error means clean."""
        if not self.api_key:
            return [], "not configured"
        email = email.strip()
        if not email or "@" not in email:
            return [], "not a valid email address"

        self.limiter.acquire()
        try:
            response = self.retry.call(
                lambda: self.client.get(
                    f"{BASE_URL}/breachedaccount/{quote(email, safe='')}",
                    params={"truncateResponse": "false"},
                    headers={"hibp-api-key": self.api_key},
                )
            )
        except httpx.HTTPError as exc:
            return [], f"network error: {type(exc).__name__}"

        if response.status_code == 404:
            return [], None
        if response.status_code in (401, 403):
            return [], "API key rejected"
        if response.status_code == 429:
            return [], "rate limited"
        if response.status_code != 200:
            return [], f"HTTP {response.status_code}"

        try:
            payload = response.json()
        except ValueError:
            return [], "unexpected response"
        if not isinstance(payload, list):
            return [], "unexpected response"

        return [_parse(item) for item in payload if isinstance(item, dict)], None


def _parse(item: dict) -> dict:
    classes = item.get("DataClasses")
    if not isinstance(classes, list):
        classes = []
    return {
        "name": str(item.get("Name") or "unknown breach"),
        "domain": str(item.get("Domain") or ""),
        "breach_date": str(item.get("BreachDate") or ""),
        "data_classes": [str(value) for value in classes][:20],
        "pwn_count": item.get("PwnCount") if isinstance(item.get("PwnCount"), int) else None,
        "title": str(item.get("Title") or item.get("Name") or "unknown breach"),
    }
