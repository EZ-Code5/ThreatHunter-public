"""abuse.ch MalwareBazaar hash lookups.

``POST https://mb-api.abuse.ch/api/v1/`` with ``query=get_info`` and a SHA-256.
The Auth-Key from auth.abuse.ch is free. Only metadata is fetched; sample
download is explicitly not implemented.
"""

from __future__ import annotations

import httpx

from .base import HashIntel, RateLimiter, RetryPolicy, build_client

BASE_URL = "https://mb-api.abuse.ch/api/v1/"
REPORT_URL = "https://bazaar.abuse.ch/sample/{sha256}/"

#: Response codes that mean "this hash is simply not in the dataset".
_NOT_FOUND_STATUSES = {"hash_not_found", "no_results"}


class MalwareBazaar:
    """Known-malware metadata for a SHA-256."""

    name = "malwarebazaar"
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
        # The public API is generous; stay well under any published limit.
        self.limiter = limiter or RateLimiter(30)
        self.retry = retry or RetryPolicy()

    @property
    def configured(self) -> bool:
        return bool(self.auth_key)

    def lookup_hash(self, sha256: str) -> HashIntel:
        """Look up one SHA-256. Never raises."""
        if not self.auth_key:
            return HashIntel(source=self.name, status="not_configured")
        if len(sha256) != 64:
            return HashIntel(source=self.name, status="error", error="not a SHA-256")

        sha256 = sha256.lower()
        self.limiter.acquire()
        try:
            response = self.retry.call(
                lambda: self.client.post(
                    BASE_URL,
                    data={"query": "get_info", "hash": sha256},
                    headers={"Auth-Key": self.auth_key},
                )
            )
        except httpx.HTTPError as exc:
            return HashIntel(
                source=self.name, status="error", error=f"network error: {type(exc).__name__}"
            )

        if response.status_code in (401, 403):
            return HashIntel(source=self.name, status="error", error="Auth-Key rejected")
        if response.status_code == 429:
            return HashIntel(source=self.name, status="rate_limited", error="quota exceeded")
        if response.status_code != 200:
            return HashIntel(
                source=self.name, status="error", error=f"HTTP {response.status_code}"
            )

        try:
            payload = response.json()
        except ValueError:
            return HashIntel(source=self.name, status="error", error="unexpected response shape")

        status = str(payload.get("query_status") or "")
        if status in _NOT_FOUND_STATUSES:
            return HashIntel(
                source=self.name, status="not_found", report_url=REPORT_URL.format(sha256=sha256)
            )
        if status != "ok":
            return HashIntel(
                source=self.name, status="error", error=f"provider said {status or 'nothing'}"
            )

        entries = payload.get("data") or []
        if not isinstance(entries, list) or not entries:
            return HashIntel(source=self.name, status="not_found")
        return _parse(sha256, entries[0])


def _parse(sha256: str, entry: dict) -> HashIntel:
    tags = entry.get("tags")
    if isinstance(tags, str):
        tags = [tags]
    return HashIntel(
        source="malwarebazaar",
        status="ok",
        found=True,
        family=str(entry.get("signature") or "").strip() or None,
        tags=[str(tag) for tag in (tags or [])][:20],
        first_seen=str(entry.get("first_seen") or "") or None,
        report_url=REPORT_URL.format(sha256=sha256),
        names=[str(entry.get("file_name"))] if entry.get("file_name") else [],
    )
