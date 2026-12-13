"""VirusTotal hash lookups (API v3).

Only ``GET /api/v3/files/{hash}`` is ever called. The file itself is never
uploaded - the free tier is 4 requests/minute, so :class:`RateLimiter` blocks
before the call and answers are cached by hash in ``file_verdicts``.
"""

from __future__ import annotations

import httpx

from .base import HashIntel, RateLimiter, RetryPolicy, build_client

BASE_URL = "https://www.virustotal.com/api/v3"
REPORT_URL = "https://www.virustotal.com/gui/file/{sha256}"


class VirusTotal:
    """Hash reputation from VirusTotal."""

    name = "virustotal"
    secret_name = "virustotal_api_key"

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
        # Free tier: 4 lookups per minute.
        self.limiter = limiter or RateLimiter(4)
        self.retry = retry or RetryPolicy()

    @property
    def configured(self) -> bool:
        return bool(self.api_key)

    def lookup_hash(self, sha256: str) -> HashIntel:
        """Look up one SHA-256. Never raises; failures become a status."""
        if not self.api_key:
            return HashIntel(source=self.name, status="not_configured")
        if not _looks_like_sha256(sha256):
            return HashIntel(source=self.name, status="error", error="not a SHA-256")

        sha256 = sha256.lower()
        self.limiter.acquire()
        try:
            response = self.retry.call(
                lambda: self.client.get(
                    f"{BASE_URL}/files/{sha256}",
                    headers={"x-apikey": self.api_key},
                )
            )
        except httpx.HTTPError as exc:
            return HashIntel(
                source=self.name, status="error", error=f"network error: {type(exc).__name__}"
            )

        if response.status_code == 404:
            return HashIntel(
                source=self.name,
                status="not_found",
                report_url=REPORT_URL.format(sha256=sha256),
            )
        if response.status_code in (401, 403):
            return HashIntel(source=self.name, status="error", error="API key rejected")
        if response.status_code == 429:
            return HashIntel(source=self.name, status="rate_limited", error="quota exceeded")
        if response.status_code != 200:
            return HashIntel(
                source=self.name, status="error", error=f"HTTP {response.status_code}"
            )

        try:
            payload = response.json()
            attributes = payload["data"]["attributes"]
        except (ValueError, KeyError, TypeError):
            return HashIntel(source=self.name, status="error", error="unexpected response shape")

        return _parse(sha256, attributes)


def _parse(sha256: str, attributes: dict) -> HashIntel:
    stats = attributes.get("last_analysis_stats") or {}
    malicious = int(stats.get("malicious") or 0)
    suspicious = int(stats.get("suspicious") or 0)
    total = sum(int(value or 0) for value in stats.values() if isinstance(value, int | float))

    names: list[str] = []
    for engine, result in (attributes.get("last_analysis_results") or {}).items():
        if not isinstance(result, dict) or result.get("category") != "malicious":
            continue
        label = str(result.get("result") or engine)
        if label not in names:
            names.append(label)
        if len(names) >= 5:
            break

    meaningful = attributes.get("meaningful_name")
    if meaningful:
        names.append(str(meaningful))

    return HashIntel(
        source="virustotal",
        status="ok",
        found=True,
        positives=malicious + suspicious,
        total=total,
        names=names[:6],
        report_url=REPORT_URL.format(sha256=sha256),
    )


def _looks_like_sha256(value: str) -> bool:
    return len(value) == 64 and all(char in "0123456789abcdefABCDEF" for char in value)
