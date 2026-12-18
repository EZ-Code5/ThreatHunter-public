"""OpenPhish public phishing URLs, retaining distinct paths. Nothing is submitted to OpenPhish.
"""

from __future__ import annotations

from urllib.parse import urlsplit

import httpx

from .base import RateLimiter, RetryPolicy, build_client
from .indicators import Indicator, normalize_value

FEED_URL = "https://openphish.com/feed.txt"
MAX_URLS = 20_000


class OpenPhish:
    """Recent OpenPhish phishing URLs."""

    name = "openphish"

    def __init__(
        self,
        *,
        enabled: bool = True,
        client: httpx.Client | None = None,
        limiter: RateLimiter | None = None,
        retry: RetryPolicy | None = None,
    ) -> None:
        self.enabled = enabled
        self.client = client or build_client(timeout=30.0)
        self.limiter = limiter or RateLimiter(6)
        self.retry = retry or RetryPolicy()

    @property
    def configured(self) -> bool:
        return bool(self.enabled)

    def fetch(self) -> list[Indicator]:
        """Return deduplicated hostnames. Raises a sanitised error on failure."""
        if not self.enabled:
            return []

        self.limiter.acquire()
        try:
            response = self.retry.call(
                lambda: self.client.get(FEED_URL, follow_redirects=True)
            )
        except httpx.HTTPError as exc:
            raise RuntimeError(
                f"OpenPhish transport error ({type(exc).__name__})"
            ) from None
        if response.status_code in (401, 403):
            raise RuntimeError(
                f"OpenPhish authentication failed (HTTP {response.status_code})"
            )
        if response.status_code != 200:
            raise RuntimeError(f"OpenPhish feed returned HTTP {response.status_code}")

        out: list[Indicator] = []
        seen: set[str] = set()
        for line in response.text.splitlines():
            text = line.strip()
            if not text or text.startswith("#"):
                continue
            try:
                host = urlsplit(text).hostname
            except ValueError:
                continue
            domain = normalize_value("domain", host or "")
            url = normalize_value("url", text)
            if domain is None or not url or url in seen:
                continue
            seen.add(url)
            out.append(
                Indicator(
                    type="url",
                    value=url,
                    source="openphish",
                    context="OpenPhish phishing URL",
                    confidence=70,
                )
            )
            if len(out) >= MAX_URLS:
                break
        if not out:
            raise RuntimeError(
                "OpenPhish returned an empty or invalid feed. Cached indicators retained."
            )
        return out
