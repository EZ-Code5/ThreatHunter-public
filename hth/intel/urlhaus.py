"""URLhaus malware hostnames, as domain indicators.

The hostfile export is small (tens of KB) and contains hostnames associated with
active malware URLs or URLs added in the past 48 hours. It is the right size for
DNS-history matching; the full URL export is tens of megabytes and mostly paths.
Nothing is submitted to URLhaus.
"""

from __future__ import annotations

import httpx

from .base import RateLimiter, RetryPolicy, build_client
from .indicators import Indicator, normalize_value

EXPORT_URL = "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/hostfile.txt"
MAX_DOMAINS = 20_000


class URLhaus:
    """Active/recent URLhaus hostnames."""

    name = "urlhaus"
    secret_name = "abusech_auth_key"

    def __init__(
        self,
        auth_key: str | None,
        *,
        enabled: bool = True,
        client: httpx.Client | None = None,
        limiter: RateLimiter | None = None,
        retry: RetryPolicy | None = None,
    ) -> None:
        self.auth_key = auth_key
        self.enabled = enabled
        self.client = client or build_client(timeout=30.0)
        if client is None:
            self.client.timeout = httpx.Timeout(30.0, connect=15.0)
        self.limiter = limiter or RateLimiter(6)
        self.retry = retry or RetryPolicy()

    @property
    def configured(self) -> bool:
        return bool(self.enabled and self.auth_key)

    def fetch(self) -> list[Indicator]:
        """Return deduplicated hostnames. Raises a sanitised error on failure."""
        if not self.configured:
            return []

        self.limiter.acquire()
        try:
            response = self.retry.call(
                lambda: self.client.get(
                    EXPORT_URL.format(key=self.auth_key), headers={"Accept": "text/plain"}
                ),
                retry_transport=True,
            )
        except httpx.HTTPError as exc:
            # Never echo the Auth-Key-bearing URL.
            raise RuntimeError(f"URLhaus transport error ({type(exc).__name__})") from None
        if response.status_code in (401, 403):
            raise RuntimeError(f"URLhaus authentication failed (HTTP {response.status_code}). Check the abuse.ch key.")
        if response.status_code != 200:
            raise RuntimeError(f"URLhaus export returned HTTP {response.status_code}")

        out: list[Indicator] = []
        seen: set[str] = set()
        for line in response.text.splitlines():
            text = line.strip()
            if not text or text.startswith("#"):
                continue
            # The hostfile format is "127.0.0.1 hostname"; a bare hostname is
            # tolerated for a future format change.
            parts = text.split("#", 1)[0].split()
            if len(parts) == 1:
                candidate = parts[0]
            elif len(parts) == 2 and parts[0] in {"127.0.0.1", "0.0.0.0", "::1"}:
                candidate = parts[1]
            else:
                continue
            domain = normalize_value("domain", candidate)
            if domain is None or domain in seen:
                continue
            seen.add(domain)
            out.append(
                Indicator(
                    type="domain",
                    value=domain,
                    source="urlhaus",
                    context="URLhaus hostfile",
                    confidence=85,
                )
            )
            if len(out) >= MAX_DOMAINS:
                break
        if not out:
            raise RuntimeError("URLhaus returned an empty or invalid hostfile. Cached indicators retained.")
        return out
