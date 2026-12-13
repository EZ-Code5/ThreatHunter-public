"""Pwned Passwords via k-anonymity.

The only thing that ever leaves this machine is the **first five hex characters**
of the SHA-1 of the password. The full hash, the password and any derivative are
never logged, stored, cached or rendered.

``Add-Padding: true`` is sent so the response length does not leak the prefix.
"""

from __future__ import annotations

import hashlib
import hmac

import httpx

from .base import RateLimiter, RetryPolicy, build_client

BASE_URL = "https://api.pwnedpasswords.com/range/"


class PwnedPasswords:
    """Offline-safe breach count for a password."""

    name = "pwnedpasswords"
    secret_name = None  # no key required

    def __init__(
        self,
        *,
        client: httpx.Client | None = None,
        limiter: RateLimiter | None = None,
        retry: RetryPolicy | None = None,
    ) -> None:
        self.client = client or build_client()
        self.limiter = limiter or RateLimiter(60)
        self.retry = retry or RetryPolicy()

    @staticmethod
    def digest(password: str) -> tuple[str, str]:
        """Return ``(prefix5, suffix35)`` of the upper-case SHA-1."""
        sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()  # noqa: S324 - protocol requirement
        return sha1[:5], sha1[5:]

    def lookup(self, password: str) -> tuple[int, str | None]:
        """Return ``(count, error)``. ``count`` is how many breaches included it."""
        if not password:
            return 0, "empty password"
        prefix, suffix = self.digest(password)

        self.limiter.acquire()
        try:
            response = self.retry.call(
                lambda: self.client.get(
                    f"{BASE_URL}{prefix}",
                    headers={"Add-Padding": "true"},
                )
            )
        except httpx.HTTPError as exc:
            return 0, f"network error: {type(exc).__name__}"
        if response.status_code != 200:
            return 0, f"HTTP {response.status_code}"

        for line in response.text.splitlines():
            candidate, _, count = line.partition(":")
            if hmac.compare_digest(candidate.strip().upper(), suffix):
                try:
                    return int(count.strip()), None
                except ValueError:
                    return 0, "malformed response"
        return 0, None

    def range_lookup(self, prefix5: str) -> dict[str, int]:
        """Raw range result, used by the CSV audit without touching a password."""
        self.limiter.acquire()
        response = self.retry.call(
            lambda: self.client.get(
                f"{BASE_URL}{prefix5.upper()}", headers={"Add-Padding": "true"}
            )
        )
        if response.status_code != 200:
            raise RuntimeError(f"Pwned Passwords returned HTTP {response.status_code}")
        table: dict[str, int] = {}
        for line in response.text.splitlines():
            suffix, _, count = line.partition(":")
            try:
                table[suffix.strip().upper()] = int(count.strip())
            except ValueError:
                continue
        return table
