"""OpenPhish hostname parsing (HTTP mocked)."""

from __future__ import annotations

import httpx
import pytest
from hth.intel.base import RateLimiter
from hth.intel.openphish import OpenPhish

FEED = """# comment
https://Evil.Example/login?x=1
https://evil.example/other
https://sub.second.example/path
not a url
"""


def client_for(payload: str, status: int = 200) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, text=payload)

    return httpx.Client(transport=httpx.MockTransport(handler))


def limiter() -> RateLimiter:
    return RateLimiter(1000, clock=lambda: 0.0, sleep=lambda _s: None)


def test_openphish_parses_and_dedupes_hosts():
    provider = OpenPhish(client=client_for(FEED), limiter=limiter())
    indicators = provider.fetch()
    assert [item.value for item in indicators] == ["evil.example", "sub.second.example"]
    assert all(item.type == "domain" and item.source == "openphish" for item in indicators)
    assert indicators[0].confidence == 70


def test_openphish_can_be_disabled():
    assert OpenPhish(enabled=False).fetch() == []
    assert not OpenPhish(enabled=False).configured


def test_openphish_bad_status_raises():
    provider = OpenPhish(client=client_for("gone", status=500), limiter=limiter())
    with pytest.raises(RuntimeError, match="HTTP 500"):
        provider.fetch()
