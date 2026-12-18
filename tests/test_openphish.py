"""OpenPhish hostname parsing (HTTP mocked)."""

from __future__ import annotations

import httpx
import pytest
from hth.intel.base import RateLimiter
from hth.intel.openphish import OpenPhish

FEED = """# comment
https://Evil.Example/login?x=1
https://evil.example/other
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


def test_openphish_parses_and_dedupes_urls():
    provider = OpenPhish(client=client_for(FEED), limiter=limiter())
    indicators = provider.fetch()
    assert [item.value for item in indicators] == [
        "https://evil.example/login?x=1", "https://evil.example/other",
        "https://sub.second.example/path",
    ]
    assert all(item.type == "url" and item.source == "openphish" for item in indicators)
    assert indicators[0].confidence == 70


def test_openphish_can_be_disabled():
    assert OpenPhish(enabled=False).fetch() == []
    assert not OpenPhish(enabled=False).configured


def test_openphish_bad_status_raises():
    provider = OpenPhish(client=client_for("gone", status=500), limiter=limiter())
    with pytest.raises(RuntimeError, match="HTTP 500"):
        provider.fetch()


def test_openphish_transport_error_is_sanitised():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route")

    provider = OpenPhish(
        client=httpx.Client(transport=httpx.MockTransport(handler)), limiter=limiter()
    )
    with pytest.raises(RuntimeError, match=r"transport error \(ConnectError\)"):
        provider.fetch()


@pytest.mark.parametrize("status", [401, 403])
def test_openphish_authentication_failure(status):
    provider = OpenPhish(client=client_for("gone", status=status), limiter=limiter())
    with pytest.raises(RuntimeError, match="authentication failed"):
        provider.fetch()


def test_openphish_invalid_feed_is_an_error():
    provider = OpenPhish(client=client_for("# no entries\nnot a url\n"), limiter=limiter())
    with pytest.raises(RuntimeError, match="invalid feed"):
        provider.fetch()
