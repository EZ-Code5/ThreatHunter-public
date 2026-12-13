"""URLhaus hostname parsing (HTTP mocked)."""

from __future__ import annotations

import httpx
import pytest
from hth.intel.urlhaus import URLhaus

CSV = """# abuse.ch URLhaus Host file
127.0.0.1\tEvil.Example
127.0.0.1\tevil.example
0.0.0.0\tsecond.example
127.0.0.1\t127.0.0.1
"""


def client_for(payload: str, status: int = 200, captured: dict | None = None) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        if captured is not None:
            captured["url"] = str(request.url)
        return httpx.Response(status, text=payload)

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_urlhaus_parses_dedupes_and_scores():
    from hth.intel.base import RateLimiter

    limiter = RateLimiter(1000, clock=lambda: 0.0, sleep=lambda _s: None)
    provider = URLhaus("secret", client=client_for(CSV), limiter=limiter)
    indicators = provider.fetch()
    assert len(indicators) == 2
    by_value = {item.value: item for item in indicators}
    assert by_value["evil.example"].confidence == 85
    assert by_value["evil.example"].context == "URLhaus hostfile"
    assert by_value["second.example"].confidence == 85
    assert all(item.type == "domain" and item.source == "urlhaus" for item in indicators)


def test_urlhaus_without_key_is_inert():
    assert URLhaus(None).fetch() == []
    assert not URLhaus(None).configured


def test_urlhaus_can_be_disabled():
    assert not URLhaus("secret", enabled=False).configured
    assert URLhaus("secret", enabled=False).fetch() == []


def test_urlhaus_bad_status_is_an_error():
    provider = URLhaus("secret", client=client_for("gone", status=410))
    with pytest.raises(RuntimeError, match="HTTP 410"):
        provider.fetch()
