"""Domain reputation: VirusTotal lookups and caching via the intel_lookups cache.

Every HTTP interaction is mocked with ``httpx.MockTransport``; the suite never
touches the network and never needs an API key.
"""

from __future__ import annotations

import httpx
import pytest
from hth.intel import RateLimiter, VirusTotal
from hth.intel.domain_reputation import for_domains, lookup

VT_DOMAIN_OK = {
    "data": {
        "attributes": {
            "last_analysis_stats": {
                "harmless": 60,
                "malicious": 2,
                "suspicious": 1,
                "undetected": 7,
                "timeout": 0,
            },
            "categories": {"engineA": "malware", "engineB": "phishing"},
            "reputation": -12,
        }
    }
}


def client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def fast_limiter(per_minute: int = 100) -> RateLimiter:
    """Limiter that never actually sleeps, for tests."""
    return RateLimiter(per_minute, clock=lambda: 0.0, sleep=lambda _seconds: None)


def make_vt(handler) -> VirusTotal:
    return VirusTotal("key", client=client(handler), limiter=fast_limiter())


# --------------------------------------------------------------------------
# lookup() happy path and caching
# --------------------------------------------------------------------------


def test_lookup_found_caches_and_skips_second_call(conn):
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        return httpx.Response(200, json=VT_DOMAIN_OK)

    vt = make_vt(handler)

    result = lookup(conn, "evil.example", vt)
    assert result["status"] == "found"
    assert result["positives"] == 3
    assert result["total"] == 70
    assert result["categories"] == ["malware", "phishing"]
    assert "evil.example" in result["report_url"]

    second = lookup(conn, "evil.example", vt)
    assert len(calls) == 1
    assert second["status"] == result["status"]
    assert second["positives"] == result["positives"]
    assert second["total"] == result["total"]
    assert second["categories"] == result["categories"]
    assert second["report_url"] == result["report_url"]


# --------------------------------------------------------------------------
# failure modes
# --------------------------------------------------------------------------


def test_lookup_404_is_clean(conn):
    vt = make_vt(lambda request: httpx.Response(404))

    result = lookup(conn, "unknown.example", vt)
    assert result["status"] == "clean"
    assert result["positives"] == 0
    assert result["summary"] == "not in VirusTotal"
    assert result["report_url"]


def test_lookup_429_is_rate_limited(conn):
    vt = make_vt(lambda request: httpx.Response(429))

    result = lookup(conn, "quota.example", vt)
    assert result["status"] == "rate_limited"


def test_lookup_without_key_is_not_configured(conn):
    vt = VirusTotal(None, client=client(lambda request: httpx.Response(200, json=VT_DOMAIN_OK)),
                    limiter=fast_limiter())

    result = lookup(conn, "keyless.example", vt)
    assert result["status"] == "not_configured"


def test_lookup_rejects_invalid_domain(conn):
    vt = make_vt(lambda request: httpx.Response(200, json=VT_DOMAIN_OK))

    with pytest.raises(ValueError):
        lookup(conn, "not a domain", vt)


# --------------------------------------------------------------------------
# bulk fetch
# --------------------------------------------------------------------------


def test_for_domains_returns_cached_decorated_rows(conn):
    vt = make_vt(lambda request: httpx.Response(200, json=VT_DOMAIN_OK))

    lookup(conn, "evil.example", vt)

    result = for_domains(conn, ["evil.example"])
    assert "evil.example" in result
    row = result["evil.example"]
    assert row["status"] == "found"
    assert row["positives"] == 3
    assert row["total"] == 70
    assert row["categories"] == ["malware", "phishing"]


def test_for_domains_handles_invalid_cached_json(conn):
    conn.execute(
        "INSERT INTO intel_lookups (kind, value, source, status, score, summary, detail,"
        " checked_at) VALUES ('domain', 'bad.example', 'virustotal', 'clean', 0,"
        " 'cached', 'not json', '2026-12-14T00:00:00+00:00')"
    )

    result = for_domains(conn, ["bad.example"])
    assert "bad.example" in result
    row = result["bad.example"]
    assert row["status"] == "clean"
    assert row["positives"] == 0
    assert row["categories"] == []
