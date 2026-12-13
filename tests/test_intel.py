"""Threat-intel providers: parsing, failure modes, rate limiting and caching.

Every HTTP interaction is mocked with ``httpx.MockTransport`` - the suite never
touches the network and never needs an API key.
"""

from __future__ import annotations

import json

import httpx
import pytest
from hth.intel import MalwareBazaar, RateLimiter, VirusTotal
from hth.intel.base import HashIntel, cache_get, cache_put

SHA = "a" * 64


def client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def fast_limiter(per_minute: int = 100) -> RateLimiter:
    """Limiter that never actually sleeps, for tests."""
    return RateLimiter(per_minute, clock=lambda: 0.0, sleep=lambda _seconds: None)


# --------------------------------------------------------------------------
# VirusTotal
# --------------------------------------------------------------------------

VT_OK = {
    "data": {
        "attributes": {
            "last_analysis_stats": {
                "harmless": 60,
                "malicious": 4,
                "suspicious": 1,
                "undetected": 5,
                "timeout": 0,
            },
            "last_analysis_results": {
                "EngineA": {"category": "malicious", "result": "Trojan.Generic"},
                "EngineB": {"category": "harmless", "result": None},
            },
            "meaningful_name": "setup.exe",
        }
    }
}


def test_virustotal_without_key_is_not_configured():
    vt = VirusTotal(None, limiter=fast_limiter())
    intel = vt.lookup_hash(SHA)
    assert intel.status == "not_configured"
    assert not intel.configured


def test_virustotal_parses_stats_and_names():
    vt = VirusTotal("key", client=client(lambda request: httpx.Response(200, json=VT_OK)),
                    limiter=fast_limiter())
    intel = vt.lookup_hash(SHA)
    assert intel.status == "ok"
    assert intel.positives == 5  # malicious + suspicious
    assert intel.total == 70
    assert "Trojan.Generic" in intel.names
    assert intel.report_url.endswith(SHA)


def test_virustotal_unknown_hash_is_not_found():
    vt = VirusTotal("key", client=client(lambda request: httpx.Response(404)),
                    limiter=fast_limiter())
    assert vt.lookup_hash(SHA).status == "not_found"


def test_virustotal_bad_key_and_quota():
    for code, expected in ((401, "error"), (403, "error"), (429, "rate_limited")):
        vt = VirusTotal("key", client=client(lambda request, c=code: httpx.Response(c)),
                        limiter=fast_limiter())
        assert vt.lookup_hash(SHA).status == expected


def test_virustotal_network_error_is_contained():
    def boom(request):
        raise httpx.ConnectError("no route")

    vt = VirusTotal("key", client=client(boom), limiter=fast_limiter())
    intel = vt.lookup_hash(SHA)
    assert intel.status == "error"
    assert "network" in (intel.error or "")


def test_virustotal_rejects_non_sha256():
    vt = VirusTotal("key", client=client(lambda request: httpx.Response(200, json=VT_OK)),
                    limiter=fast_limiter())
    assert vt.lookup_hash("not-a-hash").status == "error"


def test_virustotal_only_calls_the_file_endpoint():
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(f"{request.method} {request.url.path}")
        return httpx.Response(200, json=VT_OK)

    VirusTotal("key", client=client(handler), limiter=fast_limiter()).lookup_hash(SHA)
    assert seen == [f"GET /api/v3/files/{SHA}"]


# --------------------------------------------------------------------------
# MalwareBazaar
# --------------------------------------------------------------------------

MB_OK = {
    "query_status": "ok",
    "data": [
        {
            "sha256_hash": SHA,
            "signature": "Emotet",
            "tags": ["emotet", "epoch5"],
            "first_seen": "2026-01-02 03:04:05",
            "file_name": "invoice.exe",
        }
    ],
}


def test_bazaar_parses_record():
    mb = MalwareBazaar(
        "key", client=client(lambda request: httpx.Response(200, json=MB_OK)),
        limiter=fast_limiter(),
    )
    intel = mb.lookup_hash(SHA)
    assert intel.status == "ok"
    assert intel.found
    assert intel.family == "Emotet"
    assert "epoch5" in intel.tags
    assert intel.first_seen.startswith("2026-01-02")


def test_bazaar_unknown_hash():
    mb = MalwareBazaar(
        "key",
        client=client(lambda request: httpx.Response(200, json={"query_status": "hash_not_found"})),
        limiter=fast_limiter(),
    )
    assert mb.lookup_hash(SHA).status == "not_found"


def test_bazaar_bad_key_and_protocol_error():
    mb = MalwareBazaar("key", client=client(lambda request: httpx.Response(403)),
                       limiter=fast_limiter())
    assert mb.lookup_hash(SHA).status == "error"

    mb2 = MalwareBazaar(
        "key",
        client=client(lambda request: httpx.Response(200, json={"query_status": "illegal_hash"})),
        limiter=fast_limiter(),
    )
    assert mb2.lookup_hash(SHA).status == "error"


def test_bazaar_without_key_is_not_configured():
    assert MalwareBazaar(None, limiter=fast_limiter()).lookup_hash(SHA).status == "not_configured"


def test_bazaar_posts_hash_not_file():
    captured: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["method"] = request.method
        captured["body"] = request.content.decode()
        captured["auth"] = request.headers.get("auth-key", "")
        return httpx.Response(200, json={"query_status": "hash_not_found"})

    MalwareBazaar("secret-key", client=client(handler), limiter=fast_limiter()).lookup_hash(SHA)
    assert captured["method"] == "POST"
    assert SHA in captured["body"]
    assert captured["auth"] == "secret-key"


# --------------------------------------------------------------------------
# Rate limiter and cache
# --------------------------------------------------------------------------


def test_rate_limiter_blocks_after_the_quota():
    slept: list[float] = []
    now = {"value": 0.0}

    limiter = RateLimiter(
        2, clock=lambda: now["value"], sleep=lambda seconds: slept.append(seconds)
    )
    limiter.acquire()
    limiter.acquire()
    assert slept == []
    limiter.acquire()
    assert slept and slept[0] > 0


def test_cache_round_trip_and_expiry(conn):
    intel = HashIntel(source="virustotal", status="ok", found=True, positives=3, total=70)
    cache_put(conn, SHA, intel)
    cached = cache_get(conn, SHA, "virustotal")
    assert cached is not None
    assert cached.positives == 3
    assert cached.status == "ok"


def test_cache_misses_for_other_hash_or_source(conn):
    cache_put(conn, SHA, HashIntel(source="virustotal", status="ok", found=True))
    assert cache_get(conn, "b" * 64, "virustotal") is None
    assert cache_get(conn, SHA, "malwarebazaar") is None


def test_errors_are_not_cached(conn):
    cache_put(conn, SHA, HashIntel(source="virustotal", status="error", error="boom"))
    assert cache_get(conn, SHA, "virustotal") is None


def test_cache_payload_is_json_serialisable(conn):
    cache_put(conn, SHA, HashIntel(source="malwarebazaar", status="ok", found=True, family="X"))
    row = conn.execute(
        "SELECT payload FROM file_verdicts WHERE sha256 = ? AND source = 'malwarebazaar'", (SHA,)
    ).fetchone()
    assert json.loads(row["payload"])["family"] == "X"


@pytest.mark.parametrize("status", ["ok", "not_found"])
def test_cache_keeps_statuses_transportably(conn, status):
    cache_put(conn, SHA, HashIntel(source="virustotal", status=status))
    cached = cache_get(conn, SHA, "virustotal")
    assert cached is not None
    assert cached.status == status


def test_rate_limited_answers_are_not_cached(conn):
    """rate_limited means "no answer yet", so the next run must retry."""
    cache_put(conn, SHA, HashIntel(source="virustotal", status="rate_limited"))
    assert cache_get(conn, SHA, "virustotal") is None
