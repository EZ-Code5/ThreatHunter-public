"""OTX direct lookups, their cache, and the summary finding."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx
from hth import config
from hth.collectors import otx_lookup
from hth.core.findings import ingest, make_dedupe_key
from hth.core.models import CollectorContext
from hth.intel import lookups
from hth.intel.base import RateLimiter, RetryPolicy
from hth.intel.otx import AlienVaultOTX, PulseLookup


def ctx_for(conn) -> CollectorContext:
    return CollectorContext(
        conn=conn,
        paths=config.PATHS,
        settings={},
        run_powershell=None,
        run_command=None,
    )


def client_for(handler, *, retry: RetryPolicy | None = None) -> AlienVaultOTX:
    return AlienVaultOTX(
        "test-key",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        limiter=RateLimiter(100, clock=lambda: 0.0, sleep=lambda _s: None),
        retry=retry or RetryPolicy(attempts=1),
    )


def found_payload(count: int = 2) -> dict:
    return {
        "pulse_info": {
            "count": count,
            "pulses": [
                {"name": "APT beacon", "tags": ["c2", "malware"]},
                {"name": "scanning host", "tags": ["scanner"]},
            ],
        },
        "reputation": -1,
    }


# --------------------------------------------------------------------------
# The client
# --------------------------------------------------------------------------


def test_ip_lookup_parses_pulses_and_tags():
    def handler(request: httpx.Request) -> httpx.Response:
        assert "/indicators/IPv4/8.8.8.8/general" in str(request.url)
        assert request.headers["X-OTX-API-KEY"] == "test-key"
        return httpx.Response(200, json=found_payload(3))

    answer = client_for(handler).lookup_ip("8.8.8.8")
    assert answer.found is True
    assert answer.count == 3
    assert answer.names == ["APT beacon", "scanning host"]
    assert {"c2", "malware", "scanner"} <= set(answer.tags)
    assert answer.reputation == -1


def test_ipv6_and_domain_use_the_right_endpoint():
    from urllib.parse import unquote

    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(unquote(str(request.url)))
        return httpx.Response(200, json={"pulse_info": {"count": 0}})

    client = client_for(handler)
    assert client.lookup_ip("2001:4860::8888").status == "clean"
    assert client.lookup_domain("Example.COM").status == "clean"
    assert "/indicators/IPv6/2001:4860::8888/general" in seen[0]
    assert "/indicators/domain/example.com/general" in seen[1]


def test_a_404_is_a_clean_answer():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404)

    assert client_for(handler).lookup_ip("8.8.8.8").status == "clean"


def test_an_invalid_key_is_reported():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401)

    answer = client_for(handler).lookup_ip("8.8.8.8")
    assert answer.status == "error"
    assert "API key" in (answer.error or "")


def test_rate_limiting_is_reported_after_retries():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429)

    answer = client_for(handler).lookup_ip("8.8.8.8")
    assert answer.status == "rate_limited"


def test_without_a_key_nothing_is_sent():
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json=found_payload())

    answer = AlienVaultOTX(None, client=httpx.Client(transport=httpx.MockTransport(handler))).lookup_ip(
        "8.8.8.8"
    )
    assert answer.status == "not_configured"
    assert calls == []


# --------------------------------------------------------------------------
# Cache
# --------------------------------------------------------------------------


def test_cache_hits_and_expiry(conn):
    lookups.save(conn, "ip", "8.8.8.8", PulseLookup(status="found", count=2))
    assert lookups.fresh(conn, "ip", "8.8.8.8") is not None

    old = (datetime.now(UTC) - timedelta(days=2)).isoformat()
    conn.execute("UPDATE intel_lookups SET checked_at = ?", (old,))
    assert lookups.fresh(conn, "ip", "8.8.8.8") is None

    lookups.save(conn, "ip", "1.1.1.1", PulseLookup(status="clean"))
    conn.execute("UPDATE intel_lookups SET checked_at = ? WHERE value = '1.1.1.1'", (old,))
    assert lookups.fresh(conn, "ip", "1.1.1.1") is not None, "clean answers live a week"


def test_decorate_parses_pulse_names(conn):
    lookups.save(
        conn, "ip", "8.8.8.8", PulseLookup(status="found", count=1, names=["pulse"], tags=["c2"])
    )
    decorated = lookups.decorate(lookups.for_values(conn, "ip", ["8.8.8.8"]))
    assert decorated["8.8.8.8"]["names"] == ["pulse"]
    assert decorated["8.8.8.8"]["score"] == 1


# --------------------------------------------------------------------------
# The check and its finding
# --------------------------------------------------------------------------


def test_a_found_peer_creates_one_medium_finding(conn):
    calls = []

    def fake(kind, value):
        calls.append((kind, value))
        if value == "8.8.8.8":
            return PulseLookup(status="found", count=3, names=["C2"], tags=["c2"])
        return PulseLookup(status="clean")

    result = otx_lookup.check(
        ctx_for(conn),
        kind="ip",
        values=["8.8.8.8", "1.1.1.1"],
        lookup_fn=fake,
        entity=otx_lookup.PEER_ENTITY,
        label="public peer",
        limit=30,
    )
    assert result.items == 2
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.severity == "medium"
    assert finding.guidance_key == "otx_known_peer"
    assert finding.evidence["checked"] == 2
    assert finding.evidence["found"] == 1
    assert calls == [("ip", "8.8.8.8"), ("ip", "1.1.1.1")]


def test_a_single_pulse_stays_low(conn):
    def fake(kind, value):
        return PulseLookup(status="found", count=1, names=["one"], tags=[])

    result = otx_lookup.check(
        ctx_for(conn),
        kind="ip",
        values=["8.8.8.8"],
        lookup_fn=fake,
        entity=otx_lookup.PEER_ENTITY,
        label="public peer",
        limit=30,
    )
    assert result.findings[0].severity == "low"


def test_a_second_check_uses_the_cache(conn):
    calls = []

    def fake(kind, value):
        calls.append(value)
        return PulseLookup(status="found", count=1)

    ctx = ctx_for(conn)
    otx_lookup.check(
        ctx, kind="ip", values=["8.8.8.8"], lookup_fn=fake,
        entity=otx_lookup.PEER_ENTITY, label="public peer", limit=30,
    )
    second = otx_lookup.check(
        ctx, kind="ip", values=["8.8.8.8"], lookup_fn=fake,
        entity=otx_lookup.PEER_ENTITY, label="public peer", limit=30,
    )
    assert calls == ["8.8.8.8"]
    assert second.items == 0
    assert any("recently" in note for note in second.notes)


def test_a_clean_check_resolves_the_old_finding(conn):
    def found(kind, value):
        return PulseLookup(status="found", count=2, names=["old"])

    first = otx_lookup.check(
        ctx_for(conn), kind="ip", values=["8.8.8.8"], lookup_fn=found,
        entity=otx_lookup.PEER_ENTITY, label="public peer", limit=30,
    )
    ingest(conn, first.findings)
    conn.execute("DELETE FROM intel_lookups")

    def clean(kind, value):
        return PulseLookup(status="clean")

    otx_lookup.check(
        ctx_for(conn), kind="ip", values=["8.8.8.8"], lookup_fn=clean,
        entity=otx_lookup.PEER_ENTITY, label="public peer", limit=30,
    )
    status = conn.execute(
        "SELECT status FROM findings WHERE dedupe_key = ?",
        (make_dedupe_key("otx", otx_lookup.PEER_ENTITY, "known"),),
    ).fetchone()
    assert status["status"] == "resolved"


def test_the_limit_is_respected(conn):
    calls = []

    def fake(kind, value):
        calls.append(value)
        return PulseLookup(status="clean")

    otx_lookup.check(
        ctx_for(conn), kind="ip", values=[f"8.8.8.{i}" for i in range(10)],
        lookup_fn=fake, entity=otx_lookup.PEER_ENTITY, label="public peer", limit=3,
    )
    assert len(calls) == 3


def test_no_key_is_reported_by_the_job(conn, monkeypatch):
    monkeypatch.setattr(otx_lookup.secrets, "get_secret", lambda name: None)
    result = otx_lookup.run_peers(ctx_for(conn), {})
    assert result.unavailable and "not configured" in result.unavailable[0]
