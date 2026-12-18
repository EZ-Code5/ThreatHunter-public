"""Feed providers and the update orchestrator (all HTTP mocked)."""

from __future__ import annotations

import httpx
import pytest
from hth.intel import update
from hth.intel.feodo import FeodoTracker
from hth.intel.indicators import Indicator, counts
from hth.intel.otx import AlienVaultOTX
from hth.intel.threatfox import ThreatFox

SHA = "c" * 64


def client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def fast(per_minute: int = 1000):
    from hth.intel.base import RateLimiter

    return RateLimiter(per_minute, clock=lambda: 0.0, sleep=lambda _s: None)


OTX_PAYLOAD = {
    "next": None,
    "results": [
        {
            "name": "Emotet campaign",
            "tags": ["malware"],
            "modified": "2026-01-02T03:04:05",
            "indicators": [
                {"type": "FileHash-SHA256", "indicator": SHA, "created": "2026-01-01T00:00:00"},
                {"type": "IPv4", "indicator": "8.8.8.8"},
                {"type": "IPv4", "indicator": "192.168.1.5"},
                {"type": "domain", "indicator": "Evil.Example."},
                {"type": "URL", "indicator": "http://evil.example/payload"},
                {"type": "CIDR", "indicator": "8.8.8.0/24"},
                {"type": "FileHash-MD5", "indicator": "not-a-hash"},
            ],
        }
    ],
}


def test_otx_parses_pulses_and_context():
    otx = AlienVaultOTX(
        "key",
        client=client(lambda request: httpx.Response(200, json=OTX_PAYLOAD)),
        limiter=fast(),
    )
    indicators = otx.fetch()
    types = {item.type for item in indicators}
    assert types == {"sha256", "ipv4", "domain", "url"}
    assert all(item.source == "otx" for item in indicators)
    assert all(item.context == "Emotet campaign" for item in indicators)
    # "malware" tag raises confidence above the default.
    by_type = {item.type: item for item in indicators}
    assert by_type["sha256"].confidence == 75
    assert by_type["domain"].value == "evil.example"
    assert not any(item.value.startswith("192.168") for item in indicators)


def test_otx_reports_http_error():
    otx = AlienVaultOTX(
        "key", client=client(lambda request: httpx.Response(500)), limiter=fast()
    )
    with pytest.raises(RuntimeError, match="HTTP 500"):
        otx.fetch()


def test_otx_without_key_is_inert():
    assert AlienVaultOTX(None, limiter=fast()).fetch() == []
    assert not AlienVaultOTX(None).configured


THREATFOX_PAYLOAD = {
    "query_status": "ok",
    "data": [
        {
            "ioc": "1.2.3.4:443",
            "ioc_type": "ip:port",
            "malware": "Cobalt Strike",
            "confidence_level": 100,
            "first_seen": "2026-01-01",
            "last_seen": "2026-01-02",
        },
        {
            "ioc": "evil.example",
            "ioc_type": "domain",
            "malware_printable": "AsyncRAT",
            "confidence_level": 75,
        },
        {"ioc": SHA, "ioc_type": "sha256_hash", "malware": "Emotet", "confidence_level": 50},
        {"ioc": "ignore-me", "ioc_type": "cidr_block"},
    ]
}


def test_threatfox_parses_and_splits_ip_port():
    fox = ThreatFox(
        "key",
        client=client(lambda request: httpx.Response(200, json=THREATFOX_PAYLOAD)),
        limiter=fast(),
    )
    indicators = fox.fetch()
    assert len(indicators) == 3
    ip = next(item for item in indicators if item.type == "ipv4")
    assert ip.value == "1.2.3.4"
    assert ip.confidence == 100
    assert ip.context == "Cobalt Strike"
    assert next(item for item in indicators if item.type == "domain").confidence == 75


def test_threatfox_requires_ok_status():
    fox = ThreatFox(
        "key",
        client=client(lambda request: httpx.Response(200, json={"query_status": "maintenance"})),
        limiter=fast(),
    )
    with pytest.raises(RuntimeError, match="invalid data"):
        fox.fetch()


def test_threatfox_no_results_is_a_valid_empty_feed():
    fox = ThreatFox(
        "key",
        client=client(lambda request: httpx.Response(200, json={"query_status": "no_results"})),
        limiter=fast(),
    )
    assert fox.fetch() == []


def test_threatfox_sends_a_json_body():
    """The API answers 'no_json' with an empty set when the body is form-encoded."""
    captured: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["content_type"] = request.headers.get("content-type", "")
        captured["body"] = request.content.decode()
        captured["auth"] = request.headers.get("auth-key", "")
        return httpx.Response(200, json=THREATFOX_PAYLOAD)

    ThreatFox("secret", client=client(handler), limiter=fast()).fetch()
    assert "application/json" in captured["content_type"]
    assert '"get_iocs"' in captured["body"]
    assert captured["auth"] == "secret"


def test_threatfox_reports_no_json_as_an_error():
    """A 'no_json' answer must not look like a healthy empty feed."""
    fox = ThreatFox(
        "key",
        client=client(lambda request: httpx.Response(200, json={"query_status": "no_json", "data": ""})),
        limiter=fast(),
    )
    with pytest.raises(RuntimeError, match="invalid data"):
        fox.fetch()


def test_feodo_parses_blocklist():
    payload = [
        {"ip_address": "5.6.7.8", "port": 443, "malware": "Dridex", "first_seen": "2026-01-01"},
        {"ip_address": "10.0.0.5", "port": 443, "malware": "Skipped"},
    ]
    feodo = FeodoTracker(
        "key", client=client(lambda request: httpx.Response(200, json=payload)), limiter=fast()
    )
    indicators = feodo.fetch()
    assert len(indicators) == 1
    assert indicators[0].value == "5.6.7.8"
    assert indicators[0].confidence == 90
    assert indicators[0].context == "Dridex"


def _raise_connect(request):
    raise httpx.ConnectError("no route")


@pytest.mark.parametrize(
    ("handler", "reason"),
    [
        (_raise_connect, "transport error"),
        (lambda request: httpx.Response(403), "authentication failed"),
        (lambda request: httpx.Response(410), "HTTP 410"),
        (lambda request: httpx.Response(200, text="<html>"), "invalid data"),
        (lambda request: httpx.Response(200, json={"not": "a list"}), "invalid data"),
    ],
)
def test_feodo_errors_are_distinguished_without_the_key(handler, reason):
    feodo = FeodoTracker("secret-feed-key", client=client(handler), limiter=fast())
    with pytest.raises(RuntimeError, match=reason) as exc:
        feodo.fetch()
    assert "secret-feed-key" not in str(exc.value)


@pytest.mark.parametrize(
    ("handler", "reason"),
    [
        (_raise_connect, "transport error"),
        (lambda request: httpx.Response(403), "authentication failed"),
        (lambda request: httpx.Response(200, json={"query_status": "illegal_auth_key"}),
         "authentication failed"),
        (lambda request: httpx.Response(200, text="<html>"), "invalid data"),
    ],
)
def test_threatfox_errors_are_distinguished_without_the_key(handler, reason):
    fox = ThreatFox("secret-feed-key", client=client(handler), limiter=fast())
    with pytest.raises(RuntimeError, match=reason) as exc:
        fox.fetch()
    assert "secret-feed-key" not in str(exc.value)


@pytest.mark.parametrize(
    ("handler", "reason"),
    [
        (_raise_connect, "transport error"),
        (lambda request: httpx.Response(401), "authentication failed"),
        (lambda request: httpx.Response(200, text="<html>"), "invalid data"),
        (lambda request: httpx.Response(200, json={"results": "not a list"}), "invalid data"),
    ],
)
def test_otx_feed_errors_are_distinguished_without_the_key(handler, reason):
    otx = AlienVaultOTX("otx-secret-key", client=client(handler), limiter=fast())
    with pytest.raises(RuntimeError, match=reason) as exc:
        otx.fetch()
    assert "otx-secret-key" not in str(exc.value)


# --------------------------------------------------------------------------
# Orchestrator
# --------------------------------------------------------------------------


class FakeProvider:
    def __init__(self, name: str, items: list[Indicator], *, boom: bool = False) -> None:
        self.name = name
        self.items = items
        self.boom = boom
        self.configured = True

    def fetch(self, **kwargs):
        if self.boom:
            raise RuntimeError("provider exploded")
        return list(self.items)


def test_file_cache_changes_only_for_file_intelligence(conn, monkeypatch):
    from hth.core import scanstate

    provider = FakeProvider("threatfox", [Indicator("domain", "test.example", "threatfox")])
    monkeypatch.setattr(update, "_providers", lambda settings: [provider])
    initial = scanstate.generation(conn)

    def refresh():
        update.update_all(conn, settings={})
        return scanstate.generation(conn) - initial

    assert refresh() == refresh() == 0
    provider.items = [Indicator("sha256", SHA, "threatfox", confidence=50)]
    assert refresh() == refresh() == 1
    provider.items = [Indicator("sha256", SHA, "threatfox", confidence=80)]
    assert refresh() == 2
    conn.execute("UPDATE indicators SET expires_at='2000' WHERE type='sha256'")
    assert refresh() == 3  # revival
    provider.items = []
    conn.execute("UPDATE indicators SET expires_at='2000' WHERE type='sha256'")
    assert refresh() == 4  # removal


def test_update_all_records_status_and_stores(conn, monkeypatch):
    providers = [
        FakeProvider("otx", [Indicator(type="sha256", value=SHA, source="otx", confidence=80)]),
        FakeProvider("threatfox", [Indicator(type="domain", value="evil.example", source="threatfox")]),
        FakeProvider("feodo", [], boom=True),
    ]
    monkeypatch.setattr(update, "_providers", lambda settings: providers)

    summary = update.update_all(conn, settings={"indicator_max_age_days": 30})

    assert [result.status for result in summary.results] == ["ok", "ok", "error"]
    assert summary.results[0].count == 1
    assert counts(conn) == {"sha256": 1, "domain": 1}

    statuses = {
        row["name"]: row["status"] for row in conn.execute("SELECT name, status FROM sources")
    }
    assert statuses == {"otx": "ok", "threatfox": "ok", "feodo": "error"}


def test_update_all_marks_missing_keys(conn, monkeypatch):
    class Unconfigured:
        name = "otx"
        configured = False

    monkeypatch.setattr(update, "_providers", lambda settings: [Unconfigured()])
    summary = update.update_all(conn, settings={})
    assert summary.results[0].status == "not_configured"
    row = conn.execute("SELECT status FROM sources WHERE name = 'otx'").fetchone()
    assert row["status"] == "not_configured"


def test_update_all_does_not_wipe_cache_on_failure(conn, monkeypatch):
    providers = [FakeProvider("otx", [Indicator(type="sha256", value=SHA, source="otx")])]
    monkeypatch.setattr(update, "_providers", lambda settings: providers)
    update.update_all(conn, settings={})

    failing = [FakeProvider("otx", [], boom=True)]
    monkeypatch.setattr(update, "_providers", lambda settings: failing)
    update.update_all(conn, settings={})

    assert counts(conn) == {"sha256": 1}, "a failed refresh must not remove cached indicators"


def test_update_all_stores_a_categorised_feed_error_and_continues(conn, monkeypatch):
    from hth.intel.openphish import OpenPhish

    failing = OpenPhish(
        client=client(lambda request: httpx.Response(403)),
        limiter=fast(),
    )
    ok = FakeProvider("threatfox", [Indicator("domain", "kept.example", "threatfox")])
    monkeypatch.setattr(update, "_providers", lambda settings: [failing, ok])

    summary = update.update_all(conn, settings={"indicator_max_age_days": 30})
    assert [result.status for result in summary.results] == ["error", "ok"]
    assert "authentication failed" in (summary.results[0].error or "")
    row = conn.execute(
        "SELECT status, last_error FROM sources WHERE name = 'openphish'"
    ).fetchone()
    assert row["status"] == "error"
    assert "authentication failed" in row["last_error"]
    assert counts(conn) == {"domain": 1}


@pytest.mark.parametrize("value,expected", [(100, 100), (0, 0), (None, 50), ("bogus", 50), (250, 100)])
def test_threatfox_confidence_is_clamped(value, expected):
    from hth.intel.threatfox import _confidence

    assert _confidence(value) == expected
