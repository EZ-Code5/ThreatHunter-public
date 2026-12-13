"""Offline IP geolocation: range import, lookup, staleness and home location."""

from __future__ import annotations

import gzip
import json
from datetime import UTC, datetime, timedelta

import httpx
from hth.config import get_meta, set_meta
from hth.intel import geoip

SAMPLE = (
    "1.0.0.0,1.0.0.255,AU\n"
    "8.8.8.0,8.8.8.255,US\n"
    "2001:4860::,2001:4860:ffff:ffff:ffff:ffff:ffff:ffff,US\n"
    "0.0.0.0,0.255.255.255,ZZ\n"
)


def gz(text: str) -> bytes:
    return gzip.compress(text.encode("utf-8"))


def install(conn, text: str = SAMPLE) -> int:
    return geoip.import_csv(
        conn,
        gz(text),
        database="2026-12",
        source="test",
        now="2026-12-12T00:00:00+00:00",
    )


def test_the_database_round_trips(conn):
    ranges = install(conn)
    assert ranges == 3, "ZZ is skipped"
    status = geoip.load_status(conn)
    assert status.installed is True
    assert status.database == "2026-12"
    assert status.ranges == 3


def test_ipv4_lookup(conn):
    install(conn)
    australia = geoip.lookup(conn, "1.0.0.5")
    assert australia is not None
    assert australia.country == "AU"
    assert australia.country_name == "Australia"

    usa = geoip.lookup(conn, "8.8.8.8")
    assert usa is not None and usa.country == "US"


def test_ipv6_lookup(conn):
    install(conn)
    point = geoip.lookup(conn, "2001:4860::8888")
    assert point is not None and point.country == "US"


def test_a_gap_and_a_private_address_are_unknown(conn):
    install(conn)
    assert geoip.lookup(conn, "9.9.9.9") is None
    assert geoip.lookup(conn, "192.168.1.10") is None
    assert geoip.lookup(conn, "not-an-ip") is None


def test_a_reimport_replaces_the_ranges(conn):
    install(conn)
    install(conn, "2.2.2.0,2.2.2.255,DE\n")
    assert conn.execute("SELECT COUNT(*) FROM geoip_ranges").fetchone()[0] == 1
    assert geoip.lookup(conn, "1.0.0.5") is None
    assert geoip.lookup(conn, "2.2.2.2").country == "DE"


def test_status_is_stale_after_the_refresh_window(conn):
    install(conn)
    status = geoip.load_status(conn)
    assert geoip.is_stale(status) is False
    old = (datetime.now(UTC) - timedelta(days=90)).isoformat()
    data = json.loads(get_meta(conn, geoip.META_KEY))
    data["updated"] = old
    set_meta(conn, geoip.META_KEY, json.dumps(data))
    assert geoip.is_stale(geoip.load_status(conn)) is True


def test_candidate_urls_include_this_month(conn):
    now = datetime.now(UTC).date()
    urls = geoip.candidate_urls()
    assert urls[0].endswith(f"{now.year}-{now.month:02d}.csv.gz")
    assert len(urls) == 4


def test_update_downloads_and_installs(conn):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=gz(SAMPLE))

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        status, error = geoip.update(conn, client=client, force=True)
    assert error is None
    assert status.installed is True
    assert geoip.lookup(conn, "8.8.8.8").country == "US"


def test_update_reports_a_failed_download(conn):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        status, error = geoip.update(conn, client=client, force=True)
    assert error and "download" in error
    assert status.installed is False


def test_home_location_is_fetched_once_and_cached(conn):
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(
            200,
            json={
                "ip": "203.0.113.9",
                "city": "Vancouver",
                "region": "British Columbia",
                "country": "CA",
                "loc": "49.2827,-123.1207",
            },
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        first = geoip.home_location(conn, client=client)
        second = geoip.home_location(conn, client=client)
    assert first is not None and first["city"] == "Vancouver"
    assert second == first
    assert len(calls) == 1, "a fresh cached answer must not call the network again"
    assert geoip.home_point(conn) == (49.283, -123.121)


def test_home_location_disabled_still_reads_the_cache(conn):
    set_meta(
        conn,
        geoip.HOME_META,
        json.dumps({"lat": 1.0, "lon": 2.0, "at": datetime.now(UTC).isoformat()}),
    )
    assert geoip.home_location(conn, enabled=False) is None
    assert geoip.home_point(conn, enabled=False) is None
    assert geoip.cached_home(conn)["lat"] == 1.0


def test_home_location_failure_returns_the_stale_cache(conn):
    old = (datetime.now(UTC) - timedelta(days=90)).isoformat()
    set_meta(conn, geoip.HOME_META, json.dumps({"lat": 1.0, "lon": 2.0, "at": old}))

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        home = geoip.home_location(conn, client=client)
    assert home is not None and home["lat"] == 1.0
