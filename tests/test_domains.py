"""Observed domains, feed matching and the map pairing."""

from __future__ import annotations

import gzip
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from hth import db
from hth.app import create_app
from hth.collectors import domains
from hth.intel import geoip, lookups
from hth.intel.otx import PulseLookup

TOKEN = "domains-token-0123456789abcdef0123"
PORT = 8765

RANGES = "8.8.8.0,8.8.8.255,US\n1.0.0.0,1.0.0.255,AU\n"


@pytest.fixture()
def authed():
    db.init_db()
    with db.session() as conn:
        for table in ("dns_history", "intel_lookups", "map_peers", "indicators"):
            conn.execute(f"DELETE FROM {table}")  # noqa: S608 - fixed list
    app = create_app(port=PORT, token=TOKEN)
    with TestClient(app, base_url=f"http://127.0.0.1:{PORT}", follow_redirects=False) as client:
        response = client.get(f"/auth?t={TOKEN}")
        assert response.status_code == 303
        yield client


def install_ranges(conn) -> None:
    geoip.import_csv(
        conn,
        gzip.compress(RANGES.encode()),
        database="2026-12",
        source="test",
    )


def seed(conn) -> None:
    now = datetime.now(UTC)
    old = now - timedelta(days=20)
    rows = [
        ("new.example.com", "8.8.8.8", now.isoformat(), now.isoformat()),
        ("example.org", "1.0.0.5", now.isoformat(), now.isoformat()),
        ("old.test", "8.8.8.8", old.isoformat(), old.isoformat()),
    ]
    for name, ip, first, last in rows:
        conn.execute(
            "INSERT INTO dns_history (name, resolved_ip, first_seen, last_seen)"
            " VALUES (?, ?, ?, ?)"
            " ON CONFLICT(name, resolved_ip) DO UPDATE SET first_seen = excluded.first_seen,"
            " last_seen = excluded.last_seen",
            (name, ip, first, last),
        )
    conn.execute(
        "INSERT INTO indicators (type, value, source, context, confidence)"
        " VALUES ('domain', 'example.com', 'otx', 'Phishing campaign', 75)"
        " ON CONFLICT(type, value, source, context) DO NOTHING"
    )


def test_observed_groups_names_and_matches_parent_domains(conn):
    seed(conn)
    install_ranges(conn)
    rows = {row["name"]: row for row in domains.observed(conn, days=None)}
    assert set(rows) == {"new.example.com", "example.org", "old.test"}
    child = rows["new.example.com"]
    assert child["ip_count"] == 1
    assert child["ips"][0] == {"ip": "8.8.8.8", "country": "United States of America"}
    assert child["intel"][0]["source"] == "otx"
    assert child["intel"][0]["context"] == "Phishing campaign"


def test_a_domain_without_a_feed_match_is_unknown(conn):
    seed(conn)
    rows = {row["name"]: row for row in domains.observed(conn, days=None)}
    assert rows["example.org"]["intel"] == []


def test_days_filter_hides_old_names(conn):
    seed(conn)
    recent = {row["name"] for row in domains.observed(conn, days=7)}
    assert "old.test" not in recent
    everything = {row["name"] for row in domains.observed(conn, days=0)}
    assert "old.test" in everything


def test_search_filters_by_name(conn):
    seed(conn)
    rows = domains.observed(conn, days=None, query="example")
    assert {row["name"] for row in rows} == {"new.example.com", "example.org"}


def test_otx_cache_is_attached(conn):
    seed(conn)
    lookups.save(
        conn,
        "domain",
        "new.example.com",
        PulseLookup(status="found", count=2, names=["C2 domain"], tags=["c2"]),
    )
    row = {item["name"]: item for item in domains.observed(conn, days=None)}["new.example.com"]
    assert row["otx"]["status"] == "found"
    assert row["otx"]["score"] == 2
    assert row["otx"]["names"] == ["C2 domain"]


def test_domains_for_ips_returns_the_most_recent(conn):
    seed(conn)
    mapping = domains.domains_for_ips(conn, ["8.8.8.8"])
    assert mapping["8.8.8.8"] in {"new.example.com", "old.test"}


def test_stats_counts_new_windows(conn):
    seed(conn)
    stats = domains.stats(conn)
    assert stats["domains"] == 3
    assert stats["new_24h"] == 2
    assert stats["new_7d"] == 2
    assert stats["otx_checked"] == 0


# --------------------------------------------------------------------------
# Web
# --------------------------------------------------------------------------


def test_exact_url_context(conn):
    from hth.intel.indicators import Indicator, upsert_many

    seed(conn)
    upsert_many(conn, [Indicator("url", "https://example.org/A", "openphish"),
                       Indicator("url", "https://example.com/B", "otx")])
    rows = {r["name"]: r for r in domains.observed(conn, days=None)}
    assert rows["example.org"]["url_context"] and not rows["example.org"]["intel"]
    assert not rows["new.example.com"]["url_context"]


def test_domain_menu(authed):
    from pathlib import Path

    playwright = pytest.importorskip("playwright.sync_api")
    with db.session() as conn:
        seed(conn)
    html = authed.get("/domains?days=0").text
    assert "/static/domains.js" in html
    script = Path(__file__).parents[1] / "hth/web/static/domains.js"
    with playwright.sync_playwright() as api:
        browser = api.chromium.launch()
        page = browser.new_page()
        requests = []
        page.route("**/*", lambda route: (requests.append(route.request.url), route.abort()))
        page.set_content(html)
        page.add_script_tag(path=str(script))
        requests.clear()
        menu = page.locator("#domain-lookups")
        page.locator('[data-domain="example.org"]').click(button="right")
        assert menu.is_visible()
        assert menu.locator("[data-talos]").get_attribute("href") == (
            "https://talosintelligence.com/reputation_center/lookup?search=example.org")
        assert menu.locator("[data-vt]").get_attribute("href") == (
            "https://www.virustotal.com/gui/domain/example.org")
        page.keyboard.press("Escape")
        assert not menu.is_visible()
        page.locator('[data-domain="new.example.com"]').press("Enter")
        assert menu.locator("strong").inner_text() == "new.example.com"
        assert requests == []
        browser.close()


def test_domains_page_renders_rows(authed):
    with db.session() as conn:
        seed(conn)
    body = authed.get("/domains?days=0").text
    assert "Observed domains" in body
    assert "new.example.com" in body
    assert "Phishing campaign" in body
    assert 'hx-post="/jobs/otx_domains"' in body


def test_domains_page_empty_state(authed):
    body = authed.get("/domains").text
    assert "No DNS history for this window" in body


def test_map_page_offers_otx_and_shows_a_cached_hit(authed):
    with db.session() as conn:
        conn.execute(
            "INSERT INTO map_peers (remote_ip, remote_port, proto, process, country,"
            " country_name, first_seen, last_seen) VALUES ('8.8.8.8', 443, 'tcp',"
            " 'chrome.exe', 'US', 'United States of America', 'now', 'now')"
        )
        conn.execute(
            "INSERT INTO dns_history (name, resolved_ip, first_seen, last_seen)"
            " VALUES ('cdn.example.com', '8.8.8.8', 'now', 'now')"
        )
        lookups.save(
            conn,
            "ip",
            "8.8.8.8",
            PulseLookup(status="found", count=4, names=["Known C2"]),
        )
    body = authed.get("/map").text
    assert 'hx-post="/jobs/otx_peers"' in body
    assert "cdn.example.com" in body
    assert "4 pulses" in body
    assert "IPs sent to OTX" in body
