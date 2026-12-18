"""Feed freshness: humanised ages and where they surface in the UI."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from hth.app import create_app
from hth.core.humanize import age, hours_since

TOKEN = "freshness-token-0123456789abcdef0123"
PORT = 8765


@pytest.fixture()
def authed():
    app = create_app(port=PORT, token=TOKEN)
    with TestClient(app, base_url=f"http://127.0.0.1:{PORT}", follow_redirects=False) as client:
        assert client.get(f"/auth?t={TOKEN}").status_code == 303
        yield client


@pytest.fixture(autouse=True)
def clean_intel():
    """These tests assert exact stored totals, so start with an empty store."""
    from hth import db

    db.init_db()
    with db.session() as conn:
        conn.execute("DELETE FROM indicators")
        conn.execute("DELETE FROM sources")
    yield


def iso(**offset) -> str:
    return (datetime.now(UTC) - timedelta(**offset)).isoformat(timespec="seconds")


def test_mixed_health_cannot_be_hidden_by_the_newest_success(authed):
    from hth import db
    from hth.core.feedhealth import summary

    with db.session() as conn:
        conn.executemany(
            "INSERT INTO sources (name, kind, status, last_ok) VALUES (?, 'feed', ?, ?)",
            [
                ("recent", "ok", iso(minutes=3)), ("offline", "error", iso(hours=1)),
                ("old", "ok", iso(days=8)), ("disabled", "not_configured", None),
            ],
        )
        health = summary(conn)
        assert health["stale"] and (health["current"], health["enabled"]) == (1, 3)
        assert health["problems"] == {"offline": "failed", "old": "stale"}
    for page in ("/", "/threat-scan"):
        body = authed.get(page).text
        assert "1/3" in body and "offline failed" in body and "old stale" in body


def test_age_formatting():
    assert age(None) == "never"
    assert age("") == "never"
    assert age("not-a-date") == "unknown"
    assert age(iso(seconds=5)) == "just now"
    assert age(iso(minutes=1)) == "1 minute ago"
    assert age(iso(minutes=45)) == "45 minutes ago"
    assert age(iso(hours=3)) == "3 hours ago"
    assert age(iso(hours=1)) == "1 hour ago"
    assert age(iso(days=2)) == "2 days ago"


def test_future_timestamps_are_clamped():
    future = (datetime.now(UTC) + timedelta(hours=1)).isoformat(timespec="seconds")
    assert age(future) == "just now"


def test_hours_since():
    assert hours_since(None) is None
    assert hours_since("nonsense") is None
    value = hours_since(iso(hours=6))
    assert value is not None and 5.9 < value < 6.1


def test_threat_scan_page_explains_feed_cadence(authed):
    body = authed.get("/threat-scan").text
    assert "feeds refresh only when you press" in body.lower()
    assert "every 6 hours" in body
    assert "last successful update" in body or "update feeds" in body.lower()


def test_dashboard_shows_threat_intel_freshness(authed):
    body = authed.get("/").text
    assert "Threat intel" in body
    assert "stored" in body
    assert "matchable" in body
    assert "updated" in body


def test_intel_table_separates_stored_totals_from_the_last_run(authed):
    """OTX is incremental: 'from last run' must not be shown as the total."""
    from hth import db

    with db.session() as conn:
        conn.executemany(
            "INSERT INTO indicators (type, value, source, context, confidence, last_seen)"
            " VALUES ('domain', ?, 'otx', 'test', 50, '2026-12-12T00:00:00+00:00')",
            [(f"a{index}.example",) for index in range(5)],
        )
        conn.executemany(
            "INSERT INTO indicators (type, value, source, context, confidence, last_seen)"
            " VALUES ('domain', ?, 'threatfox', 'test', 50, '2026-12-12T00:00:00+00:00')",
            [(f"b{index}.example",) for index in range(2)],
        )
        for name, delta in (("otx", 1), ("threatfox", 2), ("feodo", 0)):
            conn.execute(
                "INSERT INTO sources (name, kind, status, item_count, last_ok, updated_at)"
                " VALUES (?, 'test', 'ok', ?, '2026-12-12T00:00:00+00:00',"
                " '2026-12-12T00:00:00+00:00')"
                " ON CONFLICT(name) DO UPDATE SET item_count = excluded.item_count,"
                " status = 'ok', last_ok = excluded.last_ok",
                (name, delta),
            )

    body = authed.get("/threat-scan").text
    assert "Stored" in body
    assert "From last run" in body
    # Stored totals: 5 for OTX, 2 for ThreatFox, 7 overall.
    assert ">5<" in body
    assert ">7<" in body
    # The per-run deltas are shown too, in a quieter column.
    assert ">1<" in body

    # Leave the shared test database as we found it for later tests.
    with db.session() as conn:
        conn.execute("DELETE FROM indicators")
        conn.execute("DELETE FROM sources")


def test_stale_intel_raises_a_banner_on_the_scan_page(authed):
    """With no successful feed update the page must say so, not stay silent."""
    body = authed.get("/threat-scan").text
    assert "Threat-intel data is" in body
    assert "Update feeds" in body
