"""Timestamps are shown in Pacific Time (British Columbia), in a readable form.

The tests deliberately derive the expected offset from ``ZoneInfo`` instead of
hardcoding -8: British Columbia is on UTC-7 year-round in the current tz database,
so hardcoded winter/summer offsets would be wrong.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from hth.app import create_app
from hth.core import humanize

TOKEN = "time-display-token-0123456789abcdef0"
PORT = 8765
CLOCK_RE = re.compile(r"\b\d{1,2}:\d{2}(am|pm)\b")


def at(day: int, hour: int, minute: int = 0) -> str:
    """An ISO timestamp for a given wall-clock time in British Columbia."""
    return datetime(2026, 12, day, hour, minute, tzinfo=humanize.PACIFIC).isoformat()


# --------------------------------------------------------------------------
# Conversion and formatting
# --------------------------------------------------------------------------


def test_the_display_zone_is_british_columbia():
    assert str(humanize.PACIFIC) == "America/Vancouver"


def test_conversion_uses_the_configured_zone():
    moment = humanize.local("2026-12-12T20:34:00+00:00")
    assert moment is not None
    expected = datetime(2026, 12, 12, 20, 34, tzinfo=UTC).astimezone(humanize.PACIFIC)
    assert moment == expected
    assert moment.utcoffset() == expected.utcoffset()


def test_clock_now_renders_the_pacific_clock():
    moment = datetime(2026, 12, 12, 20, 34, tzinfo=UTC)
    expected = moment.astimezone(humanize.PACIFIC).strftime("%I:%M%p").lstrip("0").lower()
    assert humanize.clock_now(now=moment) == expected


def test_clock_style_is_simple_12_hour():
    now = datetime(2026, 12, 12, 18, 0, tzinfo=humanize.PACIFIC)
    assert humanize.when(at(12, 12, 34), now=now) == "12:34pm"
    assert humanize.when(at(12, 12, 5), now=now) == "12:05pm"
    assert humanize.when(at(12, 0, 5), now=now) == "12:05am"
    assert humanize.when(at(12, 11, 0), now=now) == "11:00am"
    assert humanize.when(at(12, 23, 59), now=now) == "11:59pm"


def test_yesterday_and_older_dates():
    now = datetime(2026, 12, 12, 22, 0, tzinfo=humanize.PACIFIC)
    assert humanize.when(at(11, 9, 5), now=now) == "yesterday 9:05am"
    assert humanize.when(at(1, 9, 5), now=now) == "1 Dec, 9:05am"

    last_year = datetime(2025, 12, 1, 9, 5, tzinfo=humanize.PACIFIC).isoformat()
    assert humanize.when(last_year, now=now) == "1 Dec 2025, 9:05am"


def test_invalid_and_empty_values():
    assert humanize.when(None) == ""
    assert humanize.when("") == ""
    assert humanize.when("not a date") == ""


def test_display_only_touches_bare_timestamps():
    iso = "2026-12-12T20:34:00+00:00"
    assert humanize.display(iso) == humanize.when(iso)
    assert humanize.display("2026-12-12T20:34:00Z") == humanize.when(iso.replace("+00:00", "Z"))

    # Everything else must pass through untouched: rule names, JSON, dates, numbers.
    assert humanize.display("DITEKSHEN_INDICATOR_RMM_Connectwise_Screenconnect") == (
        "DITEKSHEN_INDICATOR_RMM_Connectwise_Screenconnect"
    )
    assert humanize.display('{"when": "2026-12-12T20:34:00+00:00"}') == (
        '{"when": "2026-12-12T20:34:00+00:00"}'
    )
    assert humanize.display("2026-12-12") == "2026-12-12"
    assert humanize.display(42) == 42


def test_ages_are_still_relative():
    assert humanize.age(None) == "never"
    assert humanize.age("nonsense") == "unknown"
    assert humanize.hours_since(None) is None


# --------------------------------------------------------------------------
# Pages
# --------------------------------------------------------------------------


@pytest.fixture()
def authed():
    app = create_app(port=PORT, token=TOKEN)
    with TestClient(app, base_url=f"http://127.0.0.1:{PORT}", follow_redirects=False) as client:
        assert client.get(f"/auth?t={TOKEN}").status_code == 303
        yield client


def test_scan_run_page_shows_readable_pacific_times(authed):
    from hth import db

    with db.session() as conn:
        conn.execute(
            "INSERT INTO scan_runs (kind, started_at, finished_at, state, files_seen, files_scanned)"
            " VALUES ('threatscan-quick', '2026-12-12T20:34:00+00:00',"
            " '2026-12-12T20:44:00+00:00', 'done', 10, 10)"
        )
        run_id = conn.execute("SELECT MAX(id) FROM scan_runs").fetchone()[0]

    body = authed.get(f"/threat-scan/runs/{run_id}").text
    header = body.split("</header>")[0]
    assert CLOCK_RE.search(header), "the run header must show a clock time"
    assert "T20:34:00" not in body
    assert "T20:44:00" not in body


def test_findings_page_uses_readable_pacific_times(authed):
    from hth import db
    from hth.core.findings import ingest
    from hth.core.models import RawFinding

    with db.session() as conn:
        ingest(
            conn,
            [
                RawFinding(
                    module="test",
                    title="time display check",
                    dedupe_key="time-display-1",
                    severity="low",
                )
            ],
            now="2026-12-12T20:34:00+00:00",
        )
    body = authed.get("/findings").text
    assert CLOCK_RE.search(body)
    assert "T20:34:00" not in body
