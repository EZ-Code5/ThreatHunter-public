"""Timeline joins existing tables without new collection."""

from __future__ import annotations

from hth.core import timeline


def test_timeline_is_newest_first_and_joins_sources(conn):
    conn.execute(
        "INSERT INTO findings (dedupe_key, module, severity, title, status, first_seen, last_seen)"
        " VALUES ('t:1', 'test', 'medium', 'A finding', 'new',"
        " '2026-12-10T00:00:00+00:00', '2026-12-10T00:00:00+00:00')"
    )
    conn.execute(
        "INSERT INTO actions (ts, kind, target, detail, undo)"
        " VALUES ('2026-12-12T00:00:00+00:00', 'disable_run_key', 'HKCU\\Run\\x', '{}', '{}')"
    )
    conn.execute(
        "INSERT INTO scan_runs (kind, state, started_at, finished_at, files_seen)"
        " VALUES ('threatscan-quick', 'done', '2026-12-11T00:00:00+00:00',"
        " '2026-12-11T00:00:10+00:00', 42)"
    )
    conn.execute(
        "INSERT INTO cis_history (checked_at, score, grade, passed, failed, unknown,"
        " not_applicable, total) VALUES ('2026-12-09T00:00:00+00:00', 64, 'D', 30, 17, 0, 0, 47)"
    )
    rows = timeline.events(conn, days=None, limit=10)
    assert [row["kind"] for row in rows] == ["action", "scan", "finding", "cis"]
    assert rows[0]["ts"] == "2026-12-12T00:00:00+00:00"


def test_timeline_window_excludes_old_events(conn):
    conn.execute(
        "INSERT INTO actions (ts, kind, target, detail, undo)"
        " VALUES ('2020-01-01T00:00:00+00:00', 'old', 'x', '{}', '{}')"
    )
    assert timeline.events(conn, days=7, limit=10) == []


def test_timeline_includes_jobs_and_watchlist_hits(conn):
    conn.execute(
        "INSERT INTO jobs (kind, state, created_at, finished_at, message)"
        " VALUES ('refresh', 'done', '2026-12-12T00:00:00+00:00',"
        " '2026-12-12T00:05:00+00:00', 'refresh: 1 finding')"
    )
    conn.execute(
        "INSERT INTO watchlist (kind, value, note, created_at, last_matched, match_count)"
        " VALUES ('domain', 'watch.example', 'note', '2026-12-12T00:00:00+00:00',"
        " '2026-12-12T00:06:00+00:00', 2)"
    )
    rows = timeline.events(conn, days=None, limit=10)
    assert [row["kind"] for row in rows] == ["watchlist", "job"]
    assert "Watchlist hit" in rows[0]["title"]
    assert rows[0]["tone"] == "medium"
