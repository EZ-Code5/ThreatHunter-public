"""A current decision and the observations behind it have different lifetimes."""

import json
from datetime import UTC, datetime

from hth.collectors import threatscan
from hth.core import findings, maintenance
from hth.core.models import RawFinding
from hth.web import routes


def new_run(conn, expected=1):
    return conn.execute(
        "INSERT INTO scan_runs(kind, started_at, finished_at, state, expected_findings)"
        " VALUES('quick', '2025-01-01', '2025-01-02', 'done', ?)", (expected,)
    ).lastrowid


def details(conn, monkeypatch, rid):
    conn.commit()
    monkeypatch.setattr(routes, "_render", lambda *a, **kw: kw)
    return routes.scan_run_page(None, rid)


def test_recurrence_preserves_independent_evidence(conn, monkeypatch):
    a, b = new_run(conn), new_run(conn)
    for rid, level in [(a, "medium"), (b, "low")]:
        finding = RawFinding(
            "threatscan", f"Observation {rid}", severity=level, dedupe_key="same",
            evidence={"number": rid}, scan_ref=rid,
        )
        findings.ingest(conn, [finding])
    assert [tuple(r) for r in conn.execute("SELECT occurrences, severity FROM findings")] == [(2, "medium")]
    for rid, level in [(a, "medium"), (b, "low")]:
        page = details(conn, monkeypatch, rid)
        assert page["complete"]
        row, = page["findings"]
        assert row["severity"] == level and row["title"] == f"Observation {rid}"
        assert json.loads(row["evidence"]) == {"number": rid}


def test_file_totals_survive_cache_replacement_and_page_limit(conn, monkeypatch):
    rid = new_run(conn, 0)
    rows = [(f"file{i}", 5, 3.0, None, 1) for i in range(30)]
    threatscan.store_scan_cache(conn, rows, scan_id=rid)
    threatscan.store_scan_cache(conn, [("file0", 5, 3.0, None, 0)])
    conn.execute("DELETE FROM scan_cache")
    page = details(conn, monkeypatch, rid)
    assert page["complete"] and page["hit_count"] == 30
    assert len(page["hits"]) == 25


def test_pruning_drops_snapshots_without_removing_open_findings(conn):
    rid = new_run(conn)
    findings.ingest(conn, [RawFinding("threatscan", "Keep me", scan_ref=rid)])
    threatscan.store_scan_cache(conn, [("file", 5, 3.0, None, 1)], scan_id=rid)
    maintenance.prune(conn, {}, now=datetime(2026, 1, 1, tzinfo=UTC))
    assert conn.execute("SELECT count(*) FROM scan_observations").fetchone()[0] == 0
    assert conn.execute("SELECT count(*) FROM scan_file_hits").fetchone()[0] == 0
    assert conn.execute("SELECT count(*) FROM findings").fetchone()[0] == 1


def test_old_or_unfinished_snapshot_is_not_a_clean_report(conn, monkeypatch):
    for expected in (None, 1):
        page = details(conn, monkeypatch, new_run(conn, expected))
        assert not page["complete"]
