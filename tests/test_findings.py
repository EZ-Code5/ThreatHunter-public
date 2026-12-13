"""Findings engine: dedupe, severity capping and triage state."""

from __future__ import annotations

import pytest
from hth.core.findings import (
    clamp_severity,
    ingest,
    list_findings,
    make_dedupe_key,
    resolve_clean_check,
    set_status,
    severity_counts,
)
from hth.core.models import RawFinding, max_severity, severity_rank


def finding(**kwargs) -> RawFinding:
    defaults = dict(
        module="test",
        title="Something happened",
        description="because",
        severity="low",
        dedupe_key=make_dedupe_key("test", "entity", "reason"),
        evidence={"k": "v"},
    )
    defaults.update(kwargs)
    return RawFinding(**defaults)


def test_high_is_capped_unless_escalated():
    assert clamp_severity("high") == "medium"
    assert clamp_severity("high", allow_high=True) == "high"
    assert clamp_severity("low") == "low"


def test_ingest_dedupes_and_counts_occurrences(conn):
    ingest(conn, [finding()])
    ingest(conn, [finding()])
    ingest(conn, [finding()])
    rows = list(conn.execute("SELECT occurrences, severity FROM findings"))
    assert len(rows) == 1
    assert rows[0]["occurrences"] == 3


def test_repeat_observation_keeps_user_triage_status(conn):
    ingest(conn, [finding()])
    finding_id = conn.execute("SELECT id FROM findings").fetchone()["id"]
    set_status(conn, finding_id, "false_positive")
    ingest(conn, [finding()])
    row = conn.execute("SELECT status, occurrences FROM findings").fetchone()
    assert row["status"] == "false_positive"
    assert row["occurrences"] == 2


def test_severity_never_downgrades_for_the_same_problem(conn):
    ingest(conn, [finding(severity="medium")])
    ingest(conn, [finding(severity="low")])
    assert conn.execute("SELECT severity FROM findings").fetchone()["severity"] == "medium"


def test_deliberate_downgrade_is_honoured(conn):
    """A collector that reclassifies noise must be able to lower the stored severity."""
    ingest(conn, [finding(severity="medium")])
    ingest(conn, [finding(severity="info", allow_downgrade=True)])
    assert conn.execute("SELECT severity FROM findings").fetchone()["severity"] == "info"


def test_escalated_finding_stores_as_high(conn):
    ingest(conn, [finding(severity="high", escalate=True)])
    assert conn.execute("SELECT severity FROM findings").fetchone()["severity"] == "high"


def test_severity_counts_ignore_closed_findings(conn):
    ingest(conn, [finding(dedupe_key="a", severity="low"), finding(dedupe_key="b", severity="high", escalate=True)])
    counts = severity_counts(conn)
    assert counts["low"] == 1
    assert counts["high"] == 1

    row = conn.execute("SELECT id FROM findings WHERE severity = 'high'").fetchone()
    set_status(conn, row["id"], "resolved")
    assert severity_counts(conn)["high"] == 0


def test_invalid_status_is_rejected(conn):
    ingest(conn, [finding()])
    finding_id = conn.execute("SELECT id FROM findings").fetchone()["id"]
    with pytest.raises(ValueError):
        set_status(conn, finding_id, "deleted")


def test_list_findings_filters(conn):
    ingest(conn, [finding(dedupe_key="a", module="defender"), finding(dedupe_key="b", module="persistence")])
    assert len(list_findings(conn, module="defender")) == 1
    assert len(list_findings(conn)) == 2


def test_list_findings_days_window(conn):
    ingest(
        conn,
        [
            finding(dedupe_key="recent", module="defender"),
            finding(dedupe_key="old", module="persistence"),
        ],
    )
    conn.execute(
        "UPDATE findings SET last_seen = '2020-01-01T00:00:00+00:00'"
        " WHERE dedupe_key = 'old'"
    )
    rows = list_findings(conn, days=7)
    assert [row["dedupe_key"] for row in rows] == ["recent"]
    with pytest.raises(ValueError, match="between 1 and 365"):
        list_findings(conn, days=999)


def test_auto_resolved_state_reopens_on_recurrence(conn):
    state = finding(
        dedupe_key=make_dedupe_key("security_baseline", "llmnr_disabled", "state"),
        module="security_baseline",
        entity_ref="llmnr_disabled",
        guidance_key="llmnr_disabled",
    )
    ingest(conn, [state])
    assert resolve_clean_check(conn, "security_baseline", "llmnr_disabled") == 1
    row = conn.execute("SELECT status, auto_resolved FROM findings WHERE dedupe_key = ?", (state.dedupe_key,)).fetchone()
    assert (row["status"], row["auto_resolved"]) == ("resolved", 1)
    ingest(conn, [state])
    row = conn.execute("SELECT status, auto_resolved FROM findings WHERE dedupe_key = ?", (state.dedupe_key,)).fetchone()
    assert (row["status"], row["auto_resolved"]) == ("new", 0)


def test_auto_resolve_leaves_user_decisions_and_drift_alone(conn):
    state = finding(
        dedupe_key="state-key",
        module="security_baseline",
        entity_ref="llmnr_disabled",
    )
    drift = finding(
        dedupe_key="drift-key",
        module="security_baseline",
        entity_ref="llmnr_disabled",
    )
    ingest(conn, [state, drift])
    state_id = conn.execute("SELECT id FROM findings WHERE dedupe_key = 'state-key'").fetchone()[0]
    set_status(conn, state_id, "false_positive")
    assert resolve_clean_check(conn, "security_baseline", "llmnr_disabled") == 0
    rows = {
        row["dedupe_key"]: row["status"]
        for row in conn.execute("SELECT dedupe_key, status FROM findings")
    }
    assert rows == {"state-key": "false_positive", "drift-key": "new"}


def test_severity_helpers():
    assert severity_rank("high") > severity_rank("info")
    assert max_severity("low", "high", "info") == "high"
    assert max_severity() == "info"
