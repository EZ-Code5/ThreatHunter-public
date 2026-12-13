"""Defender preference parsing, especially empty exclusion placeholders."""

from __future__ import annotations

from hth import config
from hth.collectors import defender
from hth.collectors.common import state_finding
from hth.core.findings import ingest, make_dedupe_key
from hth.core.models import CollectorContext


def ctx_for(conn) -> CollectorContext:
    return CollectorContext(conn=conn, paths=config.PATHS, settings={})


def test_none_placeholders_are_not_exclusions():
    prefs = {
        "ExclusionPath": ["None"],
        "ExclusionExtension": ["None"],
        "ExclusionProcess": ["None"],
        "ExclusionIpAddress": ["None"],
    }
    exclusions, readable = defender._parse_exclusions(prefs)
    assert exclusions == {}
    assert readable is True


def test_administrator_placeholder_is_unreadable():
    prefs = {
        "ExclusionPath": ["N/A: Must be an administrator to view exclusions"],
        "ExclusionExtension": [],
        "ExclusionProcess": [],
        "ExclusionIpAddress": [],
    }
    exclusions, readable = defender._parse_exclusions(prefs)
    assert exclusions == {}
    assert readable is False


def test_real_exclusions_are_kept():
    prefs = {
        "ExclusionPath": ["C:\\Tools", "None"],
        "ExclusionExtension": [".tmp"],
        "ExclusionProcess": [],
        "ExclusionIpAddress": [],
    }
    exclusions, readable = defender._parse_exclusions(prefs)
    assert readable is True
    assert exclusions == {"ExclusionPath": ["C:\\Tools"], "ExclusionExtension": [".tmp"]}


def test_empty_exclusions_resolve_the_old_finding(conn):
    key = make_dedupe_key("defender", "defender_exclusions", "state")
    conn.execute(
        "INSERT INTO findings (dedupe_key, module, severity, title, entity_ref, status,"
        " first_seen, last_seen) VALUES (?, 'defender', 'medium',"
        " 'Defender has 4 exclusion(s) configured', 'defender_exclusions', 'new', 'now', 'now')",
        (key,),
    )
    findings = []
    defender._evaluate_preferences(
        ctx_for(conn),
        {
            "ExclusionPath": ["None"],
            "ExclusionExtension": ["None"],
            "ExclusionProcess": ["None"],
            "ExclusionIpAddress": ["None"],
        },
        findings,
    )
    assert findings == []
    row = conn.execute("SELECT status FROM findings WHERE dedupe_key = ?", (key,)).fetchone()
    assert row["status"] == "resolved"
    state = conn.execute(
        "SELECT status, detail FROM security_state WHERE check_name = 'defender_exclusions'"
    ).fetchone()
    assert state["status"] == "ok"
    assert '"count": 0' in state["detail"]


def test_healthy_flag_auto_resolves(conn):
    ingest(
        conn,
        [
            state_finding(
                "defender_realtime",
                "defender",
                "Real-time protection is disabled",
                "description",
                "high",
                {"value": False},
                escalate=True,
            )
        ],
    )
    findings = []
    defender._check_flag(
        ctx_for(conn),
        findings,
        check="defender_realtime",
        title="Real-time protection is disabled",
        value=True,
        description="description",
        severity="high",
        escalate=True,
    )
    assert findings == []
    row = conn.execute(
        "SELECT status, auto_resolved FROM findings WHERE entity_ref = 'defender_realtime'"
    ).fetchone()
    assert (row["status"], row["auto_resolved"]) == ("resolved", 1)


def test_real_exclusion_still_raises(conn):
    findings = []
    defender._evaluate_preferences(
        ctx_for(conn),
        {
            "ExclusionPath": ["C:\\Tools"],
            "ExclusionExtension": [],
            "ExclusionProcess": [],
            "ExclusionIpAddress": [],
        },
        findings,
    )
    assert any("1 exclusion" in finding.title for finding in findings)
    assert findings[0].severity == "medium"


def test_unavailable_to_ok_is_not_a_drift(conn):
    conn.execute(
        "INSERT INTO security_state (check_name, area, status, detail, first_seen, last_seen)"
        " VALUES ('defender_exclusions', 'defender', 'unavailable', '{}', 'now', 'now')"
    )
    findings = []
    defender._evaluate_preferences(
        ctx_for(conn),
        {
            "ExclusionPath": ["None"],
            "ExclusionExtension": ["None"],
            "ExclusionProcess": ["None"],
            "ExclusionIpAddress": ["None"],
        },
        findings,
    )
    assert not any("Security setting changed" in finding.title for finding in findings)
