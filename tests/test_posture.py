"""Deterministic dashboard posture facts."""

from __future__ import annotations

from datetime import UTC, datetime

from hth.core.findings import ingest
from hth.core.models import RawFinding
from hth.core.posture import facts


def test_empty_database_returns_zeroes(conn):
    result = facts(conn)
    assert result["findings"]["open"] == 0
    assert result["findings"]["top_groups"] == []
    assert result["incidents"]["count"] == 0
    assert result["domains"] == {"total": 0, "new_24h": 0}
    assert result["software"]["updates"] == 0


def test_review_totals_and_recent_categories_agree(conn):
    from hth.core import assistant, digest, findings

    keys = ["new", "again", "back", "acknowledged", "resolved"]
    ingest(conn, [
        RawFinding(module="test", title=key, dedupe_key=key, severity="medium", evidence={})
        for key in keys
    ])
    conn.execute("UPDATE findings SET first_seen='2000' WHERE title IN ('again','back')")
    conn.execute("UPDATE findings SET reopened_at=last_seen WHERE title='back'")
    conn.execute("UPDATE findings SET status=title WHERE title IN ('acknowledged','resolved')")
    posture = facts(conn)
    brief = assistant._brief_facts(conn)
    assert posture["findings"]["open"] == brief["open_findings"] == 4
    assert posture["findings"]["awaiting_review"] == brief["awaiting_review"] == 3
    assert posture["findings"]["acknowledged"] == brief["acknowledged"] == 1
    assert len(findings.list_findings(conn, status="open")) == 4
    assert [r["title"] for r in findings.list_findings(conn, status="new_24h")] == ["new"]
    recent = digest.build(conn)["findings"]
    assert recent == posture["changes_24h"]["findings"]
    assert recent["total"] == brief["new_total_24h"] == 1
    assert recent["repeated"] == brief["repeated_24h"] == 1
    assert recent["reopened"] == brief["reopened_24h"] == 1
    conn.execute("UPDATE findings SET first_seen='2000',last_seen='2000' WHERE title='new'")
    assert facts(conn)["changes_24h"]["findings"]["total"] == 0


def test_facts_include_findings_security_domains_and_software(conn):
    ingest(
        conn,
        [
            RawFinding(
                module="test",
                title="High risk",
                dedupe_key="posture-high",
                severity="high",
                escalate=True,
                evidence={},
            )
        ],
    )
    conn.execute(
        "INSERT INTO security_state (check_name, area, status, detail, first_seen, last_seen)"
        " VALUES ('llmnr_disabled', 'security_baseline', 'fail', '{}', 'now', 'now')"
    )
    conn.execute(
        "INSERT INTO dns_history (name, resolved_ip, first_seen, last_seen)"
        " VALUES ('posture.example', '203.0.113.9', ?, 'now')",
        (datetime.now(UTC).isoformat(timespec="seconds"),),
    )
    conn.execute(
        "INSERT INTO software (package_id, name, installed, available, source,"
        " first_seen, last_seen) VALUES ('Test.App', 'Test App', '1.0', '1.1',"
        " 'winget', 'now', 'now')"
    )
    result = facts(conn)
    assert result["findings"]["open"] == 1
    assert result["findings"]["by_severity"]["high"] == 1
    assert result["findings"]["newest"][0]["title"] == "High risk"
    assert result["security"]["failing"][0]["check"] == "llmnr_disabled"
    assert result["domains"]["total"] == 1
    assert result["domains"]["new_24h"] == 1
    assert result["software"]["updates"] == 1
