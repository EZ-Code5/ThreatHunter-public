"""Outlook inbox-rule audit (COM mocked)."""

from __future__ import annotations

from hth import config
from hth.collectors import outlook_rules
from hth.collectors.common import state_finding
from hth.core.findings import ingest
from hth.core.models import CollectorContext


def ctx_for(conn) -> CollectorContext:
    return CollectorContext(conn=conn, paths=config.PATHS, settings={})


def test_forward_rule_is_medium(monkeypatch, conn):
    monkeypatch.setattr(outlook_rules, "profile_present", lambda: True)
    monkeypatch.setattr(
        outlook_rules,
        "_read_rules",
        lambda ctx: [
            {"name": "Forward invoices", "enabled": True, "actions": [4], "conditions": [1]}
        ],
    )
    result = outlook_rules.run(ctx_for(conn))
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.severity == "medium"
    assert finding.evidence["rules"][0]["actions"] == ["forward"]


def test_no_profile_is_unavailable(monkeypatch, conn):
    monkeypatch.setattr(outlook_rules, "profile_present", lambda: False)
    result = outlook_rules.run(ctx_for(conn))
    assert result.findings == []
    row = conn.execute(
        "SELECT status FROM security_state WHERE check_name = 'outlook_rules'"
    ).fetchone()
    assert row["status"] == "unavailable"


def test_clean_rules_auto_resolve(monkeypatch, conn):
    monkeypatch.setattr(outlook_rules, "profile_present", lambda: True)
    monkeypatch.setattr(
        outlook_rules,
        "_read_rules",
        lambda ctx: [{"name": "Newsletter", "enabled": True, "actions": [1], "conditions": [1]}],
    )
    ingest(
        conn,
        [
            state_finding(
                "outlook_rules",
                "outlook",
                "Outlook has 1 rule(s) that delete, forward or run a script",
                "d",
                "medium",
                {"count": 1},
            )
        ],
    )
    result = outlook_rules.run(ctx_for(conn))
    assert result.findings == []
    row = conn.execute(
        "SELECT status, auto_resolved FROM findings WHERE entity_ref = 'outlook_rules'"
    ).fetchone()
    assert (row["status"], row["auto_resolved"]) == ("resolved", 1)
