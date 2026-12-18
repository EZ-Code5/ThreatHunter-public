"""The dashboard verdict: one level, one sentence, at most three actions."""

from __future__ import annotations

from hth.core import verdict


def clean(**kwargs) -> verdict.Verdict:
    base = dict(
        high=0,
        medium=0,
        waiting=0,
        cis_score=85,
        cis_total=47,
        feeds_total=1000,
        feeds_age_hours=2.0,
        last_audit_days=0,
    )
    base.update(kwargs)
    return verdict.build(**base)


def test_a_healthy_pc_says_so():
    result = clean()
    assert result.level == "ok"
    assert result.headline == "Nothing needs attention"
    assert result.detail == ""
    assert result.actions == ()
    assert result.css == "ok"


def test_a_high_finding_is_an_alert_and_wins_every_other_signal():
    result = clean(high=1, medium=4, cis_score=40, feeds_age_hours=None, last_audit_days=9)
    assert result.level == "alert"
    assert result.headline == "1 high-severity finding needs attention"
    assert result.actions[0]["href"] == "/findings?severity=high&status=new"


def test_action_names_agree_with_the_count():
    assert "2 high-severity findings need attention" in clean(high=2).headline
    assert "1 thing needs attention" in clean(medium=1).headline
    assert "2 things need attention" in clean(medium=1, cis_score=50).headline


def test_medium_findings_outrank_a_low_triage_queue():
    result = clean(medium=2, waiting=9)
    assert "2 medium-severity findings" in result.detail
    assert "waiting for triage" not in result.detail, "do not count the same queue twice"


def test_waiting_findings_are_reported_when_nothing_is_high_or_medium():
    result = clean(waiting=23)
    assert "23 findings waiting for triage" in result.detail
    assert result.actions[0]["href"] == "/findings?status=new"


def test_cis_below_seventy_is_a_warning():
    assert "CIS 61%" in clean(cis_score=61).detail
    result = clean(cis_score=61)
    assert result.level == "warn"
    assert any(action["href"] == "/cis" for action in result.actions)


def test_cis_at_or_above_seventy_is_not_mentioned():
    assert "CIS" not in clean(cis_score=70).detail


def test_a_missing_cis_run_is_a_signal():
    result = clean(cis_total=0, cis_score=0)
    assert "CIS baseline not run" in result.detail


def test_feed_ages_are_described_in_hours_then_days():
    assert "feeds 30 hours old" in clean(feeds_age_hours=30).detail
    assert "feeds 3 days old" in clean(feeds_age_hours=72).detail
    assert "feeds 2 days old" in clean(feeds_age_hours=49).detail


def test_fresh_feeds_are_not_mentioned():
    assert "feeds" not in clean(feeds_age_hours=23).detail


def test_no_feeds_is_a_signal():
    result = clean(feeds_total=0, feeds_age_hours=None)
    assert "no threat feeds yet" in result.detail
    assert any(action["href"] == "/threat-scan" for action in result.actions)


def test_a_stale_audit_is_a_signal():
    assert "last audit 6 days ago" in clean(last_audit_days=6).detail


def test_a_recent_audit_is_not_mentioned():
    assert "audit" not in clean(last_audit_days=2).detail


def test_no_audit_is_a_signal():
    assert "no full audit has run" in clean(last_audit_days=None).detail


def test_actions_are_deduplicated_and_capped_at_three():
    result = clean(medium=1, cis_score=40, feeds_age_hours=99, last_audit_days=9)
    hrefs = [action["href"] for action in result.actions]
    assert len(hrefs) == 3
    assert len(set(hrefs)) == 3
    assert hrefs == ["/findings?severity=medium&status=new", "/cis", "/threat-scan"]
