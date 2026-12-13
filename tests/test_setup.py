"""Guided setup checklist."""

from __future__ import annotations

import pytest
from hth.core import setup


@pytest.fixture(autouse=True)
def fake_secrets(monkeypatch):
    """Never touch the real Credential Manager from a test."""
    from hth.security import secrets

    monkeypatch.setattr(
        secrets,
        "describe_all",
        lambda: {
            "virustotal_api_key": {"label": "VirusTotal", "status": "not_configured", "masked": ""},
            "otx_api_key": {"label": "AlienVault OTX", "status": "not_configured", "masked": ""},
        },
    )


def by_key(steps: list[dict]) -> dict[str, dict]:
    return {step["key"]: step for step in steps}


def test_fresh_install_has_the_expected_state(conn):
    steps = setup.checklist(conn)
    found = by_key(steps)
    assert set(found) == {"audit", "elevated", "feeds", "keys", "schedule", "triage"}
    assert found["audit"]["done"] is False
    assert found["audit"]["core"] is True
    assert found["feeds"]["done"] is False
    assert found["keys"]["done"] is False
    assert found["schedule"]["done"] is False
    assert found["triage"]["done"] is True, "an empty queue is the healthy state"


def test_a_finished_audit_completes_the_step(conn):
    conn.execute(
        "INSERT INTO jobs (kind, params, state, elevated, created_at, finished_at)"
        " VALUES ('audit', '{}', 'done', 0, '2026-12-01T00:00:00+00:00',"
        " '2026-12-01T00:10:00+00:00')"
    )
    found = by_key(setup.checklist(conn))
    assert found["audit"]["done"] is True
    assert found["elevated"]["done"] is False
    assert "Last finished" in found["audit"]["detail"]


def test_an_elevated_audit_completes_that_step(conn):
    conn.execute(
        "INSERT INTO jobs (kind, params, state, elevated, created_at, finished_at)"
        " VALUES ('audit', '{}', 'done', 1, '2026-12-01T00:00:00+00:00',"
        " '2026-12-01T00:10:00+00:00')"
    )
    found = by_key(setup.checklist(conn))
    assert found["audit"]["done"] is True
    assert found["elevated"]["done"] is True


def test_a_failed_job_does_not_count(conn):
    conn.execute(
        "INSERT INTO jobs (kind, params, state, elevated, created_at)"
        " VALUES ('audit', '{}', 'error', 0, '2026-12-01T00:00:00+00:00')"
    )
    assert by_key(setup.checklist(conn))["audit"]["done"] is False


def test_waiting_findings_are_not_triaged(conn):
    conn.execute(
        "INSERT INTO findings (module, title, severity, status, dedupe_key, first_seen, last_seen)"
        " VALUES ('test', 'something', 'low', 'new', 'setup-1', 'now', 'now')"
    )
    step = by_key(setup.checklist(conn))["triage"]
    assert step["done"] is False
    assert step["action"]["url"] == "/findings?status=new"


def test_a_configured_key_counts(conn, monkeypatch):
    from hth.security import secrets

    monkeypatch.setattr(
        secrets,
        "describe_all",
        lambda: {
            "virustotal_api_key": {"label": "VirusTotal", "status": "set", "masked": "abcd****"}
        },
    )
    step = by_key(setup.checklist(conn))["keys"]
    assert step["done"] is True
    assert "1 of 1" in step["detail"]


def test_installed_tasks_count(conn):
    conn.execute(
        "INSERT INTO scheduled_tasks (name, kind, schedule, command, created_at)"
        " VALUES ('\\\\HomeThreatHunter\\\\Daily', 'audit', 'daily', 'cmd', 'now')"
    )
    assert by_key(setup.checklist(conn))["schedule"]["done"] is True


def test_optional_steps_can_be_skipped_for_the_dashboard(conn):
    steps = setup.checklist(conn, include_optional=False)
    assert [step["key"] for step in steps] == ["audit", "elevated", "triage"]


def test_summary_counts_progress(conn):
    result = setup.summary(setup.checklist(conn))
    assert result["total"] == 6
    assert result["done"] == 1  # only triage, on an empty database
    assert 0 < result["percent"] < 100
    assert result["complete"] is False
    assert [step["key"] for step in result["core_pending"]] == ["audit"]


def test_summary_of_an_empty_list_is_complete():
    assert setup.summary([])["complete"] is True
