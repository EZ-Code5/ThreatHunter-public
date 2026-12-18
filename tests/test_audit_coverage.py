"""Verify coverage across worker, refresh, dashboard and assistant inputs."""

from types import SimpleNamespace

import pytest
from hth import collectors, config, db
from hth.core import admin, audits, digest, jobs, posture, setup
from hth.core.models import CollectorResult, RawFinding
from hth.intel import yaraforge
from hth.web import routes


@pytest.fixture()
def run(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "PATHS", config.Paths(tmp_path))
    db.init_db()
    monkeypatch.setattr(jobs, "is_elevated", lambda: True)
    monkeypatch.setattr(jobs, "_notify_digest", lambda *_: None)
    monkeypatch.setattr(jobs, "_notify_high_signal", lambda *_: False)
    monkeypatch.setattr(routes, "_render", lambda *args, **kw: kw)
    monkeypatch.setattr(
        yaraforge, "installed_pack", lambda *a, **k: SimpleNamespace(installed=True, rule_count=1)
    )
    for name in collectors.COLLECTORS:
        if name not in ("refresh", "audit"):
            monkeypatch.setitem(collectors.COLLECTORS, name, lambda *_: CollectorResult(items=1))

    def execute(kind):
        with db.session() as conn:
            job_id = jobs.create_job(conn, kind)
        jobs.run_job(job_id)
        return job_id

    return execute


def fail(*args):
    raise RuntimeError("simulated error")


def test_completed_refresh_is_an_actual_elevated_audit(run, monkeypatch):
    monkeypatch.setitem(collectors.COLLECTORS, "connections", fail)
    jid = run("refresh")
    with db.session() as conn:
        assert jobs.get_job(conn, jid)["state"] == "partial"
        row = audits.latest(conn)
        assert row["job_id"] == jid and row["elevated"] == 1
        assert len(audits.components(conn, row)) == len(collectors.AUDIT_SEQUENCE)
        assert not admin.status(conn)["needed"]
        assert all(s["done"] for s in setup.checklist(conn, include_optional=False))
        assert digest.build(conn)["last_audit"] == row["finished_at"]
        assert posture.facts(conn)["scans"]["last_audit"] == row["finished_at"]
        assert audits.last_collection(conn, "listeners")["finished_at"] == row["finished_at"]
    assert "no full audit" not in routes.dashboard(None)["verdict"].detail


@pytest.mark.parametrize("kind", ["refresh", "audit"])
def test_partial_attempt_does_not_claim_success(run, kind, monkeypatch):
    monkeypatch.setitem(collectors.COLLECTORS, "defender", fail)
    monkeypatch.setitem(collectors.COLLECTORS, "eventlog", lambda *_: CollectorResult(unavailable=["offline"]))
    jid = run(kind)
    with db.session() as conn:
        assert jobs.get_job(conn, jid)["state"] == "partial"
        assert audits.latest(conn) is None and admin.status(conn)["needed"]
        latest = audits.latest(conn, complete=False)
        assert latest["state"] == "partial"
        rows = {r["kind"]: r for r in audits.components(conn, latest)}
        assert rows["defender"]["state"] == "failed"
        assert "simulated error" in rows["defender"]["detail"]
        assert rows["eventlog"]["state"] == "unavailable"
        assert rows["listeners"]["state"] == "done"
    assert "latest audit partial" in routes.dashboard(None)["verdict"].detail


def test_partial_keeps_previous_complete_and_records_each_finding_once(run, monkeypatch):
    def hit(*_):
        return CollectorResult(findings=[RawFinding("demo", "Example")])

    monkeypatch.setitem(collectors.COLLECTORS, "listeners", hit)
    first = run("refresh")
    monkeypatch.setitem(collectors.COLLECTORS, "defender", fail)
    second = run("audit")
    with db.session() as conn:
        assert audits.latest(conn)["job_id"] == first
        assert audits.latest(conn, complete=False)["job_id"] == second
        assert conn.execute("SELECT occurrences FROM findings").fetchone()[0] == 2


def test_cancel_is_not_a_collector_failure(run, monkeypatch):
    def cancel(*args):
        raise jobs.JobCancelled()

    monkeypatch.setitem(collectors.COLLECTORS, "defender", cancel)
    jid = run("refresh")
    with db.session() as conn:
        assert jobs.get_job(conn, jid)["state"] == "cancelled"
        assert audits.latest(conn) is None
        assert not any(s["state"] == "running" for s in jobs.steps_for(conn, jid))
