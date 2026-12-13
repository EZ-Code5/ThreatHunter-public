"""Composite Refresh & scan job and its persisted step list."""

from __future__ import annotations

from types import SimpleNamespace

from hth import config
from hth.collectors import COLLECTORS, refresh
from hth.core import jobs
from hth.core.models import CollectorContext, CollectorResult
from hth.intel import yaraforge


def ctx_for(conn, job_id: int) -> CollectorContext:
    return CollectorContext(
        conn=conn,
        paths=config.PATHS,
        settings={},
        job_id=job_id,
    )


def test_steps_round_trip(conn):
    job_id = jobs.create_job(conn, "refresh")
    jobs.create_steps(conn, job_id, [("feeds", "Feeds"), ("scan", "Scan")])
    jobs.start_step(conn, job_id, "feeds")
    jobs.step_message(conn, job_id, "feeds", "downloading")
    jobs.finish_step(conn, job_id, "feeds", message="done")
    steps = jobs.steps_for(conn, job_id)
    assert [step["key"] for step in steps] == ["feeds", "scan"]
    assert steps[0]["state"] == "done"
    assert steps[0]["message"] == "done"
    assert steps[1]["state"] == "pending"


def test_refresh_runs_every_stage_and_records_progress(conn, monkeypatch):
    job_id = jobs.create_job(conn, "refresh")
    calls: list[str] = []

    def fake(kind: str):
        def run(ctx, params):
            calls.append(kind)
            if kind == "feeds":
                ctx.advance(1, 2, "downloading feeds")
            return CollectorResult(items=1, notes=[kind])

        return run

    for kind in ("feeds", "software", "audit", "connections", "threatscan"):
        monkeypatch.setitem(COLLECTORS, kind, fake(kind))
    monkeypatch.setattr(
        yaraforge,
        "installed_pack",
        lambda *args, **kwargs: SimpleNamespace(installed=True, rule_count=10),
    )

    result = refresh.run(ctx_for(conn, job_id), {})
    assert calls == ["feeds", "software", "audit", "connections", "threatscan"]
    steps = {step["key"]: step for step in jobs.steps_for(conn, job_id)}
    assert len(steps) == 6
    assert steps["feeds"]["state"] == "done"
    assert "downloading feeds (1/2)" in steps["feeds"]["message"]
    assert steps["yara"]["state"] == "skipped"
    assert "already installed" in steps["yara"]["message"]
    assert steps["scan"]["state"] == "done"
    assert len(result.notes) >= 5


def test_refresh_installs_missing_yara(conn, monkeypatch):
    job_id = jobs.create_job(conn, "refresh")
    calls: list[str] = []

    def fake(kind: str):
        def run(ctx, params):
            calls.append(kind)
            return CollectorResult()

        return run

    for kind in ("feeds", "yara_update", "software", "audit", "connections", "threatscan"):
        monkeypatch.setitem(COLLECTORS, kind, fake(kind))
    monkeypatch.setattr(
        yaraforge,
        "installed_pack",
        lambda *args, **kwargs: SimpleNamespace(installed=False, rule_count=0),
    )

    refresh.run(ctx_for(conn, job_id), {})
    assert "yara_update" in calls
    steps = {step["key"]: step for step in jobs.steps_for(conn, job_id)}
    assert steps["yara"]["state"] == "done"


def test_a_failed_stage_does_not_stop_the_rest(conn, monkeypatch):
    job_id = jobs.create_job(conn, "refresh")
    calls: list[str] = []

    def fake(kind: str):
        def run(ctx, params):
            calls.append(kind)
            if kind == "feeds":
                raise RuntimeError("offline")
            return CollectorResult()

        return run

    for kind in ("feeds", "software", "audit", "connections", "threatscan"):
        monkeypatch.setitem(COLLECTORS, kind, fake(kind))
    monkeypatch.setattr(
        yaraforge,
        "installed_pack",
        lambda *args, **kwargs: SimpleNamespace(installed=True, rule_count=10),
    )

    result = refresh.run(ctx_for(conn, job_id), {})
    assert "software" in calls and "threatscan" in calls
    assert any("Threat-intel feeds" in item for item in result.unavailable)
    steps = {step["key"]: step for step in jobs.steps_for(conn, job_id)}
    assert steps["feeds"]["state"] == "failed"
    assert "offline" in steps["feeds"]["message"]
