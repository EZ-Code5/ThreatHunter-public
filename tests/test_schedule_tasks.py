"""Per-task scheduled task controls: enable, disable, re-time."""

from __future__ import annotations

import subprocess

import pytest
from fastapi.testclient import TestClient
from hth import config, db
from hth.app import create_app
from hth.integration import taskscheduler
from hth.security.session import SecurityContext

TOKEN = "schedule-token-0123456789abcdef012"
PORT = 8765
CSRF = SecurityContext(token=TOKEN, port=PORT).csrf_token


@pytest.mark.parametrize("spec", taskscheduler.SPECS, ids=lambda spec: spec.kind)
def test_launcher_is_independent_of_working_directory(spec, tmp_path):
    from hth.integration import shellmenu

    # Help exercises Windows argument parsing and imports without running any job.
    command = taskscheduler.build_command(spec)
    assert command.endswith(f'scheduled {spec.args[0]}')
    assert shellmenu.build_command().split(' check --path')[0] == command.split(' scheduled ')[0]
    result = subprocess.run(
        command + " --help", cwd=tmp_path, capture_output=True, timeout=15,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    assert result.returncode == 0, result.stderr
    assert b"scheduled" in result.stdout


@pytest.mark.parametrize("name,kind", [("audit", "audit"), ("scan", "threatscan"), ("feeds", "feeds")])
def test_scheduled_attempts_are_distinct_from_manual_jobs(name, kind, monkeypatch, tmp_path):
    from hth import cli
    from hth.core import jobs
    from hth.core.models import CollectorResult

    monkeypatch.setattr(config, "PATHS", config.Paths(tmp_path))
    monkeypatch.setattr(jobs, "load_handlers", lambda: {kind: lambda ctx, p: CollectorResult()})
    monkeypatch.setattr(jobs, "_notify_digest", lambda *_: None)
    assert cli.main(["scheduled", name]) == 0
    with db.session() as connection:
        first = connection.execute("SELECT * FROM jobs").fetchone()
        assert first["kind"] == kind and first["scheduled"] == 1
        failed = jobs.create_job(connection, kind, scheduled=True)
        connection.execute("UPDATE jobs SET state='failed' WHERE id=?", (failed,))
        manual = jobs.create_job(connection, kind)
        connection.execute("UPDATE jobs SET state='done',finished_at='manual' WHERE id=?", (manual,))
        row = next(t for t in taskscheduler.rows(connection) if t["kind"] == kind)
        assert row["attempt"]["state"] == "failed"
        assert row["last_run"] == first["finished_at"] and row["last_run"]


@pytest.fixture()
def fake_schtasks(monkeypatch):
    calls: list[list[str]] = []

    def run(argv, timeout=60.0):
        calls.append(list(argv))
        return "SUCCESS: The scheduled task was successfully created."

    monkeypatch.setattr(taskscheduler, "run_command", run)
    return calls


@pytest.fixture()
def authed():
    with db.session() as conn:
        conn.execute("DELETE FROM scheduled_tasks")
        conn.execute("DELETE FROM actions")
        conn.execute("DELETE FROM settings WHERE key LIKE 'schedule_%'")
    app = create_app(port=PORT, token=TOKEN)
    with TestClient(app, base_url=f"http://127.0.0.1:{PORT}", follow_redirects=False) as client:
        assert client.get(f"/auth?t={TOKEN}").status_code == 303
        yield client


def test_each_task_can_be_enabled_and_disabled(conn, fake_schtasks):
    ok, error = taskscheduler.set_enabled(conn, "audit", True, {})
    assert ok and error is None
    assert taskscheduler.installed_kinds(conn) == {"audit"}

    ok, error = taskscheduler.set_enabled(conn, "audit", False, {})
    assert ok and error is None
    assert taskscheduler.installed_kinds(conn) == set()


def test_the_schedule_is_built_from_settings(conn):
    settings = {
        "schedule_audit_time": "04:15",
        "schedule_feed_hours": 12,
        "schedule_feed_start": "07:30",
    }
    audit, scan, feeds = taskscheduler.specs(settings)
    assert audit.schedule["st"] == ["04:15"]
    assert scan.schedule["st"] == ["04:00"]
    assert feeds.schedule["mo"] == ["12"]
    assert feeds.schedule["st"] == ["07:30"]
    assert "04:15" in audit.schedule_text
    assert feeds.schedule_text == "every 12 hours from 07:30"


def test_re_timing_recreates_only_that_task(conn, fake_schtasks):
    taskscheduler.set_enabled(conn, "audit", True, {})
    updated, error = taskscheduler.update_schedule(
        conn, "audit", {}, time="05:30"
    )
    assert error is None
    assert updated["schedule_audit_time"] == "05:30"
    row = conn.execute("SELECT schedule FROM scheduled_tasks WHERE kind = 'audit'").fetchone()
    assert "05:30" in row["schedule"]
    assert any("/st" in argv and "05:30" in argv for argv in fake_schtasks)
    # The feed task was never created.
    assert taskscheduler.installed_kinds(conn) == {"audit"}


def test_an_invalid_time_does_not_change_the_task(conn, fake_schtasks):
    taskscheduler.set_enabled(conn, "audit", True, {})
    updated, error = taskscheduler.update_schedule(conn, "audit", {}, time="nonsense")
    assert error is None
    assert updated["schedule_audit_time"] == taskscheduler.DEFAULT_AUDIT_TIME


def test_the_scan_task_has_its_own_time(conn, fake_schtasks):
    taskscheduler.set_enabled(conn, "threatscan", True, {})
    updated, error = taskscheduler.update_schedule(conn, "threatscan", {}, time="05:45")
    assert error is None
    assert updated["schedule_scan_time"] == "05:45"
    row = conn.execute(
        "SELECT schedule FROM scheduled_tasks WHERE kind = 'threatscan'"
    ).fetchone()
    assert "05:45" in row["schedule"]
    rows = {item["kind"]: item for item in taskscheduler.rows(conn, updated)}
    assert rows["threatscan"]["scan_time"] == "05:45"
    assert rows["threatscan"]["installed"] is True


def test_rows_show_the_state_and_settings(conn, fake_schtasks):
    taskscheduler.set_enabled(conn, "audit", True, {})
    rows = {row["kind"]: row for row in taskscheduler.rows(conn, {})}
    assert rows["audit"]["installed"] is True
    assert rows["audit"]["audit_time"] == "02:00"
    assert rows["feeds"]["installed"] is False


# --------------------------------------------------------------------------
# Web
# --------------------------------------------------------------------------


def test_settings_page_lists_both_tasks(authed):
    body = authed.get("/settings").text
    assert "Nightly audit" in body
    assert "Quick threat scan" in body
    assert "Feed update" in body
    assert "Save time" in body
    assert "Enable" in body
    assert "\\HomeThreatHunter\\Nightly audit" in body


def test_windows_result_json_preserves_the_outer_container(monkeypatch):
    from hth.core.winapi import runner

    payload = '{"tasks":[{"name":"Nightly audit","result":1}]}'
    monkeypatch.setattr(runner, "run_powershell", lambda *a, **kw: payload)
    assert taskscheduler.windows_status()[0]["name"] == "Nightly audit"
    payload = 'Warning\n[{"name":"Nightly audit"}]'
    assert runner.run_powershell_json("test") == [{"name": "Nightly audit"}]


def test_windows_results_are_on_demand_and_separate_from_app_jobs(authed, monkeypatch):
    calls = []

    def status(script, timeout):
        calls.append(script)
        return {"tasks": [
            {"name": "Nightly audit", "state": "Ready", "result": 0x800710E0},
            {"name": "Quick threat scan", "state": "Ready", "result": 0x41303},
            {"name": "Feed update", "state": "Ready", "result": 1},
            {"name": "another app", "state": "Ready", "result": 0},
        ]}

    monkeypatch.setattr(taskscheduler, "run_powershell_json", status)
    assert "Check Windows results" in authed.get("/settings").text and not calls
    body = authed.get("/settings/schedule/status").text
    assert len(calls) == 1 and "Get-ScheduledTaskInfo" in calls[0]
    assert "request refused (0x800710E0)" in body and "has not run" in body
    assert "0x00000001" in body and "another app" not in body
    monkeypatch.setattr(taskscheduler, "run_powershell_json", lambda *a, **kw: None)
    assert "unavailable" in authed.get("/settings/schedule/status").text


def test_repair_only_replaces_the_selected_old_registration(authed, fake_schtasks):
    with db.session() as connection:
        taskscheduler.create_all(connection)
        connection.execute("UPDATE scheduled_tasks SET command='old launcher'")
    fake_schtasks.clear()
    assert "Repair launcher" in authed.get("/settings").text
    response = authed.post(
        "/settings/schedule/task/save",
        data={"kind": "audit", "time": "02:00"},
        headers={"x-hth-csrf": CSRF},
    )
    assert "repaired" in response.headers["hx-redirect"]
    assert len(fake_schtasks) == 1 and "/create" in fake_schtasks[0]
    with db.session() as connection:
        rows = taskscheduler.rows(connection)
        assert {r["kind"] for r in rows if r["needs_repair"]} == {"feeds", "threatscan"}
        assert connection.execute("SELECT kind FROM actions").fetchone()[0] == "repair_background_launcher"


def test_recovery_failure_is_visible(conn, monkeypatch):
    monkeypatch.setattr(taskscheduler, "run_command",
                        lambda argv, timeout: "SUCCESS" if "/create" in argv else None)
    ok, error = taskscheduler.create_one(conn, taskscheduler.find_spec("feeds"))
    assert not ok and "missed-start recovery" in error


def test_enable_a_task_from_the_settings_page(authed, monkeypatch):
    calls = []

    def run(argv, timeout=60.0):
        calls.append(argv)
        return "SUCCESS: The scheduled task was successfully created."

    monkeypatch.setattr(taskscheduler, "run_command", run)
    response = authed.post(
        "/settings/schedule/task/toggle",
        data={"kind": "audit", "enabled": "1"},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 204
    assert "enabled" in response.headers["hx-redirect"]
    with db.session() as conn:
        assert taskscheduler.installed_kinds(conn) == {"audit"}
        action = conn.execute(
            "SELECT kind, target FROM actions ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert action["kind"] == "enable_background_task"


def test_save_a_new_time_from_the_settings_page(authed, monkeypatch):
    def run(argv, timeout=60.0):
        return "SUCCESS: The scheduled task was successfully created."

    monkeypatch.setattr(taskscheduler, "run_command", run)
    authed.post(
        "/settings/schedule/task/toggle",
        data={"kind": "audit", "enabled": "1"},
        headers={"x-hth-csrf": CSRF},
    )
    response = authed.post(
        "/settings/schedule/task/save",
        data={"kind": "audit", "time": "06:45"},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 204
    assert "rescheduled" in response.headers["hx-redirect"]
    with db.session() as conn:
        assert config.get_setting(conn, "schedule_audit_time") == "06:45"
        row = conn.execute("SELECT schedule FROM scheduled_tasks WHERE kind = 'audit'").fetchone()
    assert "06:45" in row["schedule"]


def test_an_invalid_save_is_rejected(authed):
    response = authed.post(
        "/settings/schedule/task/save",
        data={"kind": "audit", "time": "99:99"},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 204
    assert "error=" in response.headers["hx-redirect"]


def test_disabling_is_reversible_from_the_audit_log(authed, monkeypatch):
    def run(argv, timeout=60.0):
        return "SUCCESS: done"

    monkeypatch.setattr(taskscheduler, "run_command", run)
    authed.post(
        "/settings/schedule/task/toggle",
        data={"kind": "feeds", "enabled": "1"},
        headers={"x-hth-csrf": CSRF},
    )
    with db.session() as conn:
        action_id = conn.execute("SELECT MAX(id) FROM actions").fetchone()[0]
    response = authed.post(
        f"/actions/{action_id}/undo",
        data={"next": "/settings"},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 204
    with db.session() as conn:
        assert taskscheduler.installed_kinds(conn) == set()
        assert conn.execute(
            "SELECT undone_at FROM actions WHERE id = ?", (action_id,)
        ).fetchone()[0]
