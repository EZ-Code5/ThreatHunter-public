"""Per-task scheduled task controls: enable, disable, re-time."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from hth import config, db
from hth.app import create_app
from hth.integration import taskscheduler
from hth.security.session import SecurityContext

TOKEN = "schedule-token-0123456789abcdef012"
PORT = 8765
CSRF = SecurityContext(token=TOKEN, port=PORT).csrf_token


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
