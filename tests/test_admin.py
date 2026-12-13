"""The single needs-admin badge and grouped navigation."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from hth import db
from hth.app import create_app
from hth.core import admin

TOKEN = "admin-token-0123456789abcdef01234"
PORT = 8765


@pytest.fixture()
def authed():
    with db.session() as conn:
        conn.execute("DELETE FROM jobs")
        conn.execute("DELETE FROM cis_results")
    app = create_app(port=PORT, token=TOKEN)
    with TestClient(app, base_url=f"http://127.0.0.1:{PORT}", follow_redirects=False) as client:
        assert client.get(f"/auth?t={TOKEN}").status_code == 303
        yield client


def add_unknown_control(conn) -> None:
    conn.execute(
        "INSERT INTO cis_results (control_id, section, title, status, checked_at)"
        " VALUES ('audit.demo', 'Audit', 'A control', 'unknown', 'now')"
    )


def add_elevated_audit(conn) -> None:
    conn.execute(
        "INSERT INTO jobs (kind, params, state, elevated, created_at, finished_at)"
        " VALUES ('audit', '{}', 'done', 1, 'now', 'now')"
    )


def test_needs_admin_before_an_elevated_run(conn):
    add_unknown_control(conn)
    status = admin.status(conn)
    assert status["needed"] is True
    assert status["unknown_controls"] == 1
    assert any("Security event log" in item for item in status["unlocks"])


def test_a_completed_elevated_audit_clears_it(conn):
    add_elevated_audit(conn)
    assert admin.status(conn)["needed"] is False


def test_the_dashboard_shows_one_badge_and_one_button(authed):
    body = authed.get("/").text
    assert "needs admin" in body
    assert "Run elevated audit" in body
    assert 'name="elevated" value="1"' in body


def test_the_badge_disappears_after_the_elevated_run(authed):
    with db.session() as conn:
        add_elevated_audit(conn)
    body = authed.get("/").text
    assert "needs admin" not in body
    assert "Run elevated audit" not in body


def test_navigation_is_grouped(authed):
    body = authed.get("/").text
    for label in ("Overview", "Detect", "Environment", "Records"):
        assert f'nav-group-label">{label}<' in body
    assert "Audit log" in body
