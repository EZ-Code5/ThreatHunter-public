"""User-requested uninstalls: command, classification, job and routes."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from hth import config, db
from hth.app import create_app
from hth.collectors import software_uninstall
from hth.core.models import CollectorContext
from hth.security.session import SecurityContext

TOKEN = "software-uninstall-token-0123456789"
PORT = 8765
CSRF = SecurityContext(token=TOKEN, port=PORT).csrf_token

NO_UPDATES = "No installed package found matching input criteria.\n"


def ctx_for(conn, outputs):
    queue = iter(outputs)

    def run_command(argv, timeout=60.0):
        try:
            return next(queue)
        except StopIteration:
            return NO_UPDATES

    return CollectorContext(
        conn=conn,
        paths=config.PATHS,
        settings={},
        run_powershell=None,
        run_command=run_command,
    )


# --------------------------------------------------------------------------
# Command and classification
# --------------------------------------------------------------------------


def test_command_prefers_the_package_id():
    args = software_uninstall.command_args("Test App", "Test.App")
    assert args[:4] == ["winget", "uninstall", "--id", "Test.App"]
    assert "--exact" in args and "--silent" in args


def test_command_falls_back_to_the_exact_name():
    args = software_uninstall.command_args("Test App")
    assert args[:5] == ["winget", "uninstall", "--name", "Test App", "--exact"]
    assert "--id" not in args


def test_success_is_recognised():
    state, message = software_uninstall.classify("Successfully uninstalled Test App")
    assert state == "done"
    assert "Successfully" in message


def test_not_installed_is_skipped():
    state, _ = software_uninstall.classify("No installed package found matching input criteria.")
    assert state == "skipped"


def test_missing_winget_is_failed():
    state, message = software_uninstall.classify(None)
    assert state == "failed"
    assert "nothing was removed" in message


def test_elevation_and_failures_are_failed():
    assert software_uninstall.classify("This installer requires elevation")[0] == "failed"
    assert software_uninstall.classify("Uninstall failed with 0x8A15002B")[0] == "failed"


# --------------------------------------------------------------------------
# Job
# --------------------------------------------------------------------------


def test_uninstall_records_the_result_and_refreshes(conn):
    result = software_uninstall.run(
        ctx_for(conn, ["Successfully uninstalled Test App", NO_UPDATES]),
        {"name": "Test App", "package_id": "Test.App"},
    )
    assert result.items == 1
    row = conn.execute("SELECT * FROM software_uninstalls").fetchone()
    assert row["state"] == "done"
    assert row["name"] == "Test App"
    assert row["package_id"] == "Test.App"
    assert "Successfully uninstalled" in row["output"]


def test_a_failed_uninstall_is_recorded(conn):
    software_uninstall.run(ctx_for(conn, [None]), {"name": "Test App"})
    row = conn.execute("SELECT state, output FROM software_uninstalls").fetchone()
    assert row["state"] == "failed"
    assert "nothing was removed" in row["output"]


def test_no_selection_is_reported(conn):
    result = software_uninstall.run(ctx_for(conn, []), {})
    assert result.unavailable
    assert conn.execute("SELECT COUNT(*) FROM software_uninstalls").fetchone()[0] == 0


# --------------------------------------------------------------------------
# Web
# --------------------------------------------------------------------------


@pytest.fixture()
def authed(monkeypatch):
    from hth.collectors import software

    monkeypatch.setattr(
        software,
        "installed_apps",
        lambda: [
            {
                "name": "Test App",
                "version": "1.0",
                "publisher": "Test Co",
                "location": "",
                "installed": "",
            }
        ],
    )
    with db.session() as conn:
        conn.execute("DELETE FROM software")
        conn.execute("DELETE FROM software_updates")
        conn.execute("DELETE FROM software_uninstalls")
        conn.execute("DELETE FROM jobs")
    app = create_app(port=PORT, token=TOKEN)
    with TestClient(app, base_url=f"http://127.0.0.1:{PORT}", follow_redirects=False) as client:
        assert client.get(f"/auth?t={TOKEN}").status_code == 303
        yield client


def test_page_offers_uninstall_for_installed_apps(authed):
    body = authed.get("/software").text
    assert "Test App" in body
    assert 'hx-post="/software/uninstall"' in body
    assert "Uninstall</button>" in body


def test_uninstall_needs_confirmation(authed):
    response = authed.post(
        "/software/uninstall",
        data={"name": "Test App"},
        headers={"x-hth-csrf": CSRF},
    )
    assert "error=" in response.headers["hx-redirect"]


def test_unknown_app_is_refused(authed):
    response = authed.post(
        "/software/uninstall",
        data={"name": "Not Installed", "confirm": "1"},
        headers={"x-hth-csrf": CSRF},
    )
    assert "error=" in response.headers["hx-redirect"]


def test_uninstall_queues_a_job(authed, monkeypatch):
    calls = []
    monkeypatch.setattr(
        "hth.web.routes.jobs.queue_and_spawn",
        lambda kind, params=None, **kwargs: calls.append((kind, params, kwargs)),
    )
    response = authed.post(
        "/software/uninstall",
        data={"name": "Test App", "package_id": "Test.App", "confirm": "1"},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 204
    assert calls == [
        ("software_uninstall", {"name": "Test App", "package_id": ""}, {})
    ]


def test_recent_uninstalls_are_shown(authed):
    with db.session() as conn:
        conn.execute(
            "INSERT INTO software_uninstalls (package_id, name, state, output, started_at,"
            " finished_at) VALUES ('Test.App', 'Test App', 'done',"
            " 'Successfully uninstalled Test App', 'now', 'now')"
        )
    body = authed.get("/software").text
    assert "Recent uninstall attempts" in body
    assert "Test App" in body
    assert "Successfully uninstalled" in body
