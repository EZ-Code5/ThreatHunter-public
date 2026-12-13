"""User-requested software updates: classification, job and routes."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from hth import config, db
from hth.app import create_app
from hth.collectors import software_update
from hth.core.models import CollectorContext
from hth.security.session import SecurityContext

TOKEN = "software-update-token-0123456789ab"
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


def seed_package(conn, package_id="Test.App", name="Test App") -> None:
    conn.execute(
        "INSERT OR REPLACE INTO software (package_id, name, installed, available, source,"
        " first_seen, last_seen) VALUES (?, ?, '1.0', '2.0', 'winget', 'now', 'now')",
        (package_id, name),
    )


# --------------------------------------------------------------------------
# Classification and job
# --------------------------------------------------------------------------


def test_success_is_recognised():
    state, message = software_update.classify("Successfully installed")
    assert state == "done"
    assert "Successfully" in message


def test_no_upgrade_is_skipped():
    state, _ = software_update.classify("No applicable upgrade found.")
    assert state == "skipped"


def test_missing_winget_is_failed():
    state, message = software_update.classify(None)
    assert state == "failed"
    assert "not changed" in message


def test_elevation_and_errors_are_failed():
    assert software_update.classify("The installer requires elevation")[0] == "failed"
    assert software_update.classify("Installer failed with 0x8A15002B")[0] == "failed"


def test_one_update_records_the_result_and_refreshes(conn):
    seed_package(conn)
    result = software_update.run(
        ctx_for(conn, ["Successfully installed", NO_UPDATES]), {"package_id": "Test.App"}
    )
    assert result.items == 1
    row = conn.execute("SELECT * FROM software_updates").fetchone()
    assert row["state"] == "done"
    assert row["package_id"] == "Test.App"
    assert conn.execute("SELECT COUNT(*) FROM software").fetchone()[0] == 0


def test_a_failed_update_is_recorded(conn):
    seed_package(conn)
    software_update.run(ctx_for(conn, [None]), {"package_id": "Test.App"})
    row = conn.execute("SELECT state, output FROM software_updates").fetchone()
    assert row["state"] == "failed"
    assert "not changed" in row["output"]


def test_a_batch_records_each_package(conn):
    seed_package(conn, "A.One", "One")
    seed_package(conn, "B.Two", "Two")
    software_update.run(
        ctx_for(conn, ["Successfully installed", "No applicable upgrade found.", NO_UPDATES]),
        {"package_ids": ["A.One", "B.Two"]},
    )
    states = {
        row["package_id"]: row["state"]
        for row in conn.execute("SELECT package_id, state FROM software_updates")
    }
    assert states == {"A.One": "done", "B.Two": "skipped"}


# --------------------------------------------------------------------------
# Web
# --------------------------------------------------------------------------


@pytest.fixture()
def authed():
    with db.session() as conn:
        conn.execute("DELETE FROM software")
        conn.execute("DELETE FROM software_updates")
        conn.execute("DELETE FROM jobs")
    app = create_app(port=PORT, token=TOKEN)
    with TestClient(app, base_url=f"http://127.0.0.1:{PORT}", follow_redirects=False) as client:
        assert client.get(f"/auth?t={TOKEN}").status_code == 303
        yield client


def test_software_page_offers_update(authed):
    with db.session() as conn:
        seed_package(conn)
    body = authed.get("/software").text
    assert "Update all (1)" in body
    assert "cannot be undone" in body
    assert 'hx-post="/software/update"' in body


def test_single_update_queues_a_job(authed, monkeypatch):
    with db.session() as conn:
        seed_package(conn)
    calls = []
    monkeypatch.setattr(
        "hth.web.routes.jobs.queue_and_spawn",
        lambda kind, params=None, **kwargs: calls.append((kind, params, kwargs)),
    )
    response = authed.post(
        "/software/update",
        data={"package_id": "Test.App"},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 204
    assert calls == [("software_update", {"package_ids": ["Test.App"]}, {})]


def test_an_unknown_package_is_refused(authed):
    response = authed.post(
        "/software/update",
        data={"package_id": "Not.There"},
        headers={"x-hth-csrf": CSRF},
    )
    assert "error=" in response.headers["hx-redirect"]


def test_update_all_needs_confirmation(authed):
    with db.session() as conn:
        seed_package(conn)
    response = authed.post(
        "/software/update-all", data={}, headers={"x-hth-csrf": CSRF}
    )
    assert "error=" in response.headers["hx-redirect"]


def test_update_all_queues_every_package(authed, monkeypatch):
    with db.session() as conn:
        seed_package(conn, "A.One", "One")
        seed_package(conn, "B.Two", "Two")
    calls = []
    monkeypatch.setattr(
        "hth.web.routes.jobs.queue_and_spawn",
        lambda kind, params=None, **kwargs: calls.append((kind, params, kwargs)),
    )
    response = authed.post(
        "/software/update-all",
        data={"confirm": "1"},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 204
    assert calls and calls[0][0] == "software_update"
    assert sorted(calls[0][1]["package_ids"]) == ["A.One", "B.Two"]


def test_recent_updates_are_shown(authed):
    with db.session() as conn:
        conn.execute(
            "INSERT INTO software_updates (package_id, name, state, output, started_at,"
            " finished_at) VALUES ('Test.App', 'Test App', 'done', 'Successfully installed',"
            " 'now', 'now')"
        )
    body = authed.get("/software").text
    assert "Recent update attempts" in body
    assert "Test App" in body
    assert "Successfully installed" in body
