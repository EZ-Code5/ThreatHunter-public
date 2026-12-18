"""Scheduled tasks, toasts and HTML report generation."""

from __future__ import annotations

from hth import config
from hth.core import report

# --------------------------------------------------------------------------
# Scheduled tasks
# --------------------------------------------------------------------------


def test_command_is_windowless_and_targeted():
    from hth.integration import taskscheduler

    command = taskscheduler.build_command(taskscheduler.SPECS[0])
    assert command.endswith('run_hth.py" scheduled audit')
    assert "python" in command.lower()
    assert command.startswith('"')


def test_specs_are_inside_the_app_folder():
    from hth.integration import taskscheduler

    names = [spec.full_name for spec in taskscheduler.SPECS]
    assert all(name.startswith("\\HomeThreatHunter\\") for name in names)
    assert len(names) == 3


def test_create_all_records_success(conn, monkeypatch):
    from hth.integration import taskscheduler

    calls: list[list[str]] = []

    def fake_run(argv, timeout=60.0):
        calls.append(list(argv))
        return "SUCCESS: The scheduled task was successfully created."

    monkeypatch.setattr(taskscheduler, "run_command", fake_run)
    created, errors = taskscheduler.create_all(conn)

    assert errors == []
    assert len(created) == 3
    assert len([argv for argv in calls if "/create" in argv]) == 3
    recovery, = [argv[-1] for argv in calls if "StartWhenAvailable" in argv[-1]]
    assert "Feed update" in recovery and "IgnoreNew" in recovery
    assert conn.execute("SELECT COUNT(*) FROM scheduled_tasks").fetchone()[0] == 3
    assert len(taskscheduler.installed(conn)) == 3


def test_create_all_reports_failures(conn, monkeypatch):
    from hth.integration import taskscheduler

    monkeypatch.setattr(taskscheduler, "run_command", lambda argv, timeout=60.0: None)
    created, errors = taskscheduler.create_all(conn)
    assert created == []
    assert len(errors) == 3


def test_remove_all_marks_rows(conn, monkeypatch):
    from hth.integration import taskscheduler

    monkeypatch.setattr(
        taskscheduler, "run_command", lambda argv, timeout=60.0: "SUCCESS: deleted"
    )
    taskscheduler.create_all(conn)
    removed, errors = taskscheduler.remove_all(conn)
    assert errors == []
    assert len(removed) == 3
    assert taskscheduler.installed(conn) == []


def test_describe_matches_specs():
    from hth.integration import taskscheduler

    described = taskscheduler.describe()
    assert len(described) == len(taskscheduler.SPECS)
    assert all(item["command"] for item in described)


# --------------------------------------------------------------------------
# Toasts
# --------------------------------------------------------------------------


def test_toast_never_raises(monkeypatch):
    from hth.integration import toast

    monkeypatch.setattr(toast, "available", lambda: False)
    assert isinstance(toast.notify("t", "m"), bool)
    assert toast.notify("t", "m") is False


# --------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------


def _seed(conn) -> None:
    from hth.core.findings import ingest
    from hth.core.models import RawFinding

    ingest(
        conn,
        [
            RawFinding(
                module="test",
                title="Suspicious <script>alert(1)</script> title",
                description="description with & ampersand",
                severity="medium",
                dedupe_key="report-test-1",
                evidence={"path": r"C:\x\<b>.exe"},
            )
        ],
    )


def test_generate_writes_a_file_and_a_row(conn):
    _seed(conn)
    path = report.generate(conn, config.PATHS)
    assert path.is_file()
    html = path.read_text(encoding="utf-8")
    assert "Home Threat Hunter report" in html
    assert conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0] == 1


def test_report_escapes_untrusted_content(conn):
    _seed(conn)
    path = report.generate(conn, config.PATHS)
    html = path.read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&amp; ampersand" in html


def test_read_report_returns_html(conn):
    report.generate(conn, config.PATHS)
    report_id = conn.execute("SELECT id FROM reports").fetchone()["id"]
    found = report.read_report(conn, report_id)
    assert found is not None
    _path, html = found
    assert html.lstrip().startswith("<!doctype html>")


def test_read_report_missing(conn):
    assert report.read_report(conn, 4242) is None


def test_report_includes_devices_and_posture(conn):
    from hth.collectors import network

    ctx = type("Ctx", (), {"conn": conn})()
    network.sync_devices(
        ctx, [network.Discovered(ip="192.168.1.9", mac="aa:bb:cc:00:00:09", vendor="Acme")]
    )
    conn.execute(
        "INSERT INTO security_state (check_name, area, status, detail, first_seen, last_seen)"
        " VALUES ('t', 'test', 'ok', '{}', 'now', 'now')"
    )
    path = report.generate(conn, config.PATHS)
    html = path.read_text(encoding="utf-8")
    assert "192.168.1.9" in html
    assert "acme" in html.lower()
