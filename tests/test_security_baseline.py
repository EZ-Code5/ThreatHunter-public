"""File-association baseline and change detection."""

from __future__ import annotations

from hth.collectors import security_baseline


def entry(label: str, command: str) -> dict[str, str]:
    return {"label": label, "key_path": f"{label}\\shell\\open\\command", "command": command}


def test_first_scan_is_a_silent_baseline(conn):
    findings = security_baseline.sync_file_associations(
        conn,
        [entry("exefile", '"%1" %*'), entry("JSFile", 'WScript.exe "%1"')],
        now="2026-12-13T00:00:00+00:00",
    )
    assert findings == []
    assert conn.execute("SELECT COUNT(*) FROM file_associations").fetchone()[0] == 2


def test_changed_user_writable_command_is_medium(conn):
    security_baseline.sync_file_associations(
        conn, [entry("exefile", '"%1" %*')], now="2026-12-13T00:00:00+00:00"
    )
    findings = security_baseline.sync_file_associations(
        conn,
        [entry("exefile", r"C:\Users\you\AppData\Roaming\evil.exe %1")],
        now="2026-12-13T00:01:00+00:00",
    )
    assert len(findings) == 1
    assert findings[0].severity == "medium"
    assert "user-writable" in findings[0].title


def test_changed_system_command_is_low(conn):
    security_baseline.sync_file_associations(
        conn, [entry("htmlfile", '"C:\\Program Files\\IE\\iexplore.exe" %1')],
        now="2026-12-13T00:00:00+00:00",
    )
    findings = security_baseline.sync_file_associations(
        conn,
        [entry("htmlfile", '"C:\\Program Files\\Browser\\browser.exe" %1')],
        now="2026-12-13T00:01:00+00:00",
    )
    assert len(findings) == 1
    assert findings[0].severity == "low"
    assert findings[0].title == "File association changed: htmlfile"


def test_removed_association_is_info(conn):
    security_baseline.sync_file_associations(
        conn, [entry("batfile", '"%1" %*')], now="2026-12-13T00:00:00+00:00"
    )
    findings = security_baseline.sync_file_associations(
        conn, [], now="2026-12-13T00:01:00+00:00"
    )
    assert len(findings) == 1
    assert findings[0].severity == "info"
    assert "removed" in findings[0].title.lower()
