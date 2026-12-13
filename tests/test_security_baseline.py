"""File-association baseline and change detection."""

from __future__ import annotations

from hth import config
from hth.collectors import security_baseline
from hth.collectors.common import state_finding
from hth.core.findings import ingest
from hth.core.models import CollectorContext


def ctx_for(conn) -> CollectorContext:
    return CollectorContext(conn=conn, paths=config.PATHS, settings={})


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


def test_clean_record_check_auto_resolves_the_state_finding(conn):
    ingest(
        conn,
        [
            state_finding(
                "llmnr_disabled",
                "security_baseline",
                "LLMNR is enabled",
                "description",
                "low",
                {"check": "llmnr_disabled"},
            )
        ],
    )
    findings = []
    security_baseline._record_check(
        ctx_for(conn),
        findings,
        check="llmnr_disabled",
        title="LLMNR is enabled",
        description="description",
        ok=True,
        severity="low",
        detail={"check": "llmnr_disabled"},
    )
    assert findings == []
    row = conn.execute(
        "SELECT status, auto_resolved FROM findings WHERE entity_ref = 'llmnr_disabled'"
    ).fetchone()
    assert (row["status"], row["auto_resolved"]) == ("resolved", 1)


def test_failed_record_check_keeps_the_finding(conn):
    findings = []
    security_baseline._record_check(
        ctx_for(conn),
        findings,
        check="llmnr_disabled",
        title="LLMNR is enabled",
        description="description",
        ok=False,
        severity="low",
        detail={"check": "llmnr_disabled"},
    )
    assert len(findings) == 1
    assert findings[0].entity_ref == "llmnr_disabled"
    assert findings[0].severity == "low"
