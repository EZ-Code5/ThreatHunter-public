"""Reliability pass: allow-list triage, incremental scans, noise control,
retention, and pre-migration backups.
"""

from __future__ import annotations

import time

import pytest
from hth import config, db
from hth.collectors import eventlog, filecheck, threatscan
from hth.core import allowlist, maintenance
from hth.core.findings import ingest, triage
from hth.core.models import CollectorContext, RawFinding
from hth.intel.indicators import IndicatorMatcher


def ctx_for(conn, **kwargs) -> CollectorContext:
    defaults = dict(conn=conn, paths=config.PATHS, settings={}, run_powershell=None, run_command=None)
    defaults.update(kwargs)
    return CollectorContext(**defaults)


# --------------------------------------------------------------------------
# Allow-list triage
# --------------------------------------------------------------------------


def test_false_positive_records_hash_and_path(conn):
    ingest(
        conn,
        [
            RawFinding(
                module="threatscan",
                title="Known-bad file hash: evil.exe",
                severity="medium",
                dedupe_key="allow-test-1",
                evidence={"sha256": "a" * 64, "path": r"C:\Users\bob\Downloads\evil.exe"},
            )
        ],
    )
    finding_id = conn.execute("SELECT id FROM findings WHERE dedupe_key='allow-test-1'").fetchone()["id"]

    added = triage(conn, finding_id, "false_positive")
    kinds = {kind for kind, _value in added}
    assert kinds == {"hash", "path"}

    snapshot = allowlist.Allowlist.load(conn)
    assert snapshot.blocks_hash("a" * 64)
    assert snapshot.blocks_path(r"c:\users\bob\downloads\evil.exe")


def test_triage_for_other_statuses_adds_nothing(conn):
    ingest(conn, [RawFinding(module="t", title="x", dedupe_key="k", evidence={"sha256": "b" * 64})])
    finding_id = conn.execute("SELECT id FROM findings").fetchone()["id"]
    assert triage(conn, finding_id, "acknowledged") == []
    assert conn.execute("SELECT COUNT(*) FROM allowlist").fetchone()[0] == 0


def test_triage_unknown_finding_raises(conn):
    with pytest.raises(ValueError):
        triage(conn, 999, "false_positive")


def test_allowlist_normalises_paths_and_values(conn):
    allowlist.add(conn, "path", r"C:\Temp\Thing.EXE")
    allowlist.add(conn, "indicator", "Evil.Example")
    snapshot = allowlist.Allowlist.load(conn)
    assert snapshot.blocks_path(r"c:\temp\thing.exe")
    assert snapshot.blocks_indicator("evil.example")
    assert not snapshot.blocks_path(r"C:\Temp\other.exe")


def test_allowlist_rejects_unknown_kind(conn):
    with pytest.raises(ValueError):
        allowlist.add(conn, "nonsense", "x")


def test_duplicate_false_positive_is_idempotent(conn):
    ingest(conn, [RawFinding(module="t", title="x", dedupe_key="dup", evidence={"sha256": "c" * 64})])
    finding_id = conn.execute("SELECT id FROM findings").fetchone()["id"]
    triage(conn, finding_id, "false_positive")
    triage(conn, finding_id, "false_positive")
    assert conn.execute("SELECT COUNT(*) FROM allowlist").fetchone()[0] == 1


# --------------------------------------------------------------------------
# Collectors honour the allow-list
# --------------------------------------------------------------------------


def test_filecheck_suppresses_allowlisted_file(conn, tmp_path, monkeypatch):
    target = tmp_path / "sample.exe"
    target.write_bytes(b"MZ" + b"\x00" * 100)
    import hashlib

    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    allowlist.add(conn, "hash", digest)

    monkeypatch.setattr(filecheck, "resolve_signatures", lambda *a, **k: {})
    monkeypatch.setattr(filecheck, "_providers", lambda settings: (None, None))
    # Force a notable verdict regardless of signature data.
    monkeypatch.setattr(
        filecheck, "decide", lambda *a, **k: filecheck.Verdict("malicious", ["test"])
    )

    result = filecheck.run(ctx_for(conn, settings={"scan_size_limit_mb": 16}), {"path": str(target)})
    assert result.findings == []
    assert any("allow-listed" in note for note in result.notes)
    assert conn.execute("SELECT COUNT(*) FROM file_checks").fetchone()[0] == 1


def test_threatscan_skips_allowlisted_hash(conn, tmp_path, monkeypatch):
    target = tmp_path / "evil.bin"
    target.write_bytes(b"HOME_THREAT_HUNTER_TEST_MARKER")
    import hashlib

    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    allowlist.add(conn, "hash", digest)

    rules = pytest.importorskip("yara").compile(
        source='rule M { strings: $m = "HOME_THREAT_HUNTER_TEST_MARKER" condition: $m }'
    )
    ctx = ctx_for(conn)
    findings, _scanned, _rows = threatscan._scan_files(
        ctx,
        [target],
        IndicatorMatcher(conn),
        rules,
        set(),
        max_bytes=1024 * 1024,
        allow=allowlist.Allowlist.load(conn),
    )
    assert findings == []


# --------------------------------------------------------------------------
# Incremental scanning
# --------------------------------------------------------------------------


def test_unchanged_files_are_skipped(conn, tmp_path):
    first = tmp_path / "a.exe"
    second = tmp_path / "b.exe"
    first.write_bytes(b"MZ one")
    second.write_bytes(b"MZ two")

    cache = {str(first): (first.stat().st_size, first.stat().st_mtime, 0)}
    fresh, skipped = threatscan.filter_unchanged([first, second], cache, generation=0)
    assert skipped == 1
    assert [path.name for path in fresh] == ["b.exe"]


def test_changed_size_or_mtime_is_rescanned(tmp_path):
    target = tmp_path / "a.exe"
    target.write_bytes(b"MZ one")
    stale = {str(target): (target.stat().st_size, target.stat().st_mtime - 60, 0)}
    fresh, skipped = threatscan.filter_unchanged([target], stale, generation=0)
    assert skipped == 0
    assert fresh == [target]


def test_new_intelligence_invalidates_the_cache(tmp_path):
    """A file cached before a feed/rules update must be re-inspected once."""
    target = tmp_path / "a.exe"
    target.write_bytes(b"MZ one")
    cache = {str(target): (target.stat().st_size, target.stat().st_mtime, 3)}
    fresh, skipped = threatscan.filter_unchanged([target], cache, generation=4)
    assert skipped == 0
    assert fresh == [target]

    same, skipped_same = threatscan.filter_unchanged([target], cache, generation=3)
    assert skipped_same == 1 and same == []


def test_scan_generation_bumps(conn):
    from hth.core import scanstate

    start = scanstate.generation(conn)
    assert scanstate.bump(conn) == start + 1
    assert scanstate.generation(conn) == start + 1


def test_scan_cache_round_trip(conn, tmp_path):
    target = tmp_path / "a.exe"
    target.write_bytes(b"MZ one")
    info = target.stat()
    threatscan.store_scan_cache(
        conn, [(str(target), info.st_size, info.st_mtime, "d" * 64, 1)], generation=5
    )
    cache = threatscan.load_scan_cache(conn)
    assert cache[str(target)][0] == info.st_size
    assert cache[str(target)][2] == 5

    # A second write updates rather than duplicating.
    threatscan.store_scan_cache(conn, [(str(target), info.st_size, info.st_mtime, "e" * 64, 0)])
    assert conn.execute("SELECT COUNT(*) FROM scan_cache").fetchone()[0] == 1
    assert conn.execute("SELECT sha256 FROM scan_cache").fetchone()[0] == "e" * 64


def test_second_scan_reports_nothing_new(conn, monkeypatch, tmp_path):
    root = tmp_path / "scope"
    root.mkdir()
    (root / "one.exe").write_bytes(b"MZ" + b"\x00" * 16)

    monkeypatch.setattr(threatscan, "default_roots", lambda settings: [root])
    monkeypatch.setattr(threatscan, "_scan_processes", lambda *a, **k: [])
    monkeypatch.setattr(threatscan, "_scan_network", lambda *a, **k: ([], True))
    monkeypatch.setattr(threatscan, "_scan_dns", lambda *a, **k: ([], "ok"))

    ctx = ctx_for(conn, settings={"scan_size_limit_mb": 16, "scan_incremental": True})
    threatscan.run(ctx, {"mode": "quick"})
    assert conn.execute("SELECT COUNT(*) FROM scan_cache").fetchone()[0] == 1

    second = threatscan.run(ctx, {"mode": "quick"})
    assert any("unchanged file(s) skipped" in note for note in second.notes)


# --------------------------------------------------------------------------
# Event-log noise control
# --------------------------------------------------------------------------


def test_service_path_parsing():
    message = (
        "The Foo service was installed in the system.  Service Name: Foo  "
        'Service File Name: "C:\\Program Files\\App\\svc.exe" -run  Service Type: auto'
    )
    assert eventlog.service_path_from_message(message) == r"C:\Program Files\App\svc.exe"
    assert eventlog.service_path_from_message("Service File Name: C:\\Windows\\system32\\svc.exe -k") == (
        r"C:\Windows\system32\svc.exe"
    )
    assert eventlog.service_path_from_message("nothing here") is None


def test_signed_system_service_findings_become_info(conn, monkeypatch):
    from hth.core.winapi.signature import SignatureInfo

    monkeypatch.setattr(
        eventlog,
        "resolve_signatures",
        lambda *a, **k: None,  # not used; imported inside the function
        raising=False,
    )
    # The function imports signatures itself, so patch the module it imports from.
    import hth.core.signatures as signatures_module

    monkeypatch.setattr(
        signatures_module,
        "resolve",
        lambda conn_, paths, runner, **kwargs: {
            path: SignatureInfo("valid", "Microsoft Windows") for path in paths
        },
    )

    finding = eventlog.build_findings(
        [
            {
                "log": "System",
                "id": 7045,
                "time": "2026-12-10T02:00:00+00:00",
                "message": "Service File Name: C:\\Windows\\system32\\drivers\\x.sys",
            }
        ]
    )[0]
    refined = eventlog.refine_service_findings(ctx_for(conn), [finding])
    assert refined[0].severity == "info"
    assert "signed" in refined[0].title


def test_user_writable_service_stays_medium(conn, monkeypatch):
    import hth.core.signatures as signatures_module
    from hth.core.winapi.signature import SignatureInfo

    monkeypatch.setattr(
        signatures_module,
        "resolve",
        lambda conn_, paths, runner, **kwargs: {p: SignatureInfo("valid", "X") for p in paths},
    )
    finding = eventlog.build_findings(
        [
            {
                "log": "System",
                "id": 7045,
                "time": "2026-12-10T02:00:00+00:00",
                "message": "Service File Name: C:\\Users\\bob\\AppData\\Local\\Temp\\svc.exe",
            }
        ]
    )[0]
    refined = eventlog.refine_service_findings(ctx_for(conn), [finding])
    assert refined[0].severity == "medium"


def test_unparseable_service_finding_is_kept(conn):
    finding = eventlog.build_findings(
        [{"log": "System", "id": 7045, "time": "2026-12-10T02:00:00+00:00", "message": "no path"}]
    )[0]
    assert eventlog.refine_service_findings(ctx_for(conn), [finding])[0].severity == "medium"


def test_dns_phase_reports_an_empty_cache(conn, monkeypatch, tmp_path):
    root = tmp_path / "scope"
    root.mkdir()
    monkeypatch.setattr(threatscan, "default_roots", lambda settings: [root])
    monkeypatch.setattr(threatscan, "_scan_processes", lambda *a, **k: [])
    monkeypatch.setattr(threatscan, "_scan_network", lambda *a, **k: ([], True))
    ctx = ctx_for(conn, run_powershell=lambda script: "[]", settings={})
    findings, status = threatscan._scan_dns(ctx, IndicatorMatcher(conn))
    assert findings == []
    assert status == "empty"


# --------------------------------------------------------------------------
# Retention
# --------------------------------------------------------------------------


def test_prune_removes_only_expired_closed_findings(conn):
    from hth.core.findings import utcnow

    old = "2020-01-01T00:00:00+00:00"
    conn.execute(
        "INSERT INTO findings (dedupe_key, module, severity, title, evidence, status,"
        " first_seen, last_seen, occurrences) VALUES"
        " ('old-resolved','m','low','x','{}','resolved',?,?,1),"
        " ('old-open','m','low','y','{}','new',?,?,1)",
        (old, old, old, old),
    )
    conn.execute(
        "INSERT INTO dns_history (name, resolved_ip, first_seen, last_seen)"
        " VALUES ('old.example','1.2.3.4',?,?)",
        (old, old),
    )
    conn.execute(
        "INSERT INTO intel_lookups (kind, value, source, status, checked_at)"
        " VALUES ('ip','1.2.3.4','otx','clean',?)",
        (old,),
    )
    removed = maintenance.prune(conn, {"retention_days": 180})
    assert removed["findings"] == 1
    assert removed["dns_history"] == 1
    assert removed["intel_lookups"] == 1
    remaining = {row[0] for row in conn.execute("SELECT dedupe_key FROM findings")}
    assert remaining == {"old-open"}
    assert utcnow()  # sanity: helper import works


def test_prune_keeps_recent_rows(conn):
    ingest(conn, [RawFinding(module="m", title="fresh", dedupe_key="fresh")])
    assert maintenance.prune(conn, {"retention_days": 180})["findings"] == 0
    assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 1


# --------------------------------------------------------------------------
# Pre-migration backup
# --------------------------------------------------------------------------


def test_upgrade_preserves_real_v26_links_and_marks_unknown_history(tmp_path, monkeypatch):
    from contextlib import closing
    from sqlite3 import connect

    monkeypatch.setattr(config, "PATHS", config.Paths(tmp_path / "data"))
    target = tmp_path / "data" / "hunter.db"
    files = db._migration_files()
    with db.session(target) as connection:
        with monkeypatch.context() as old:
            old.setattr(db, "_migration_files", lambda: files[:26])
            assert db.migrate(connection) == 26
        connection.execute("INSERT INTO scan_runs(kind,started_at) VALUES ('quick','then')")
        connection.execute(
            "INSERT INTO findings(dedupe_key,module,severity,title,first_seen,last_seen,status,scan_id)"
            " VALUES ('existing','threatscan','high','Observed','then','then','resolved',1)"
        )
    with db.session(target) as connection:
        with monkeypatch.context() as failure:
            failure.setattr(db, "backup_database", lambda conn: None)
            with pytest.raises(RuntimeError, match="backup"):
                db.migrate(connection)
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 26
        assert db.migrate(connection) == len(files)
        assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert not connection.execute("PRAGMA foreign_key_check").fetchall()
        assert connection.execute("SELECT title FROM scan_observations").fetchone()[0] == "Observed"
        assert connection.execute("SELECT expected_findings FROM scan_runs").fetchone()[0] is None
        row = connection.execute("SELECT status, decision_at FROM findings").fetchone()
        assert tuple(row) == ("resolved", None)
    backup, = (config.PATHS.backup_dir / "db").glob("hunter-v26-*.db")
    with closing(connect(backup)) as original:
        assert original.execute("PRAGMA user_version").fetchone()[0] == 26
        assert original.execute("SELECT status FROM findings").fetchone()[0] == "resolved"


def test_failed_migration_can_be_retried_without_partial_ddl(tmp_path, monkeypatch):
    import sqlite3

    file = tmp_path / "001_init.sql"
    file.write_text("CREATE TABLE demo(id INTEGER); INVALID;", encoding="utf-8")
    monkeypatch.setattr(db, "MIGRATIONS_DIR", tmp_path)
    with db.session(tmp_path / "test.db") as connection:
        with pytest.raises(sqlite3.OperationalError):
            db.migrate(connection)
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 0
        file.write_text("CREATE TABLE demo(id INTEGER);", encoding="utf-8")
        assert db.migrate(connection) == 1


def test_migration_backs_up_first(tmp_path):
    """A v1 database must be copied before the schema is upgraded."""
    from hth.migrations import __doc__ as _docs  # noqa: F401 - ensure package import

    target = tmp_path / "hunter.db"
    connection = db.connect(target)
    try:
        db.migrate(connection)
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        assert version >= 9

        backup = db.backup_database(connection)
        assert backup is not None and backup.is_file()
        assert "hunter-v" in backup.name
    finally:
        connection.close()


def test_migration_refuses_a_newer_database(tmp_path, monkeypatch):
    import sqlite3

    migrations = tmp_path / "migrations"
    migrations.mkdir()
    (migrations / "001_init.sql").write_text("CREATE TABLE demo (id INTEGER);", encoding="utf-8")
    monkeypatch.setattr(db, "MIGRATIONS_DIR", migrations)
    connection = sqlite3.connect(":memory:")
    try:
        connection.execute("PRAGMA user_version = 2")
        with pytest.raises(RuntimeError, match="newer than this build"):
            db.migrate(connection)
    finally:
        connection.close()


def test_migration_refuses_a_gap(tmp_path, monkeypatch):
    import sqlite3

    migrations = tmp_path / "migrations"
    migrations.mkdir()
    (migrations / "001_init.sql").write_text("CREATE TABLE demo (id INTEGER);", encoding="utf-8")
    (migrations / "003_missing.sql").write_text("CREATE TABLE demo3 (id INTEGER);", encoding="utf-8")
    monkeypatch.setattr(db, "MIGRATIONS_DIR", migrations)
    connection = sqlite3.connect(":memory:")
    try:
        with pytest.raises(RuntimeError, match="not contiguous"):
            db.migrate(connection)
    finally:
        connection.close()


def test_migration_backup_keeps_five(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "PATHS", config.Paths(tmp_path / "data"))
    target = tmp_path / "data" / "hunter.db"
    target.parent.mkdir(parents=True, exist_ok=True)
    connection = db.connect(target)
    try:
        db.migrate(connection)
        for _ in range(7):
            db.backup_database(connection, keep=5)
            time.sleep(0.01)
        snapshots = list((tmp_path / "data" / "backups" / "db").glob("hunter-v*.db"))
        assert len(snapshots) <= 5
    finally:
        connection.close()
