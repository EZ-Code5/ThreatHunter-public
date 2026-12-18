"""The local Update domains action uses one worker, no scans and no outbound lookups."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient
from hth.app import create_app
from hth.collectors import COLLECTORS, dns_signatures, domains, threatscan
from hth.core import jobs, watchlist
from hth.core.models import CollectorContext
from hth.core.winapi import runner
from hth.intel.indicators import Indicator, upsert_many


def test_cache_only_updates_names_and_matches_without_scans(conn, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("A DNS update must not launch another scan or online lookup")

    for name in ("run", "collect_targets", "_scan_files", "_scan_processes", "_scan_network"):
        monkeypatch.setattr(threatscan, name, forbidden)
    monkeypatch.setattr(threatscan.yaraforge, "load_pack", forbidden)
    for kind in ("threatscan", "refresh", "audit", "feeds", "otx_domains"):
        monkeypatch.setitem(COLLECTORS, kind, forbidden)
    upsert_many(conn, [Indicator("domain", "bad.example", "test")])
    watchlist.add(conn, "domain", "watch.example")
    conn.execute(
        "INSERT INTO dns_history(name,resolved_ip,first_seen,last_seen)"
        " VALUES ('old.example','1.1.1.1','2000','2000')"
    )
    cache = [
        {"name": "old.example", "data": "8.8.8.8"},
        {"name": "bad.example"}, {"name": "bad.example"}, {"name": "watch.example"},
    ]

    def read(script):
        assert "Get-DnsClientCache" in script and "Get-WinEvent" not in script
        return json.dumps({"cache": cache, "cache_ok": True})

    ctx = CollectorContext(conn, None, {}, run_powershell=read)
    result = COLLECTORS["domain_update"](ctx, {})
    assert result.items == 3 and "2 new" in result.notes[0]
    assert len(result.findings) == 2
    assert all(item.scan_ref is None for item in result.findings)
    assert "0 new" in threatscan.update_domains(ctx, {}).notes[0]
    assert domains.stats(conn)["domains"] == 3
    assert conn.execute("SELECT COUNT(*) FROM scan_runs").fetchone()[0] == 0


@pytest.mark.parametrize("raw,partial", [
    (None, True), ("invalid json", True), ("{}", True),
    ('{"cache":[],"cache_ok":false}', True), ('{"cache":[],"cache_ok":true}', False),
])
def test_empty_or_unavailable_preserves_previous_history(conn, raw, partial):
    conn.execute(
        "INSERT INTO dns_history(name,resolved_ip,first_seen,last_seen)"
        " VALUES ('old.example','1.1.1.1','2000','2000')"
    )
    result = threatscan.update_domains(CollectorContext(conn, None, {}, run_powershell=lambda s: raw), {})
    assert bool(result.unavailable) == partial
    assert "History unchanged" in result.notes[0]
    assert conn.execute("SELECT last_seen FROM dns_history").fetchone()[0] == "2000"


def test_sysmon_needs_an_explicit_request_and_elevation(conn):
    scripts = []

    def read(script):
        scripts.append(script)
        return json.dumps({
            "cache": [], "cache_ok": True, "sysmon_readable": True,
            "sysmon": [{"name": "only.example", "data": "4.3.2.1"}],
        })

    ctx = CollectorContext(conn, None, {}, run_powershell=read)
    blocked = threatscan.update_domains(ctx, {"sysmon": True})
    assert blocked.unavailable and blocked.items == 0
    ctx.is_elevated = True
    assert threatscan.update_domains(ctx, {}).items == 0
    assert all("Get-WinEvent" not in script for script in scripts)
    result = threatscan.update_domains(ctx, {"sysmon": True})
    assert result.items == 1 and not result.unavailable
    assert "Get-WinEvent" in scripts[-1] and "Id = 22" in scripts[-1]
    assert "1 new" in result.notes[0]
    assert conn.execute("SELECT name FROM dns_history").fetchone()[0] == "only.example"


@pytest.fixture
def client(conn):
    conn.commit()
    token = "test-update-domains-session-0123456789"
    app = create_app(token=token)
    with TestClient(app, base_url="http://127.0.0.1:8765", follow_redirects=False) as web:
        assert web.get(f"/auth?t={token}").status_code == 303
        yield web


def post(web, elevated=False):
    return web.post("/jobs/domain_update", headers={"x-hth-csrf": web.app.state.security.csrf_token},
                    data={"elevated": "1"} if elevated else {})


def test_route_polls_and_refreshes_only_after_real_worker_finishes(conn, client, monkeypatch):
    calls = []
    monkeypatch.setattr(jobs, "spawn", lambda job_id, elevated: calls.append((job_id, elevated)))
    monkeypatch.setattr(jobs, "is_elevated", lambda: False)
    monkeypatch.setattr(runner, "run_powershell", lambda script: '{"cache":[{"name":"one.example"}]}')
    assert 'hx-post="/jobs/domain_update"' in client.get("/domains").text
    assert client.post("/jobs/domain_update").status_code == 403
    assert post(client).headers["HX-Refresh"] == "true"
    assert post(client).status_code == 204
    assert len(calls) == 1 and not calls[0][1]
    assert "Updating domains" in client.get("/domains").text
    assert "HX-Refresh" not in client.get("/domains/update/status").headers
    assert jobs.run_job(calls[0][0]) == 0
    assert client.get("/domains/update/status").headers["HX-Refresh"] == "true"
    body = client.get("/domains?days=0&q=one").text
    assert "one.example" in body and "1 domain observed" in body
    assert "1 new" in body and "Last completed DNS check" in body
    assert conn.execute("SELECT COUNT(*) FROM scan_runs").fetchone()[0] == 0
    assert conn.execute("SELECT state FROM jobs").fetchone()[0] == "done"


def test_button_keeps_multiple_apps_and_real_query_times(conn, client, monkeypatch):
    monkeypatch.setattr(jobs, "spawn", lambda job_id, elevated: jobs.run_job(job_id))
    monkeypatch.setattr(jobs, "is_elevated", lambda: True)
    first = {"name": "Shared.Example.", "image": r"C:\Apps\First.exe",
             "time": "2026-01-10T10:01:02.0000000-08:00", "record_id": "30"}
    second = dict(first, image=r"C:\Apps\Next.exe", time="2026-01-10T18:03:04Z", record_id="31")
    monkeypatch.setattr(runner, "run_powershell", lambda script: json.dumps({
        "cache": [{"name": "shared.example"}, {"name": "cache.example"}],
        "sysmon": [second, first, first, dict(first, time="bad"), dict(first, image="")],
        "sysmon_readable": True,
    }))
    for _ in range(2):
        assert post(client, True).status_code == 204
    page = client.get("/domains").text
    assert "Next.exe" in page and "Not recorded" in page
    assert "First.exe" not in page and "/domains/requests?name=shared.example" in page
    detail = client.get("/domains/requests?name=shared.example").text
    assert detail.index("Next.exe") < detail.index("First.exe")
    assert r"C:\Apps\First.exe" in detail and "10:01:02 AM" in detail
    assert "10:03:04 AM" in detail
    assert conn.execute("SELECT COUNT(*) FROM dns_requests").fetchone()[0] == 2
    assert conn.execute("SELECT COUNT(*) FROM scan_runs").fetchone()[0] == 0
    assert "Next.exe" not in client.get("/domains/requests?name=cache.example").text


def test_request_history_pagination_and_retention(conn, client):
    from datetime import UTC, datetime

    from hth.core import maintenance

    conn.executemany(
        "INSERT INTO dns_requests VALUES(NULL, 'sample.example', ?, ?, ?)",
        [(f"2026-01-01T00:00:{i:02d}+00:00", f"app{i}.exe", str(i)) for i in range(51)],
    )
    conn.commit()
    first = client.get("/domains/requests?name=sample.example").text
    assert "app50.exe" in first and "app0.exe" not in first and "Older" in first
    last = client.get("/domains/requests?name=sample.example&offset=50").text
    assert "app0.exe" in last and "Newer" in last
    assert maintenance.prune(conn, {}, now=datetime(2026, 2, 2, tzinfo=UTC))["dns_requests"] == 51


def test_cache_cannot_displace_request_or_supply_app(conn, monkeypatch):
    monkeypatch.setattr(threatscan, "MAX_DNS_ENTRIES", 1)
    event = {"name": "recorded.example", "image": "app.exe", "time": "2026-01-10T12:05:00Z"}
    ctx = CollectorContext(conn, None, {}, run_powershell=lambda script: json.dumps({
        "cache": [dict(event, name="cache.example")], "sysmon": [event],
    }))
    ctx.is_elevated = True
    assert threatscan.update_domains(ctx, {"sysmon": True}).items == 2
    apps = {row["name"]: row["app"] for row in domains.observed(conn)}
    assert apps == {"recorded.example": "app.exe", "cache.example": None}


def test_signature_button_uses_saved_and_new_paths_without_scan(conn, client, monkeypatch):
    image = r"C:\Apps\Browser.exe"
    calls = []
    monkeypatch.setattr(jobs, "spawn", lambda job_id, elevated: jobs.run_job(job_id))
    monkeypatch.setattr(jobs, "is_elevated", lambda: True)
    monkeypatch.setattr(dns_signatures, "_identity", lambda p: (1, 2, 3, 4))

    def read(script):
        if "Get-AuthenticodeSignature" in script:
            assert script.count(image) == 1
            calls.append(script)
            return json.dumps([{"path": image, "status": "Valid" if len(calls) == 1 else "NotSigned",
                                "subject": "CN=Example Corp" if len(calls) == 1 else None}])
        if "Get-WinEvent" in script:
            return json.dumps({"cache": [], "sysmon": [
                {"name": name, "image": image, "time": "2026-01-01T10:00:00Z"}
                for name in ("first.example", "second.example")
            ]})
        return '{"cache":[]}'

    monkeypatch.setattr(runner, "run_powershell", read)
    assert post(client, True).status_code == 204
    assert "Valid signature" in client.get("/domains").text
    detail = client.get("/domains/requests?name=first.example").text
    assert "Example Corp" in detail and "Checked " in detail
    assert post(client).status_code == 204
    assert len(calls) == 2
    assert "Unsigned" in client.get("/domains/requests?name=second.example").text
    assert "Example Corp" not in client.get("/domains").text
    assert conn.execute("SELECT COUNT(*) FROM scan_runs").fetchone()[0] == 0


@pytest.mark.parametrize("status,expected", [
    ("HashMismatch", "invalid"), ("NotTrusted", "untrusted"), ("Error", "unknown"),
])
def test_signature_failure_never_reuses_valid_verdict(conn, monkeypatch, status, expected):
    from hth.core import maintenance

    image = r"C:\Apps\Example.exe"
    conn.execute("INSERT INTO dns_requests VALUES(NULL,'example.org','2000',?,'1')", (image,))
    conn.execute("INSERT INTO dns_signatures(image,status,signer,checked_at)"
                 " VALUES(?,'valid','Old signer','2000')", (image,))
    monkeypatch.setattr(dns_signatures, "_identity", lambda p: (1, 2, 3, 4))
    ctx = CollectorContext(conn, None, {}, run_powershell=lambda s: json.dumps(
        [{"path": image, "status": status}]))
    dns_signatures.refresh(ctx)
    assert tuple(conn.execute("SELECT status, signer FROM dns_signatures").fetchone()) == (
        expected, None)
    maintenance.prune(conn, {})
    assert not conn.execute("SELECT 1 FROM dns_signatures").fetchone()


def test_requester_changed_during_check_is_unavailable(conn, monkeypatch):
    image = r"C:\Apps\Example.exe"
    conn.execute("INSERT INTO dns_requests VALUES(NULL,'example.org','2000',?,'1')", (image,))
    identities = iter([(1, 2, 3, 4), (1, 2, 3, 5)])
    monkeypatch.setattr(dns_signatures, "_identity", lambda p: next(identities))
    ctx = CollectorContext(conn, None, {}, run_powershell=lambda s: json.dumps(
        [{"path": image, "status": "Valid", "subject": "CN=Example"}]))
    dns_signatures.refresh(ctx)
    assert tuple(conn.execute("SELECT status, signer FROM dns_signatures").fetchone()) == (
        "unknown", None)


def test_requester_skips_nonlocal_and_ambiguous_paths():
    for image in (r"\\server\share\app.exe", r"C:\..\app.exe", "app.exe",
                  "C:\\Apps\\\u2019app.exe", r"C:\folder\app.exe:stream"):
        assert dns_signatures._identity(image) is None


def test_package_button_verifies_saved_requester_without_scan(conn, client, monkeypatch):
    root = r"C:\Program Files\WindowsApps\Example.App_1.0_x64__test"
    image = root + r"\Bin\Example.exe"
    conn.execute("INSERT INTO dns_requests VALUES(NULL,'example.org','2000',?,'1')", (image,))
    conn.commit()
    monkeypatch.setattr(jobs, "spawn", lambda job_id, elevated: jobs.run_job(job_id))
    monkeypatch.setattr(jobs, "is_elevated", lambda: False)
    monkeypatch.setattr(dns_signatures, "_identity", lambda p: (1, 2, 3, 4))
    file_status = "NotSigned"
    member = True

    def read(script):
        if "Get-AppxPackage" in script:
            assert "IsDevelopmentMode" in script and "SignerCertificate.Subject" in script
            return json.dumps({"root": root, "publisher": "CN=Example Publisher"})
        if "Get-AuthenticodeSignature" in script:
            return json.dumps({"path": image, "status": file_status})
        return '{"cache":[{"name":"example.org"}]}'

    monkeypatch.setattr(runner, "run_powershell", read)
    monkeypatch.setattr(dns_signatures, "validate_member", lambda r, p: member)
    assert post(client).status_code == 204
    assert "Package verified" in client.get("/domains").text
    detail = client.get("/domains/requests?name=example.org").text
    assert "Example Publisher" in detail and "File signature: Unsigned" in detail
    assert "Example.App_1.0_x64__test" in detail
    member = False
    assert post(client).status_code == 204
    assert "Package file mismatch" in client.get("/domains").text
    member = None
    assert post(client).status_code == 204
    assert "Package unverified" in client.get("/domains").text
    file_status = "HashMismatch"
    member = True
    assert post(client).status_code == 204
    page = client.get("/domains").text
    assert "Invalid signature" in page and "Package verified" not in page
    assert conn.execute("SELECT COUNT(*) FROM scan_runs").fetchone()[0] == 0


@pytest.mark.parametrize("response", ["null", "bad JSON", '{"root":"other","publisher":"CN=Fake"}'])
def test_registration_failure_cannot_validate_package(conn, monkeypatch, response):
    ctx = CollectorContext(conn, None, {}, run_powershell=lambda script: response)
    monkeypatch.setattr(dns_signatures, "_identity", lambda p: (1, 2, 3, 4))
    monkeypatch.setattr(dns_signatures, "validate_member",
                        lambda *args: pytest.fail("unregistered package"))
    assert dns_signatures._package(r"C:\Temp\MicrosoftStartFeedProvider.exe", ctx) is None
    result = dns_signatures._package(r"C:\WindowsApps\Example.App\Example.exe", ctx)
    assert result == ("Example.App", "unavailable", None)


def test_change_to_signed_map_clears_package_trust(conn, monkeypatch):
    root = r"C:\WindowsApps\Example.App"
    ctx = CollectorContext(conn, None, {}, run_powershell=lambda script: json.dumps(
        {"root": root, "publisher": "CN=Example"}))
    ids = iter([1, 2, 1, 3])
    monkeypatch.setattr(dns_signatures, "_identity", lambda p: next(ids))
    monkeypatch.setattr(dns_signatures, "validate_member", lambda r, p: True)
    assert dns_signatures._package(root + r"\App.exe", ctx) == ("Example.App", "unavailable", None)


def test_button_checks_replacement_without_trusting_missing_file(conn, client, monkeypatch):
    root = r"C:\Program Files\WindowsApps\Example.App_1.0.0.0_x64__publisher"
    old = root + r"\app\client.exe"
    current = old.replace("1.0.0.0", "2.0.0.0")
    roots = [root.replace("1.0.0.0", "2.0.0.0")]
    conn.execute("INSERT INTO dns_requests VALUES(NULL,'example.org','2000',?,'1')", (old,))
    conn.commit()
    monkeypatch.setattr(jobs, "spawn", lambda job_id, elevated: jobs.run_job(job_id))
    monkeypatch.setattr(jobs, "is_elevated", lambda: False)
    monkeypatch.setattr(dns_signatures, "_missing", lambda p: p == old)
    monkeypatch.setattr(dns_signatures, "_identity", lambda p: (1, 2, 3, 4) if p == current else None)

    def read(script):
        if "Get-AppxPackage" in script:
            return json.dumps({"roots": roots, "service": None, "office": []})
        if "Get-AuthenticodeSignature" in script:
            assert current in script and old not in script
            return json.dumps({"path": current, "status": "Valid", "subject": "CN=Example Co"})
        return '{"cache":[{"name":"example.org"}]}'

    monkeypatch.setattr(runner, "run_powershell", read)
    assert post(client).status_code == 204
    assert "Original file missing" in client.get("/domains").text
    detail = client.get("/domains/requests?name=example.org").text
    assert old in detail and current in detail and "Example Co" in detail
    assert "Separate file checked" in detail
    row = conn.execute(
        "SELECT status,signer,current_status,current_checked_at FROM dns_signatures"
    ).fetchone()
    assert tuple(row[:3]) == ("missing", None, "valid") and row[3]
    roots.clear()
    assert post(client).status_code == 204
    assert "Example Co" not in client.get("/domains/requests?name=example.org").text
    assert conn.execute("SELECT current_checked_at FROM dns_signatures").fetchone()[0] is None
    assert conn.execute("SELECT COUNT(*) FROM scan_runs").fetchone()[0] == 0


def test_migration_normalizes_unknown_process_and_adds_check_time(monkeypatch):
    import sqlite3

    from hth import db

    conn = sqlite3.connect(":memory:")
    files = db._migration_files()
    monkeypatch.setattr(db, "_migration_files", lambda: files[:34])
    assert db.migrate(conn) == 34
    conn.executemany(
        "INSERT INTO dns_requests(name,requested_at,image,record_id) VALUES(?,?,?,?)",
        [
            ("one.example", "2026-01-01T00:00:00+00:00", "unknown process", "1"),
            ("two.example", "2026-01-01T00:00:00+00:00", "<unknown process>", "2"),
            ("two.example", "2026-01-01T00:00:00+00:00", "Unknown Process", "2"),
        ],
    )
    conn.execute(
        "INSERT INTO dns_signatures(image,status,checked_at)"
        " VALUES('unknown process','unknown','2026-01-01T00:00:00+00:00')"
    )
    conn.commit()
    monkeypatch.setattr(db, "_migration_files", lambda: files)
    assert db.migrate(conn) == 36
    rows = conn.execute("SELECT name,image FROM dns_requests ORDER BY name").fetchall()
    assert rows == [("one.example", "<unknown process>"), ("two.example", "<unknown process>")]
    columns = [row[1] for row in conn.execute("PRAGMA table_info(dns_signatures)")]
    assert "current_checked_at" in columns
    assert conn.execute("SELECT COUNT(*) FROM dns_signatures").fetchone()[0] == 0


def test_unidentified_events_preserve_history_without_signature(conn, client, monkeypatch):
    monkeypatch.setattr(jobs, "spawn", lambda job_id, elevated: jobs.run_job(job_id))
    monkeypatch.setattr(jobs, "is_elevated", lambda: True)
    monkeypatch.setattr(runner, "run_powershell", lambda script: json.dumps({
        "cache": [], "sysmon": [{"name": "test.example", "image": "<unknown process>",
                                   "time": "2026-01-01T00:01:02Z"}],
    }))
    assert post(client, True).status_code == 204
    assert "Unidentified process" in client.get("/domains").text
    assert "Sysmon supplied no file path" in client.get("/domains/requests?name=test.example").text
    assert conn.execute("SELECT COUNT(*) FROM dns_signatures").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM dns_requests").fetchone()[0] == 1


def test_installed_match_requires_same_package_identity_or_office_service_version():
    find = dns_signatures._installed
    root = r"C:\WindowsApps\App_1.0.0.0_x64__publisher"
    other = root.replace("1.0", "2.0")
    old = root + r"\app\client.exe"
    for roots in ([other + "2"], [other.replace("x64", "arm")], [other, other.replace("2.", "3.")]):
        assert find(old, {"roots": roots}) is None
    assert find(r"C:\Temp\client.exe", {"roots": [other]}) is None
    base = r"C:\Program Files\Common Files\Microsoft Shared\ClickToRun"
    installed = base + r"\OfficeClickToRun.exe"
    staged = base + r"\Updates\16.0.123.456\OfficeClickToRun.exe"
    inventory = {
        "service": f'"{installed}" /service',
        "office": [{"path": installed, "version": "16.0.123.456"}],
    }
    assert find(staged, inventory) == (installed, "16.0.123.456")
    assert find(staged, dict(inventory, service=f'"{installed}"')) == (
        installed, "16.0.123.456")
    assert find(staged, dict(inventory, service=f'"{installed.lower()}" /service')) == (
        installed, "16.0.123.456")
    assert find(staged, dict(inventory, service=f'"{installed}" /other')) is None
    assert find(staged, dict(inventory, service=installed)) is None
    assert find(staged, dict(inventory, office=[
        {"path": installed, "version": "16.0.123.457"}])) is None
    assert find(staged, dict(inventory, office=[
        {"path": r"C:\Temp\OfficeClickToRun.exe", "version": "16.0.123.456"}])) is None
    base86 = r"C:\Program Files (x86)\Common Files\Microsoft Shared\ClickToRun"
    installed86 = base86 + r"\OfficeClickToRun.exe"
    staged86 = base86 + r"\Updates\16.0.123.456\OfficeClickToRun.exe"
    inventory86 = {
        "service": f'"{installed86}" /service',
        "office": [{"path": installed86, "version": "16.0.123.456"}],
    }
    assert find(staged86, inventory86) == (installed86, "16.0.123.456")


def test_partial_update_keeps_cache_when_sysmon_is_unavailable(conn, client, monkeypatch):
    monkeypatch.setattr(jobs, "spawn", lambda job_id, elevated: jobs.run_job(job_id))
    monkeypatch.setattr(jobs, "is_elevated", lambda: True)
    monkeypatch.setattr(runner, "run_powershell", lambda script: json.dumps({
        "cache": [{"name": "retained.example"}], "sysmon": [], "sysmon_readable": False,
    }))
    assert post(client, True).status_code == 204
    body = client.get("/domains").text
    assert "Partial" in body and "Sysmon DNS log unavailable" in body and "retained.example" in body
    assert domains.stats(conn)["last_scan"] is None


def test_declined_prompt_leaves_no_pending_job(conn, client, monkeypatch):
    import pywintypes
    import win32api

    def decline(*args):
        raise pywintypes.error(1223, "ShellExecute", "cancelled")

    monkeypatch.setattr(win32api, "ShellExecute", decline)
    assert post(client, True).status_code == 204
    assert jobs.active_job(conn, "domain_update") is None
    assert "Administrator approval was cancelled" in client.get("/domains").text
    assert conn.execute("SELECT COUNT(*) FROM scan_runs").fetchone()[0] == 0
