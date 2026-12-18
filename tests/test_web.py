"""HTTP layer: auth bootstrap, host/CSRF protection and page rendering."""

from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient
from hth import config, db
from hth.app import create_app
from hth.core import assistant
from hth.core.findings import ingest
from hth.core.incidents import build as build_incidents
from hth.core.models import RawFinding
from hth.security.session import SecurityContext

TOKEN = "test-token-0123456789abcdef0123456789"
PORT = 8765
BASE_URL = f"http://127.0.0.1:{PORT}"
CSRF = SecurityContext(token=TOKEN, port=PORT).csrf_token


@pytest.fixture()
def client():
    app = create_app(port=PORT, token=TOKEN)
    with TestClient(app, base_url=BASE_URL, follow_redirects=False) as test_client:
        yield test_client


@pytest.fixture()
def authed(client):
    response = client.get(f"/auth?t={TOKEN}")
    assert response.status_code == 303
    return client


def test_wrong_host_is_rejected(client):
    response = client.get("/", headers={"host": "evil.example"})
    assert response.status_code == 403


def test_unauthenticated_get_redirects_to_auth(client):
    response = client.get("/")
    assert response.status_code == 303
    assert response.headers["location"] == "/auth"


def test_auth_redirect_never_contains_the_token(client):
    """A local process opening the port must not receive the token."""
    response = client.get("/")
    assert TOKEN not in response.headers.get("location", "")
    assert TOKEN not in response.text


def test_auth_without_token_returns_instructions(client):
    response = client.get("/auth")
    assert response.status_code == 401
    assert "session.token" in response.text


def test_auth_redirects_to_a_safe_next_path(client):
    response = client.get(f"/auth?t={TOKEN}&next=/file-check")
    assert response.status_code == 303
    assert response.headers["location"] == "/file-check"


def test_auth_ignores_an_offsite_next_path(client):
    """No open redirect: only same-site relative paths are honoured."""
    for candidate in ("//evil.example/x", "https://evil.example", "/\\evil"):
        response = client.get(f"/auth?t={TOKEN}&next={candidate}")
        assert response.status_code == 303
        assert response.headers["location"] == "/", candidate


def test_invalid_token_is_rejected(client):
    assert client.get("/auth?t=not-the-token").status_code == 401


def test_static_assets_are_served_without_a_cookie(client):
    response = client.get("/static/app.css")
    assert response.status_code == 200
    assert "text/css" in response.headers["content-type"]


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/findings",
        "/triage",
        "/incidents",
        "/timeline",
        "/persistence",
        "/settings",
        "/audit",
        "/threat-scan",
        "/yara-rules",
        "/network",
        "/changes",
        "/accounts",
        "/event-logs",
        "/reports",
        "/file-check",
        "/cis",
        "/hardening",
        "/listeners",
        "/software",
        "/map",
        "/domains",
        "/watchlist",
        "/certificates",
        "/glossary",
        "/setup",
    ],
)
def test_pages_render(authed, path):
    response = authed.get(path)
    assert response.status_code == 200
    assert "Home Threat Hunter" in response.text


# --------------------------------------------------------------------------
# Dashboard filters, guidance and scan-run detail
# --------------------------------------------------------------------------


def test_dashboard_severity_cards_link_to_filtered_findings(authed):
    body = authed.get("/").text
    assert 'href="/findings?severity=medium&amp;status=open"' in body
    assert 'href="/findings?severity=high&amp;status=open"' in body
    assert 'href="/findings?status=new_24h"' in body
    assert authed.get("/findings?status=new_24h&days=").status_code == 200
    assert authed.get("/findings/export?format=json&status=open&days=").status_code == 200
    assert 'href="/cis"' in body


def test_findings_page_explains_llmnr(authed):
    with db.session() as conn:
        ingest(
            conn,
            [
                RawFinding(
                    module="security_baseline",
                    title="LLMNR is enabled",
                    dedupe_key="llmnr-web-test",
                    severity="low",
                    evidence={"check": "llmnr_disabled"},
                    guidance_key="llmnr_disabled",
                )
            ],
        )
    body = authed.get("/findings").text
    assert "What this is &amp; how to fix it" in body
    assert "Multicast Name Resolution" in body
    assert "EnableMulticast" in body
    assert "Turn off multicast name resolution" in body


def test_findings_days_filter_applies_to_page_and_export(authed):
    with db.session() as conn:
        ingest(
            conn,
            [
                RawFinding(
                    module="defender",
                    title="Recent finding",
                    dedupe_key="days-recent",
                    severity="low",
                    evidence={},
                ),
                RawFinding(
                    module="defender",
                    title="Old finding",
                    dedupe_key="days-old",
                    severity="low",
                    evidence={},
                ),
            ],
        )
        conn.execute(
            "UPDATE findings SET last_seen = '2020-01-01T00:00:00+00:00'"
            " WHERE dedupe_key = 'days-old'"
        )
    body = authed.get("/findings?days=7").text
    assert "Recent finding" in body
    assert "Old finding" not in body
    export = authed.get("/findings/export?format=csv&days=7").text
    assert "Recent finding" in export
    assert "Old finding" not in export
    assert 'name="days"' in authed.get("/findings").text


def test_findings_rejects_an_out_of_range_day_window(authed):
    response = authed.get("/findings?days=999")
    assert response.status_code == 204
    assert "error=" in response.headers["hx-redirect"]
    assert authed.get("/findings/export?days=999").status_code == 400


def test_guidance_is_found_for_old_findings_without_a_key(authed):
    """Rows created before the guidance column must still explain themselves."""
    with db.session() as conn:
        ingest(
            conn,
            [
                RawFinding(
                    module="security_baseline",
                    title="LLMNR is enabled",
                    dedupe_key="llmnr-legacy-test",
                    severity="low",
                    evidence={"check": "llmnr_disabled"},
                    entity_ref="llmnr_disabled",
                )
            ],
        )
        conn.execute("UPDATE findings SET guidance_key = NULL WHERE dedupe_key = 'llmnr-legacy-test'")

    body = authed.get("/findings").text
    assert "Multicast Name Resolution" in body


def test_scan_run_page_shows_detail(authed):
    with db.session() as conn:
        conn.execute(
            "INSERT INTO scan_runs (kind, started_at, finished_at, state, files_seen,"
            " files_scanned, notes, unavailable) VALUES (?, ?, ?, 'done', 120, 118, ?, ?)",
            (
                "threatscan-quick",
                "2026-12-12T01:00:00+00:00",
                "2026-12-12T01:02:00+00:00",
                '["118 unchanged files skipped", "quick scan: 118 files, 0 findings"]',
                '["DNS cache (Get-DnsClientCache unavailable)"]',
            ),
        )
        run_id = conn.execute("SELECT MAX(id) FROM scan_runs").fetchone()[0]

    body = authed.get(f"/threat-scan/runs/{run_id}").text
    assert f"Scan run #{run_id}" in body
    assert "118 unchanged files skipped" in body
    assert "Get-DnsClientCache unavailable" in body
    assert "Files inspected" in body


def test_scan_run_page_404(authed):
    assert authed.get("/threat-scan/runs/999999").status_code == 404


def test_threat_scan_page_links_to_runs(authed):
    with db.session() as conn:
        conn.execute(
            "INSERT INTO scan_runs (kind, started_at, state, files_seen, files_scanned)"
            " VALUES ('threatscan-quick', '2026-12-12T01:00:00+00:00', 'done', 1, 1)"
        )
    body = authed.get("/threat-scan").text
    assert "threat-scan/runs/" in body


def test_threat_scan_summary_cards_link_to_the_lists(authed):
    body = authed.get("/threat-scan").text
    assert 'href="/yara-rules"' in body
    assert 'href="/domains"' in body


def test_yara_rules_page_search_and_paging(authed):
    with db.session() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO yara_rules (name, namespace, tags, enabled, matches)"
            " VALUES ('HTH_Alpha', 'test', '[\"alpha\"]', 1, 2),"
            " ('HTH_Beta', 'test', '[\"beta\"]', 1, 0)"
        )
    body = authed.get("/yara-rules").text
    assert "HTH_Alpha" in body and "HTH_Beta" in body
    filtered = authed.get("/yara-rules?q=alpha").text
    assert "HTH_Alpha" in filtered
    assert "HTH_Beta" not in filtered
    matched = authed.get("/yara-rules?matched=1").text
    assert "HTH_Alpha" in matched
    assert "HTH_Beta" not in matched


# --------------------------------------------------------------------------
# Search, run attribution and the progress bar
# --------------------------------------------------------------------------


def test_file_check_history_marks_missing_files(authed, tmp_path):
    """A past result for a file that no longer exists must say so."""
    gone = tmp_path / "gone.ps1"
    gone.write_bytes(b"Write-Host hi")
    with db.session() as conn:
        conn.execute(
            "INSERT INTO file_checks (path, size, filetype, verdict, created_at)"
            " VALUES (?, 12, 'script (PowerShell)', 'suspicious', '2026-12-11T16:43:11+00:00')",
            (str(gone),),
        )
    gone.unlink()

    body = authed.get("/file-check").text
    assert "past result" in body
    assert "the file no longer exists" in body
    assert "missing" in body


def test_file_check_history_for_an_existing_file_has_no_missing_banner(authed, tmp_path):
    target = tmp_path / "here.ps1"
    target.write_bytes(b"Write-Host hi")
    with db.session() as conn:
        conn.execute(
            "INSERT INTO file_checks (path, size, filetype, verdict, created_at)"
            " VALUES (?, 12, 'script (PowerShell)', 'clean', '2026-12-11T16:43:11+00:00')",
            (str(target),),
        )
    body = authed.get("/file-check").text
    assert "the file no longer exists" not in body


def test_findings_search_matches_evidence(authed):
    with db.session() as conn:
        ingest(
            conn,
            [
                RawFinding(
                    module="threatscan",
                    title="YARA rule matched: ClientSetup.exe",
                    dedupe_key="search-hint-1",
                    severity="medium",
                    evidence={"rules": ["DITEKSHEN_INDICATOR_RMM_Connectwise_Screenconnect"]},
                ),
                RawFinding(
                    module="persistence",
                    title="Unrelated thing",
                    dedupe_key="search-hint-2",
                    severity="low",
                    evidence={},
                ),
            ],
        )

    body = authed.get("/findings?q=connectwise").text
    assert "ClientSetup.exe" in body
    assert "Unrelated thing" not in body

    assert "No findings match this filter" in authed.get("/findings?q=zzz-none").text


def test_scan_run_page_shows_only_its_own_findings(authed):
    with db.session() as conn:
        conn.execute(
            "INSERT INTO scan_runs (kind, started_at, finished_at, state) VALUES"
            " ('threatscan-quick', '2026-12-12T05:00:00+00:00', '2026-12-12T05:01:00+00:00', 'done')"
        )
        run_a = conn.execute("SELECT MAX(id) FROM scan_runs").fetchone()[0]
        conn.execute(
            "INSERT INTO scan_runs (kind, started_at, finished_at, state) VALUES"
            " ('threatscan-quick', '2026-12-12T06:00:00+00:00', '2026-12-12T06:01:00+00:00', 'done')"
        )
        run_b = conn.execute("SELECT MAX(id) FROM scan_runs").fetchone()[0]
        ingest(
            conn,
            [
                RawFinding(
                    module="threatscan",
                    title="Found by run A",
                    dedupe_key="run-attribution-a",
                    severity="medium",
                    scan_ref=run_a,
                )
            ],
        )

    assert "Found by run A" in authed.get(f"/threat-scan/runs/{run_a}").text
    assert "Found by run A" not in authed.get(f"/threat-scan/runs/{run_b}").text


def test_threat_scan_page_renders_a_progress_bar(authed):
    with db.session() as conn:
        conn.execute(
            "INSERT INTO jobs (kind, params, state, progress, total, message, created_at)"
            " VALUES ('threatscan', '{}', 'running', 33, 100, 'Scanning files (330/1000)', 'now')"
        )
    body = authed.get("/threat-scan").text
    assert "progress-bar" in body
    assert ">33%" in body
    assert "Scanning files (330/1000)" in body
    assert "every 1500ms" in body


# --------------------------------------------------------------------------
# ATT&CK tags and exports
# --------------------------------------------------------------------------


def seed_run_key_finding(conn):
    ingest(
        conn,
        [
            RawFinding(
                module="persistence",
                title="New auto-start entry: test.exe",
                dedupe_key="attack-export-1",
                severity="low",
                evidence={"location": "run", "name": "test.exe", "path": "C:\\x\\test.exe"},
                guidance_key="new_entry",
            )
        ],
    )


def test_findings_show_attack_techniques(authed):
    with db.session() as conn:
        seed_run_key_finding(conn)
    body = authed.get("/findings").text
    assert "T1547.001" in body
    assert "Registry Run Keys" in body


def test_export_csv(authed):
    with db.session() as conn:
        seed_run_key_finding(conn)
    response = authed.get("/findings/export?format=csv")
    assert response.status_code == 200
    assert "text/csv" in response.headers["content-type"]
    assert "findings.csv" in response.headers["content-disposition"]
    assert response.text.splitlines()[0].startswith("id,severity,module,status,title")
    assert "T1547.001" in response.text


def test_export_json(authed):
    import json as jsonlib

    with db.session() as conn:
        seed_run_key_finding(conn)
    response = authed.get("/findings/export?format=json")
    assert response.status_code == 200
    assert "application/json" in response.headers["content-type"]
    assert "findings.json" in response.headers["content-disposition"]

    records = jsonlib.loads(response.text)
    record = next(item for item in records if item["module"] == "persistence")
    assert record["attack"] == "T1547.001"
    assert isinstance(record["evidence"], dict)
    assert record["first_seen_utc"]


def test_export_respects_filters(authed):
    import json as jsonlib

    with db.session() as conn:
        seed_run_key_finding(conn)
        ingest(
            conn,
            [
                RawFinding(
                    module="test",
                    title="a high finding",
                    dedupe_key="attack-export-high",
                    severity="high",
                    escalate=True,
                )
            ],
        )
    records = jsonlib.loads(authed.get("/findings/export?format=json&severity=high").text)
    assert records and all(item["severity"] == "high" for item in records)


# --------------------------------------------------------------------------
# Evidence drawer and glossary
# --------------------------------------------------------------------------


def test_findings_page_has_a_drawer_trigger(authed):
    with db.session() as conn:
        seed_run_key_finding(conn)
    body = authed.get("/findings").text
    assert 'id="drawer"' in body
    assert 'hx-target="#drawer-body"' in body
    assert "plain-English glossary" in body


def test_finding_panel_returns_evidence(authed):
    with db.session() as conn:
        seed_run_key_finding(conn)
        finding_id = conn.execute(
            "SELECT id FROM findings WHERE dedupe_key = 'attack-export-1'"
        ).fetchone()["id"]
    response = authed.get(f"/findings/{finding_id}/panel")
    assert response.status_code == 200
    assert "New auto-start entry" in response.text
    assert "Evidence" in response.text
    assert "T1547.001" in response.text


def test_finding_panel_404(authed):
    assert authed.get("/findings/999999/panel").status_code == 404


def test_explain_finding_is_soft_when_ai_is_off(authed):
    with db.session() as conn:
        seed_run_key_finding(conn)
        finding_id = conn.execute(
            "SELECT id FROM findings WHERE dedupe_key = 'attack-export-1'"
        ).fetchone()["id"]
    response = authed.post(
        f"/findings/{finding_id}/explain", headers={"x-hth-csrf": CSRF}
    )
    assert response.status_code == 200
    assert "Local AI" in response.text


def test_triage_explain_is_soft_when_ai_is_off(authed):
    with db.session() as conn:
        seed_run_key_finding(conn)
        finding_id = conn.execute(
            "SELECT id FROM findings WHERE dedupe_key = 'attack-export-1'"
        ).fetchone()["id"]
    response = authed.post(
        "/triage/explain",
        data={"ids": str(finding_id)},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 200
    assert "Local AI" in response.text


def test_ai_settings_reject_a_remote_endpoint(authed):
    response = authed.post(
        "/settings/ai",
        data={"ai_enabled": "on", "ai_base_url": "https://example.com/v1"},
        headers={"x-hth-csrf": CSRF},
    )
    assert "error=" in response.headers["hx-redirect"]
    assert "loopback" in response.headers["hx-redirect"]


def enable_local_ai(conn, url="http://127.0.0.1:9999/v1"):
    for key, value in (("ai_enabled", "1"), ("ai_base_url", url), ("ai_model", "qwen4")):
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )


def test_ai_brief_is_soft_when_ai_is_off(authed):
    response = authed.post("/ai/brief", headers={"x-hth-csrf": CSRF})
    assert response.status_code == 200
    assert "Local AI unavailable" in response.text
    assert "Traceback" not in response.text


def test_ai_filter_is_soft_when_ai_is_off(authed):
    response = authed.post(
        "/findings/ai-filter",
        data={"question": "medium browser findings"},
        headers={"x-hth-csrf": CSRF},
    )
    assert "error=" in response.headers["hx-redirect"]
    assert "Local%20AI%20is%20off" in response.headers["hx-redirect"]


def test_ask_finding_is_soft_when_ai_is_off(authed):
    with db.session() as conn:
        seed_run_key_finding(conn)
        finding_id = conn.execute(
            "SELECT id FROM findings WHERE dedupe_key = 'attack-export-1'"
        ).fetchone()["id"]
    response = authed.post(
        f"/findings/{finding_id}/ask",
        data={"question": "Is this normal?"},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 200
    assert "Local AI unavailable" in response.text
    assert "Traceback" not in response.text


def test_dashboard_and_findings_show_ai_tools_only_when_enabled(authed):
    with db.session() as conn:
        seed_run_key_finding(conn)
        finding_id = conn.execute(
            "SELECT id FROM findings WHERE dedupe_key = 'attack-export-1'"
        ).fetchone()["id"]
    assert "Today's brief" not in authed.get("/").text
    assert "Apply AI filter" not in authed.get("/findings").text
    assert "Ask locally" not in authed.get(f"/findings/{finding_id}/panel").text
    with db.session() as conn:
        enable_local_ai(conn)
    assert "Today's brief" in authed.get("/").text
    assert "What changed since yesterday" in authed.get("/").text
    assert "Ask about this PC" in authed.get("/").text
    assert "Biggest risk" in authed.get("/").text
    assert "Apply AI filter" in authed.get("/findings").text
    assert "Ask group locally" in authed.get("/triage").text
    panel = authed.get(f"/findings/{finding_id}/panel").text
    assert "Ask locally" in panel
    assert "Benign vs malicious" in panel
    assert "What to check next" in panel


def test_new_ai_actions_are_soft_when_ai_is_off(authed):
    with db.session() as conn:
        conn.execute(
            "INSERT INTO findings (dedupe_key, module, severity, title, description,"
            " evidence, entity_ref, status, first_seen, last_seen, occurrences)"
            " VALUES ('ai-yara-soft', 'threatscan', 'low', 'YARA match', 'd', ?, 'x',"
            " 'new', 'now', 'now', 1)",
            ('{"rules": ["HTH_Soft_Rule"], "path": "C:\\\\x\\\\sample.exe"}',),
        )
        finding_id = conn.execute(
            "SELECT id FROM findings WHERE dedupe_key = 'ai-yara-soft'"
        ).fetchone()["id"]
    changes = authed.post("/ai/changes", headers={"x-hth-csrf": CSRF})
    assert changes.status_code == 200
    assert "Local AI unavailable" in changes.text
    group = authed.post(
        "/triage/ask",
        data={"ids": str(finding_id), "question": "Is this normal?"},
        headers={"x-hth-csrf": CSRF},
    )
    assert group.status_code == 200
    assert "Local AI unavailable" in group.text
    yara = authed.post(
        f"/findings/{finding_id}/explain-yara", headers={"x-hth-csrf": CSRF}
    )
    assert yara.status_code == 200
    assert "Local AI unavailable" in yara.text


def test_yara_explain_button_appears_for_a_rule_match(authed):
    with db.session() as conn:
        conn.execute(
            "INSERT INTO findings (dedupe_key, module, severity, title, description,"
            " evidence, entity_ref, status, first_seen, last_seen, occurrences)"
            " VALUES ('ai-yara-button', 'threatscan', 'low', 'YARA match', 'd', ?, 'x',"
            " 'new', 'now', 'now', 1)",
            ('{"rules": ["HTH_Button_Rule"], "path": "C:\\\\x\\\\sample.exe"}',),
        )
        finding_id = conn.execute(
            "SELECT id FROM findings WHERE dedupe_key = 'ai-yara-button'"
        ).fetchone()["id"]
        enable_local_ai(conn)
    panel = authed.get(f"/findings/{finding_id}/panel").text
    assert "Explain matched YARA rule" in panel
    assert "HTH_Button_Rule" in panel


def test_timeline_and_incidents_show_ai_actions_when_enabled(authed):
    with db.session() as conn:
        for key, title, module in (
            ("inc-one", "Service installed", "eventlog"),
            ("inc-two", "File association changed", "security_baseline"),
        ):
            conn.execute(
                "INSERT INTO findings (dedupe_key, module, severity, title, description,"
                " evidence, entity_ref, status, first_seen, last_seen, occurrences)"
                " VALUES (?, ?, 'low', ?, 'd', ?, 'x', 'new', 'now', 'now', 1)",
                (key, module, title, '{"path": "C:\\\\Tools\\\\evil.exe"}'),
            )
        enable_local_ai(conn)
    timeline = authed.get("/timeline").text
    assert "Unusual activity" in timeline
    assert "Explain unusual activity locally" in timeline
    incidents = authed.get("/incidents").text
    assert "Service installed" in incidents
    assert "Explain incident locally" in incidents


def test_incident_detail_page_and_expected_entity(authed):
    with db.session() as conn:
        for key, title, module in (
            ("detail-one", "Service installed", "eventlog"),
            ("detail-two", "File association changed", "security_baseline"),
        ):
            conn.execute(
                "INSERT INTO findings (dedupe_key, module, severity, title, description,"
                " evidence, entity_ref, status, first_seen, last_seen, occurrences)"
                " VALUES (?, ?, 'low', ?, 'd', ?, 'x', 'new', 'now', 'now', 1)",
                (key, module, title, '{"path": "C:\\\\Tools\\\\evil.exe"}'),
            )
        conn.execute(
            "INSERT INTO jobs (kind, state, created_at, started_at, finished_at, message)"
            " VALUES ('audit', 'done', 'now', 'now', 'now', 'audit complete')"
        )
    with db.session() as conn:
        clusters = build_incidents(conn)
    incident = clusters[0]
    detail = authed.get(f"/incidents/{incident['id']}")
    assert detail.status_code == 200
    assert "Incident timeline" in detail.text
    assert "audit: done" in detail.text
    assert "What should I check first?" in detail.text
    assert "Which evidence is weakest?" in detail.text
    entity = incident["shared"][0]
    ignored = authed.post(
        "/incidents/ignore", data={"entity": entity}, headers={"x-hth-csrf": CSRF}
    )
    assert ignored.status_code == 204
    assert "Service installed" not in authed.get("/incidents").text


def test_ask_ai_icons_in_findings_yara_and_event_logs(authed):
    with db.session() as conn:
        seed_run_key_finding(conn)
        conn.execute(
            "INSERT OR REPLACE INTO yara_rules (name, namespace, tags, enabled, matches)"
            " VALUES ('HTH_AI_Icon', 'test', '[\"ransomware\"]', 1, 0)"
        )
        conn.execute(
            "INSERT INTO findings (dedupe_key, module, severity, title, description,"
            " evidence, entity_ref, status, first_seen, last_seen, occurrences)"
            " VALUES ('event-ai-icon', 'eventlog', 'low', 'Event log finding', 'd', '{}',"
            " 'x', 'new', 'now', 'now', 1)"
        )
        conn.execute(
            "INSERT INTO dns_history (name, resolved_ip, first_seen, last_seen)"
            " VALUES ('icon.example', '203.0.113.5',"
            " strftime('%Y-%m-%dT%H:%M:%S+00:00','now'),"
            " strftime('%Y-%m-%dT%H:%M:%S+00:00','now'))"
        )
        conn.execute(
            "INSERT INTO software (package_id, name, installed, available, source,"
            " first_seen, last_seen) VALUES ('HTH.Icon', 'Icon App', '1.0', '1.1',"
            " 'winget', 'now', 'now')"
        )
        conn.execute(
            "INSERT INTO certificates (store, thumbprint, subject, issuer, not_after,"
            " first_seen, last_seen, present, baseline) VALUES ('Root', 'abc123',"
            " 'CN=Icon', 'CN=Issuer', '2030-01-01', 'now', 'now', 1, 0)"
        )
        conn.execute(
            "INSERT INTO software_updates (package_id, name, state, output, started_at, finished_at)"
            " VALUES ('HTH.Icon', 'Icon App', 'failed', 'winget error', 'now', 'now')"
        )
        conn.execute(
            "INSERT INTO software_uninstalls (package_id, name, state, output, started_at, finished_at)"
            " VALUES ('HTH.Icon', 'Icon App', 'done', 'removed', 'now', 'now')"
        )
        enable_local_ai(conn)
    assert "Ask local AI about this finding" in authed.get("/findings").text
    assert "Ask AI" in authed.get("/yara-rules").text
    assert "T1486" in authed.get("/yara-rules").text
    assert "Ask local AI about this event finding" in authed.get("/event-logs").text
    assert "Ask local AI about this domain" in authed.get("/domains").text
    assert "Ask local AI about this package" in authed.get("/software").text
    assert "Ask local AI about this certificate" in authed.get("/certificates").text
    assert "Ask local AI about this update" in authed.get("/software").text
    assert "Ask local AI about this uninstall" in authed.get("/software").text
    assert "Ask local AI about this event" in authed.get("/timeline").text
    assert 'id="ai-progress"' in authed.get("/").text


def test_event_logs_page_shows_last_forensics_job(authed):
    with db.session() as conn:
        cursor = conn.execute(
            "INSERT INTO jobs (kind, params, state, progress, total, message, created_at)"
            " VALUES ('forensics', '{}', 'partial', 3, 3,"
            " 'forensics: 0 item(s) · Amcache needs administrator rights', 'now')"
        )
        job_id = cursor.lastrowid
    try:
        body = authed.get("/event-logs").text
        assert "Last execution-history job: partial" in body
        assert "Amcache needs administrator rights" in body
    finally:
        with db.session() as conn:
            conn.execute("DELETE FROM jobs WHERE id = ?", (job_id,))


def test_dashboard_shows_system_protection_tile(authed):
    from hth.collectors.common import upsert_state

    with db.session() as conn:
        upsert_state(
            conn,
            "system_restore_enabled",
            "restore_health",
            "ok",
            {"enabled": True, "note": "System Restore is enabled (registry)"},
        )
        upsert_state(
            conn,
            "vss_service",
            "restore_health",
            "ok",
            {"state": "Running", "start_type": "Manual", "note": "VSS service Running (Manual)"},
        )
        upsert_state(
            conn,
            "shadow_storage",
            "restore_health",
            "ok",
            {
                "used": 1024**3,
                "max": 4 * 1024**3,
                "count": 1,
                "note": "1.0 GiB used of 4.0 GiB across 1 volume(s)",
            },
        )
        upsert_state(
            conn,
            "latest_restore_point",
            "restore_health",
            "unavailable",
            {"note": "needs administrator rights (access denied)"},
        )
    try:
        body = authed.get("/").text
        assert "Restore health" in body
        assert "Restore: Enabled" in body
        assert "Running (Manual)" in body
        assert "1.0 GiB / 4.0 GiB" in body
        assert "Latest restore point:" in body
        assert "Unavailable" in body
        assert "needs administrator rights (access denied)" in body
    finally:
        with db.session() as conn:
            conn.execute("DELETE FROM security_state WHERE area = 'restore_health'")


def test_dashboard_shows_patch_posture_tile(authed):
    from hth.collectors.common import upsert_state

    with db.session() as conn:
        upsert_state(
            conn,
            "windows_build",
            "patch_posture",
            "ok",
            {
                "product": "Windows 11 Pro",
                "display": "26H2",
                "build": 26300,
                "ubr": 10251,
                "note": "Windows 11 Pro 26H2 (build 26300.10251)",
            },
        )
        upsert_state(
            conn,
            "latest_update",
            "patch_posture",
            "ok",
            {
                "id": "KB5143579",
                "installed": "2026-12-12T00:00:00.0000000",
                "description": "Security Update",
                "note": "KB5143579 (Security Update) installed 12 Dec 2026",
            },
        )
        upsert_state(
            conn,
            "pending_reboot",
            "patch_posture",
            "info",
            {"pending": True, "reasons": ["Pending file renames"], "note": "Pending reboot (Pending file renames)"},
        )
        upsert_state(
            conn,
            "windows_update_service",
            "patch_posture",
            "unavailable",
            {"note": "needs administrator rights (access denied)"},
        )
    try:
        body = authed.get("/").text
        assert "Patch posture" in body
        assert "Windows 11 Pro 26H2 (26300.10251)" in body
        assert "KB5143579 (12 Dec 2026)" in body
        assert "Pending (Pending file renames)" in body
        assert "needs administrator rights (access denied)" in body
    finally:
        with db.session() as conn:
            conn.execute("DELETE FROM security_state WHERE area = 'patch_posture'")


def test_domain_reputation_route_is_soft_without_a_key(authed, monkeypatch):
    monkeypatch.setattr("hth.web.routes.secrets.get_secret", lambda name: None)
    response = authed.post(
        "/domains/reputation",
        data={"name": "example.test"},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 204
    assert "VirusTotal%20API%20key" in response.headers["hx-redirect"]


def test_domain_reputation_route_reports_a_cached_result(authed, monkeypatch):
    monkeypatch.setattr(
        "hth.web.routes.secrets.get_secret",
        lambda name: "key" if name == "virustotal_api_key" else None,
    )
    monkeypatch.setattr(
        "hth.web.routes.domain_reputation.lookup",
        lambda conn, name, vt: {
            "status": "found",
            "positives": 3,
            "total": 70,
            "summary": "3/70 engines",
            "checked_at": "now",
            "error": None,
        },
    )
    response = authed.post(
        "/domains/reputation",
        data={"name": "example.test"},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 204
    assert "VirusTotal" in response.headers["hx-redirect"]
    assert "3/70" in response.headers["hx-redirect"]


def test_anomaly_explanation_is_soft_when_ai_is_off(authed):
    with db.session() as conn:
        config.set_setting(conn, "ai_enabled", False)
    response = authed.post("/ai/anomalies", headers={"x-hth-csrf": CSRF})
    assert response.status_code == 200
    assert "Local AI unavailable" in response.text


def test_posture_answer_is_soft_when_ai_is_off(authed):
    with db.session() as conn:
        config.set_setting(conn, "ai_enabled", False)
    response = authed.post(
        "/ai/posture",
        data={"question": "What is my biggest risk?"},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 200
    assert "Local AI unavailable" in response.text


def test_context_panels_offer_kind_specific_prompts(authed):
    with db.session() as conn:
        enable_local_ai(conn)
    domain = authed.get("/ai/context/panel?kind=domain&key=example.test").text
    assert "What do we know?" in domain
    certificate = authed.get(
        "/ai/context/panel?kind=certificate&key=abc123"
    ).text
    assert "Who issued it?" in certificate
    software = authed.get("/ai/context/panel?kind=software&key=Test.App").text
    assert "Version and update" in software
    with db.session() as conn:
        conn.execute(
            "INSERT INTO software_updates (package_id, name, state, output, started_at, finished_at)"
            " VALUES ('Test.App', 'Test App', 'failed', 'error', 'now', 'now')"
        )
        history_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
    history = authed.get(
        f"/ai/context/panel?kind=software_update&key={history_id}"
    ).text
    assert "What happened?" in history


def test_slow_ai_answer_has_copy_and_spinner_contract(authed, monkeypatch):
    with db.session() as conn:
        seed_run_key_finding(conn)
        finding_id = conn.execute(
            "SELECT id FROM findings WHERE dedupe_key = 'attack-export-1'"
        ).fetchone()["id"]
        enable_local_ai(conn)

    panel = authed.get(
        f"/ai/context/panel?kind=timeline&key=finding:{finding_id}"
    )
    assert panel.status_code == 200
    assert "What does it mean?" in panel.text
    assert "What next?" in panel.text

    def slow_answer(*args, **kwargs):
        time.sleep(0.3)
        return {
            "ok": True,
            "text": "Slow local answer.",
            "model": "mock-qwen4",
            "cached": False,
            "created_at": None,
        }

    monkeypatch.setattr(assistant, "answer_question", slow_answer)
    started = time.monotonic()
    response = authed.post(
        f"/findings/{finding_id}/ask",
        data={"question": "Is this normal?"},
        headers={"x-hth-csrf": CSRF},
    )
    elapsed = time.monotonic() - started
    assert response.status_code == 200
    assert elapsed >= 0.25
    assert "Slow local answer." in response.text
    assert 'onclick="hthCopyAi(this)"' in response.text
    home = authed.get("/").text
    assert 'id="ai-progress"' in home
    assert "Asking local AI" in home
    assert "hthAiInitProgress" in home
    script = authed.get("/static/ai.js").text
    assert "requestConfig.path" in script
    assert "htmx:beforeRequest" in script
    assert "hthAiMarkdown" in script


def test_context_panel_and_ask_are_soft_when_ai_is_off(authed):
    with db.session() as conn:
        config.set_setting(conn, "ai_enabled", False)
    panel = authed.get("/ai/context/panel?kind=domain&key=icon.example")
    assert panel.status_code == 200
    assert "Local AI is off" in panel.text
    response = authed.post(
        "/ai/context/ask",
        data={"kind": "domain", "key": "icon.example", "question": "Where did it resolve?"},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 200
    assert "Local AI unavailable" in response.text


def test_software_page_highlights_new_versions(authed):
    with db.session() as conn:
        conn.execute(
            "INSERT INTO software (package_id, name, installed, available, source,"
            " first_seen, last_seen) VALUES ('Test.Old', 'Old App', '1.0', '2.0',"
            " 'winget', 'now', 'now')"
        )
        conn.execute(
            "INSERT INTO software (package_id, name, installed, available, source,"
            " first_seen, last_seen) VALUES ('Test.Unknown', 'Unknown App', 'Unknown',"
            " '3.0', 'winget', 'now', 'now')"
        )
    body = authed.get("/software").text
    assert "version-new" in body
    assert ">2.0<" in body
    assert ">Copy<" in body
    assert "Update</button>" in body
    assert "data-copy=\"winget upgrade --id Test.Old\"" in body
    assert "Unknown App" in body

    filtered = authed.get("/software?q=Old").text
    assert "Old App" in filtered
    assert "Unknown App" not in filtered

    unknown = authed.get("/software?unknown=1").text
    assert "Unknown App" in unknown
    assert "Old App" not in unknown


def test_software_page_lists_all_installed_apps(authed, monkeypatch):
    from hth.collectors import software

    monkeypatch.setattr(
        software,
        "installed_apps",
        lambda: [
            {
                "name": "Google Chrome",
                "version": "159.0.8154.58",
                "publisher": "Google LLC",
                "location": r"C:\Program Files\Google\Chrome",
                "installed": "20260101",
            },
            {
                "name": "Notepad++",
                "version": "8.0",
                "publisher": "Don Ho",
                "location": r"C:\Program Files\Notepad++",
                "installed": "",
            },
        ],
    )
    body = authed.get("/software").text
    assert "Installed apps" in body
    assert "Google Chrome" in body
    assert "159.0.8154.58" in body
    assert "version-current" in body
    assert "Notepad++" in body
    filtered = authed.get("/software?q=chrome").text
    assert "Google Chrome" in filtered
    assert "Notepad++" not in filtered


def test_software_needs_update_filter(authed, monkeypatch):
    from hth import db
    from hth.collectors import software

    monkeypatch.setattr(
        software,
        "installed_apps",
        lambda: [
            {
                "name": "Google Chrome",
                "version": "159.0",
                "publisher": "Google LLC",
                "location": "",
                "installed": "",
            },
            {
                "name": "Old App",
                "version": "1.0",
                "publisher": "Old Co",
                "location": "",
                "installed": "",
            },
        ],
    )
    with db.session() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO software (package_id, name, installed, available, source,"
            " first_seen, last_seen) VALUES ('Old.App', 'Old App', '1.0', '2.0', 'winget',"
            " 'now', 'now')"
        )
    full = authed.get("/software").text
    assert "Google Chrome" in full and "Old App" in full
    assert "version-current" in full
    assert "version-old" in full

    filtered = authed.get("/software?needs_update=1").text
    assert "Old App" in filtered
    assert "Google Chrome" not in filtered
    assert ">2.0<" in filtered


def test_old_installed_apps_url_redirects(authed):
    response = authed.get("/software/installed?q=chrome")
    assert response.status_code == 307
    assert response.headers["location"] == "/software?q=chrome"


def test_watchlist_add_and_remove(authed):
    response = authed.post(
        "/watchlist/add",
        data={"kind": "domain", "value": "watched.example", "note": "unit test"},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 204
    body = authed.get("/watchlist").text
    assert "watched.example" in body
    with db.session() as conn:
        row = conn.execute(
            "SELECT id FROM watchlist WHERE value = 'watched.example'"
        ).fetchone()
    assert row is not None
    response = authed.post(
        f"/watchlist/{row['id']}/delete", headers={"x-hth-csrf": CSRF}
    )
    assert response.status_code == 204
    assert "watched.example" not in authed.get("/watchlist").text


def test_glossary_page(authed):
    body = authed.get("/glossary").text
    assert "Plain-English glossary" in body
    assert "Command and Control" in body
    assert "LOLBin" in body
    assert 'id="glossary-filter"' in body


# --------------------------------------------------------------------------
# Setup checklist
# --------------------------------------------------------------------------


def test_setup_page_lists_the_steps(authed):
    body = authed.get("/setup").text
    assert "Setup checklist" in body
    assert "Run the first full audit" in body
    assert "Run one audit elevated" in body
    assert "Review the findings" in body


def test_setup_marks_completed_steps(authed):
    with db.session() as conn:
        conn.execute(
            "INSERT INTO jobs (kind, params, state, elevated, created_at, finished_at)"
            " VALUES ('audit', '{}', 'done', 1, '2026-12-01T00:00:00+00:00',"
            " '2026-12-01T00:10:00+00:00')"
        )
    body = authed.get("/setup").text
    assert body.count('pill ok">done') >= 2


def test_dashboard_shows_a_verdict_banner(authed):
    with db.session() as conn:
        seed_run_key_finding(conn)
    body = authed.get("/").text
    assert 'id="verdict"' in body
    assert "attention" in body
    assert 'href="/findings' in body


def test_dashboard_has_defender_action_buttons(authed):
    body = authed.get("/").text
    assert 'hx-post="/defender/update"' in body
    assert 'hx-post="/defender/scan"' in body


def test_dashboard_has_a_world_map(authed):
    body = authed.get("/").text
    assert "Global connections" in body
    assert "map-canvas" in body
    assert 'href="/map"' in body


def test_cis_banner_explains_unknown_checks(authed):
    with db.session() as conn:
        conn.execute(
            "INSERT INTO cis_results (control_id, section, title, status, observed, expected,"
            " checked_at) VALUES ('audit.logon', '6. Audit policy', 'Logon events are audited',"
            " 'unknown', 'auditpol requires elevation', 'Success and Failure',"
            " '2026-12-12T00:00:00+00:00')"
        )
    body = authed.get("/cis").text
    assert "1 check" in body
    assert "audit-policy check could not be read" in body
    assert "comparable to an" in body


def test_cis_history_and_sparkline_render(authed):
    with db.session() as conn:
        conn.execute(
            "INSERT INTO cis_history (checked_at, score, grade, passed, failed, unknown,"
            " not_applicable, total) VALUES ('2026-12-01T00:00:00+00:00', 55, 'F', 22, 18, 4, 3, 47)"
        )
        conn.execute(
            "INSERT INTO cis_history (checked_at, score, grade, passed, failed, unknown,"
            " not_applicable, total) VALUES ('2026-12-12T00:00:00+00:00', 61, 'D', 25, 16, 4, 2, 47)"
        )
    cis_page = authed.get("/cis").text
    assert "Score history" in cis_page
    assert "spark-line" in cis_page
    assert "61%" in cis_page
    dashboard = authed.get("/").text
    assert "mini-spark" in dashboard


def test_dark_is_the_default_theme(authed):
    body = authed.get("/").text
    assert 'data-theme="dark"' in body


def test_theme_toggle_saves_and_returns(authed):
    response = authed.post(
        "/theme",
        data={"value": "light", "next": "/map"},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 204
    assert response.headers["hx-redirect"] == "/map"
    with db.session() as conn:
        assert config.get_setting(conn, "theme") == "light"


def test_theme_toggle_refuses_an_offsite_redirect(authed):
    response = authed.post(
        "/theme",
        data={"value": "dark", "next": "https://example.com/"},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.headers["hx-redirect"] == "/"


def test_map_page_renders_its_controls(authed):
    body = authed.get("/map").text
    assert "World map" in body
    assert 'hx-post="/jobs/connections"' in body
    assert 'hx-post="/jobs/geo_update"' in body
    assert "No public connections recorded" in body


def test_defender_update_queues_a_job(authed, monkeypatch):
    calls = []
    monkeypatch.setattr(
        "hth.web.routes.jobs.queue_and_spawn",
        lambda kind, params=None, **kwargs: calls.append((kind, params)),
    )
    response = authed.post("/defender/update", headers={"x-hth-csrf": CSRF})
    assert response.status_code == 204
    assert calls == [("defender_action", {"action": "update"})]
    assert "Updating%20Defender" in response.headers["hx-redirect"]


def test_defender_scan_queues_a_job(authed, monkeypatch):
    calls = []
    monkeypatch.setattr(
        "hth.web.routes.jobs.queue_and_spawn",
        lambda kind, params=None, **kwargs: calls.append((kind, params)),
    )
    response = authed.post("/defender/scan", headers={"x-hth-csrf": CSRF})
    assert response.status_code == 204
    assert calls == [("defender_action", {"action": "scan"})]


# --------------------------------------------------------------------------
# Single-instance guard
# --------------------------------------------------------------------------


def test_serve_reuses_a_running_instance(monkeypatch, tmp_path):
    """A second launch must not start a server against the same database."""
    import argparse

    import hth.cli as cli
    from hth import __version__

    opened: list[str] = []
    monkeypatch.setattr(cli, "_existing_instance", lambda: (8765, __version__))
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: opened.append(url))
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: pytest.fail("must not start a server"))

    code = cli.cmd_serve(argparse.Namespace(port=0, open=True, force=False))

    assert code == 0
    assert opened and opened[0].startswith("http://127.0.0.1:8765/auth?t=")


def test_listener_pid_finds_the_port_owner(monkeypatch):
    import types

    import hth.cli as cli
    import psutil

    fake = types.SimpleNamespace(
        status=psutil.CONN_LISTEN, laddr=types.SimpleNamespace(port=8765), pid=4242
    )
    monkeypatch.setattr(psutil, "net_connections", lambda kind=None: [fake])
    assert cli._listener_pid(8765) == 4242
    assert cli._listener_pid(9999) is None


def test_stop_stale_instance_kills_only_our_server(monkeypatch):
    """A recycled PID pointing at an unrelated process must not be killed."""

    import hth.cli as cli
    import psutil

    killed: list[int] = []

    class FakeProcess:
        def __init__(self, pid):
            self.pid = pid

        def cmdline(self):
            return ["some-other-tool.exe"] if self.pid == 111 else ["python.exe", "-m", "hth.cli", "serve"]

        def terminate(self):
            killed.append(self.pid)

        def wait(self, timeout=None):
            return 0

        def kill(self):
            killed.append(self.pid)

    monkeypatch.setattr(psutil, "Process", FakeProcess)
    monkeypatch.setattr(cli, "_listener_pid", lambda port: 222)
    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: (_ for _ in ()).throw(OSError()))

    # 111 is recorded in meta but is unrelated; 222 owns the port and is ours.
    from hth import config, db

    with db.session() as conn:
        config.set_meta(conn, "ui_pid", "111")

    assert cli._stop_stale_instance(8765) is True
    assert killed == [222]


def test_serve_replaces_an_older_instance(monkeypatch):
    """After an upgrade the stale server must be stopped, not reused."""
    import argparse

    import hth.cli as cli

    monkeypatch.setattr(cli, "_existing_instance", lambda: (8765, "0.0.1-old"))
    stopped: list[int] = []
    monkeypatch.setattr(cli, "_stop_stale_instance", lambda port: stopped.append(port) or True)
    started: list[int] = []
    monkeypatch.setattr(
        "uvicorn.run", lambda app, host=None, port=None, **k: started.append(port)
    )
    monkeypatch.setattr(cli, "_free_port", lambda start: 9002)
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: None)

    code = cli.cmd_serve(argparse.Namespace(port=0, open=False, force=False))
    assert code == 0
    assert stopped == [8765]
    assert started == [9002]


def test_serve_refuses_to_start_if_the_old_instance_will_not_die(monkeypatch):
    import argparse

    import hth.cli as cli

    monkeypatch.setattr(cli, "_existing_instance", lambda: (8765, "0.0.1-old"))
    monkeypatch.setattr(cli, "_stop_stale_instance", lambda port: False)
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: pytest.fail("must not start"))

    assert cli.cmd_serve(argparse.Namespace(port=0, open=False, force=False)) == 1


def test_serve_ignores_the_guard_with_force(monkeypatch):
    """--force still starts a new server, for the case where you really want one."""
    import argparse

    import hth.cli as cli

    monkeypatch.setattr(cli, "_existing_instance", lambda: (8765, "1.2.1"))
    started: list[int] = []
    monkeypatch.setattr(
        "uvicorn.run", lambda app, host=None, port=None, **k: started.append(port)
    )
    monkeypatch.setattr(cli, "_free_port", lambda start: 9001)

    code = cli.cmd_serve(argparse.Namespace(port=0, open=False, force=True))
    assert code == 0
    assert started == [9001]


def test_serve_ignores_the_guard_with_an_explicit_port(monkeypatch):
    import argparse

    import hth.cli as cli

    monkeypatch.setattr(cli, "_existing_instance", lambda: (8765, "1.2.1"))
    started: list[int] = []
    monkeypatch.setattr(
        "uvicorn.run", lambda app, host=None, port=None, **k: started.append(port)
    )

    cli.cmd_serve(argparse.Namespace(port=9100, open=False, force=False))
    assert started == [9100]


def test_cookie_is_httponly_and_samesite_strict(client):
    response = client.get(f"/auth?t={TOKEN}")
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie
    assert "samesite=strict" in cookie


def test_post_without_csrf_header_is_rejected(authed):
    response = authed.post("/findings/1/status", data={"status": "resolved"})
    assert response.status_code == 403


def test_post_with_csrf_header_is_accepted(authed):
    with db.session() as conn:
        ingest(
            conn,
            [RawFinding(module="test", title="web test", dedupe_key="web-test-1", severity="low")],
        )
        finding_id = conn.execute(
            "SELECT id FROM findings WHERE dedupe_key = 'web-test-1'"
        ).fetchone()["id"]

    response = authed.post(
        f"/findings/{finding_id}/status",
        data={"status": "resolved"},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 204
    assert response.headers["hx-redirect"].startswith("/findings")

    with db.session() as conn:
        status = conn.execute(
            "SELECT status FROM findings WHERE dedupe_key = 'web-test-1'"
        ).fetchone()["status"]
    assert status == "resolved"


def test_false_positive_through_the_ui_records_an_allowlist_entry(authed):
    with db.session() as conn:
        ingest(
            conn,
            [
                RawFinding(
                    module="threatscan",
                    title="Known-bad file hash: x.exe",
                    dedupe_key="web-fp-1",
                    severity="medium",
                    evidence={"sha256": "f" * 64, "path": r"C:\Users\bob\Downloads\x.exe"},
                )
            ],
        )
        finding_id = conn.execute(
            "SELECT id FROM findings WHERE dedupe_key = 'web-fp-1'"
        ).fetchone()["id"]

    response = authed.post(
        f"/findings/{finding_id}/status",
        data={"status": "false_positive"},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 204
    assert "allow-listed" in response.headers["hx-redirect"]

    with db.session() as conn:
        rows = {
            (row["kind"], row["value"])
            for row in conn.execute("SELECT kind, value FROM allowlist")
        }
    assert ("hash", "f" * 64) in rows
    assert ("path", r"c:\users\bob\downloads\x.exe") in rows


def test_unknown_job_kind_is_refused(authed):
    response = authed.post("/jobs/not-a-job", headers={"x-hth-csrf": CSRF})
    assert response.status_code == 204
    assert "error=" in response.headers["hx-redirect"]


def test_invalid_setting_value_is_reported(authed):
    response = authed.post(
        "/settings",
        data={"rows_per_page": "not-a-number", "theme": "dark"},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 204
    assert "error=" in response.headers["hx-redirect"]


# --------------------------------------------------------------------------
# File checker routes
# --------------------------------------------------------------------------


def test_file_check_with_missing_path_reports_error(authed):
    response = authed.post(
        "/file-check",
        data={"path": r"C:\definitely\not\here.exe"},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 204
    assert "error=" in response.headers["hx-redirect"]


def test_file_check_redirect_keeps_the_job_query_parameter(authed, monkeypatch):
    """Regression: '?job=6?notice=' produced a broken URL."""
    import hth.web.routes as routes

    captured: dict[str, object] = {}

    def fake_spawn(kind, params=None, **kwargs):
        captured["kind"] = kind
        captured["params"] = params
        return 7

    monkeypatch.setattr(routes.jobs, "queue_and_spawn", fake_spawn)
    response = authed.post(
        "/file-check",
        data={"path": __file__},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 204
    location = response.headers["hx-redirect"]
    assert location.startswith("/file-check?job=7&notice=")
    assert captured["kind"] == "filecheck"
    assert captured["params"] == {"path": __file__}


def test_upload_is_analysed_via_a_temporary_copy(authed, monkeypatch):
    import hth.web.routes as routes

    captured: dict[str, object] = {}

    def fake_spawn(kind, params=None, **kwargs):
        captured["params"] = params
        return 9

    monkeypatch.setattr(routes.jobs, "queue_and_spawn", fake_spawn)
    response = authed.post(
        "/file-check/upload",
        files={"file": ("sample.bin", b"hello world", "application/octet-stream")},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 204
    params = captured["params"]
    assert isinstance(params, dict)
    assert params["temporary"] is True
    uploaded = params["path"]
    assert str(uploaded).endswith("sample.bin")
    # The app's own transient copy exists on disk at this point.
    from pathlib import Path

    assert Path(str(uploaded)).is_file()
    Path(str(uploaded)).unlink(missing_ok=True)


def test_upload_over_the_limit_is_refused(authed, monkeypatch):
    import hth.web.routes as routes
    from hth import config, db

    with db.session() as conn:
        config.set_setting(conn, "scan_size_limit_mb", 1)

    monkeypatch.setattr(routes.jobs, "queue_and_spawn", lambda *a, **k: 1)
    response = authed.post(
        "/file-check/upload",
        files={"file": ("big.bin", b"x" * (2 * 1024 * 1024), "application/octet-stream")},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 204
    assert "error=" in response.headers["hx-redirect"]
