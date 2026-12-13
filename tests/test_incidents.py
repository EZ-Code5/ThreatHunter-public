"""Shared-entity incident correlation."""

from __future__ import annotations

from hth.core.incidents import build


def add(conn, key, title, evidence, status="new", module="test", severity="low"):
    conn.execute(
        "INSERT INTO findings (dedupe_key, module, severity, title, description, evidence,"
        " entity_ref, status, first_seen, last_seen, occurrences)"
        " VALUES (?, ?, ?, ?, 'd', ?, 'x', ?, 'now', 'now', 1)",
        (key, module, severity, title, evidence, status),
    )


def test_findings_sharing_a_path_form_one_incident(conn):
    path = '{"path": "C:\\\\Tools\\\\evil.exe"}'
    add(conn, "one", "Service installed", path, module="eventlog")
    add(conn, "two", "File association changed", path, module="security_baseline")
    add(conn, "other", "Unrelated domain", '{"domain": "example.org"}')
    add(conn, "closed", "Resolved path", path, status="resolved")
    incidents = build(conn)
    assert len(incidents) == 1
    incident = incidents[0]
    assert incident["count"] == 2
    assert incident["modules"] == ["eventlog", "security_baseline"]
    assert any(key.startswith("path:") for key in incident["shared"])


def test_incidents_need_at_least_two_members(conn):
    add(conn, "one", "Only one", '{"sha256": "' + "a" * 64 + '"}')
    assert build(conn) == []


def test_nested_evidence_entities_are_used(conn):
    evidence = '{"drivers": [{"path": "C:\\\\Windows\\\\System32\\\\drivers\\\\a.sys", "sha256": "' + "b" * 64 + '"}]}'
    add(conn, "one", "Driver A", evidence)
    add(conn, "two", "Driver B", evidence, module="security_baseline")
    assert build(conn)[0]["count"] == 2


def test_expected_entities_hide_the_cluster(conn):
    from hth import config

    path = '{"path": "C:\\\\Tools\\\\evil.exe"}'
    add(conn, "one", "Service installed", path, module="eventlog")
    add(conn, "two", "File association changed", path, module="security_baseline")
    shared = build(conn)[0]["shared"][0]
    config.set_setting(conn, "incident_expected_entities", [shared])
    assert build(conn) == []
