"""The triage inbox: grouping and bulk status changes."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from hth import db
from hth.app import create_app
from hth.core import findings as findings_engine
from hth.security.session import SecurityContext

TOKEN = "triage-token-0123456789abcdef0123"
PORT = 8765
CSRF = SecurityContext(token=TOKEN, port=PORT).csrf_token


def stamp() -> str:
    from hth.core.findings import utcnow

    return utcnow()


def seed(conn) -> list[int]:
    now = stamp()
    rows = [
        ("triage-device-1", "network", "new_device", "New device: 10.0.0.5", "low"),
        ("triage-device-2", "network", "new_device", "New device: 10.0.0.6", "medium"),
        ("triage-device-3", "network", "new_device", "New device: 10.0.0.7", "low"),
        ("triage-run", "persistence", "new_entry", "New auto-start: x.exe", "low"),
        ("triage-old", "network", "new_device", "Old resolved device", "low"),
    ]
    ids: list[int] = []
    for key, module, guidance, title, severity in rows:
        status = "resolved" if key == "triage-old" else "new"
        conn.execute(
            "INSERT INTO findings (dedupe_key, module, severity, title, evidence, status,"
            " first_seen, last_seen, occurrences, guidance_key)"
            " VALUES (?, ?, ?, ?, '{}', ?, ?, ?, 1, ?)",
            (key, module, severity, title, status, now, now, guidance),
        )
        ids.append(conn.execute("SELECT last_insert_rowid()").fetchone()[0])
    return ids


@pytest.fixture()
def authed():
    with db.session() as conn:
        conn.execute("DELETE FROM findings")
    app = create_app(port=PORT, token=TOKEN)
    with TestClient(app, base_url=f"http://127.0.0.1:{PORT}", follow_redirects=False) as client:
        assert client.get(f"/auth?t={TOKEN}").status_code == 303
        yield client


# --------------------------------------------------------------------------
# Grouping
# --------------------------------------------------------------------------


def test_devices_collapse_into_one_group(conn):
    seed(conn)
    groups = findings_engine.triage_groups(conn)
    assert len(groups) == 2
    network = next(group for group in groups if group["module"] == "network")
    assert network["count"] == 3
    assert network["severity"] == "medium", "the group takes its worst member"
    assert len(network["ids"]) == 3
    assert "10.0.0.5" in network["titles"][0]


def test_groups_are_ordered_worst_first(conn):
    seed(conn)
    groups = findings_engine.triage_groups(conn)
    assert groups[0]["module"] == "network"


def test_review_includes_all_groups_and_each_affected_title(conn):
    from hth.core.models import RawFinding

    items = [RawFinding("demo", f"Single {i}") for i in range(61)]
    items.extend(RawFinding("demo", f"Member: {i} || example") for i in range(8))
    findings_engine.ingest(conn, items)
    groups = findings_engine.triage_groups(conn)
    assert len(groups) == 62
    group = next(g for g in groups if g["count"] == 8)
    assert len(group["titles"]) == 8 and "Member: 7 || example" in group["titles"]
    assert len(findings_engine.triage_groups(conn, limit=3)) == 3
    findings_engine.set_status(conn, group["ids"][0], "resolved")
    assert findings_engine.set_status_many(conn, group["ids"], "acknowledged") == 7


def test_title_prefixes_group_rows_without_guidance(conn):
    now = stamp()
    for title in ("New device on the network: 10.0.0.5", "New device on the network: 10.0.0.6"):
        conn.execute(
            "INSERT INTO findings (dedupe_key, module, severity, title, evidence, status,"
            " first_seen, last_seen, occurrences, guidance_key)"
            " VALUES (?, 'network', 'low', ?, '{}', 'new', ?, ?, 1, NULL)",
            (title, title, now, now),
        )
    groups = findings_engine.triage_groups(conn)
    assert len(groups) == 1
    assert groups[0]["count"] == 2
    assert groups[0]["key"] == "New device on the network"


def test_resolved_findings_are_not_in_the_inbox(conn):
    seed(conn)
    ids = [item for group in findings_engine.triage_groups(conn) for item in group["ids"]]
    assert len(ids) == 4


def test_set_status_many_updates_and_validates(conn):
    ids = seed(conn)
    changed = findings_engine.set_status_many(conn, ids[:2], "acknowledged")
    assert changed == 2
    statuses = {
        row["status"]
        for row in conn.execute("SELECT status FROM findings WHERE id IN (?, ?)", ids[:2])
    }
    assert statuses == {"acknowledged"}
    with pytest.raises(ValueError):
        findings_engine.set_status_many(conn, ids, "new")


# --------------------------------------------------------------------------
# Web
# --------------------------------------------------------------------------


def test_triage_page_lists_groups(authed):
    with db.session() as conn:
        seed(conn)
    body = authed.get("/triage").text
    assert "Triage inbox" in body
    assert "New device: 10.0.0.5" in body
    assert "and 2 similar" in body
    assert 'hx-post="/triage/status"' in body
    assert "Select all" in body


def test_triage_page_empty_state(authed):
    body = authed.get("/triage").text
    assert "Inbox zero" in body


def test_bulk_triage_changes_every_listed_id(authed):
    with db.session() as conn:
        ids = seed(conn)
    response = authed.post(
        "/triage/status",
        data={"ids": f"{ids[0]},{ids[1]},{ids[2]}", "status": "false_positive", "next": "/triage"},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 204
    assert "3%20finding" in response.headers["hx-redirect"]
    with db.session() as conn:
        statuses = {
            row["status"]
            for row in conn.execute("SELECT status FROM findings WHERE id IN (?, ?, ?)", ids[:3])
        }
    assert statuses == {"false_positive"}


def test_a_bad_status_is_rejected(authed):
    with db.session() as conn:
        ids = seed(conn)
    response = authed.post(
        "/triage/status",
        data={"ids": str(ids[0]), "status": "deleted", "next": "/triage"},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 204
    assert "error=" in response.headers["hx-redirect"]


def test_an_offsite_next_is_ignored(authed):
    with db.session() as conn:
        ids = seed(conn)
    response = authed.post(
        "/triage/status",
        data={"ids": str(ids[0]), "status": "resolved", "next": "https://example.com"},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.headers["hx-redirect"].startswith("/triage")
