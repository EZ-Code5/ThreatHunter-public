"""Local related-finding retrieval."""

from __future__ import annotations

from hth.core.retrieval import related_findings


def add(conn, key, title, description="", module="test", status="new", guidance=""):
    conn.execute(
        "INSERT INTO findings (dedupe_key, module, severity, title, description, evidence,"
        " entity_ref, status, first_seen, last_seen, occurrences, guidance_key)"
        " VALUES (?, ?, 'low', ?, ?, '{}', ?, ?, 'now', 'now', 1, ?)",
        (key, module, title, description, key, status, guidance),
    )
    return conn.execute("SELECT * FROM findings WHERE dedupe_key = ?", (key,)).fetchone()


def test_related_findings_prefers_shared_terms(conn):
    current = add(
        conn,
        "current",
        "Browser extension with broad permissions: TrafficLight",
        "The extension requests access to all sites and web requests.",
        module="persistence",
    )
    related = add(
        conn,
        "related",
        "Browser extension with broad permissions: uBlock Origin",
        "The extension requests access to all sites and web requests.",
        module="persistence",
    )
    add(conn, "unrelated", "Defender signatures are 30 days old", "Update signatures.")
    add(
        conn,
        "resolved",
        "Browser extension with broad permissions: old",
        "The extension requests access to all sites.",
        module="persistence",
        status="resolved",
    )
    rows = related_findings(conn, current, limit=5)
    assert rows[0]["id"] == related["id"]
    assert [row["id"] for row in rows] == [related["id"]]


def test_related_findings_needs_a_shared_token(conn):
    current = add(conn, "alpha", "Alpha", module="same")
    add(conn, "beta", "Beta", module="same")
    assert related_findings(conn, current) == []


def test_related_findings_without_useful_tokens(conn):
    current = add(conn, "short", "a", "")
    add(conn, "other", "Something else entirely")
    assert related_findings(conn, current) == []
