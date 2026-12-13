"""Daily delta anomaly detection."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from hth.core.anomaly import detect


def add_finding(conn, key: str, first_seen: str, title: str = "Finding") -> None:
    conn.execute(
        "INSERT INTO findings (dedupe_key, module, severity, title, description, evidence,"
        " entity_ref, status, first_seen, last_seen, occurrences)"
        " VALUES (?, 'test', 'low', ?, 'd', '{}', 'x', 'new', ?, ?, 1)",
        (key, title, first_seen, first_seen),
    )


def test_detects_a_finding_spike(conn):
    now = datetime(2026, 12, 13, 12, tzinfo=UTC)
    today = now.date().isoformat()
    for index in range(5):
        add_finding(conn, f"today-{index}", f"{today}T0{index}:00:00+00:00")
    for offset in range(1, 8):
        day = (now - timedelta(days=offset)).date().isoformat()
        add_finding(conn, f"old-{offset}", f"{day}T00:00:00+00:00")
    rows = detect(conn, now=now)
    assert rows[0]["key"] == "new_findings"
    assert rows[0]["today"] == 5
    assert rows[0]["baseline_mean"] == 1.0


def test_ignores_small_counts_and_flat_days(conn):
    now = datetime(2026, 12, 13, 12, tzinfo=UTC)
    today = now.date().isoformat()
    for index in range(2):
        add_finding(conn, f"today-{index}", f"{today}T0{index}:00:00+00:00")
    for offset in range(1, 8):
        day = (now - timedelta(days=offset)).date().isoformat()
        for index in range(2):
            add_finding(conn, f"old-{offset}-{index}", f"{day}T0{index}:00:00+00:00")
    assert detect(conn, now=now) == []
