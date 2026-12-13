"""Settings/allow-list/triage export and import."""

from __future__ import annotations

import pytest
from hth import config
from hth.core import allowlist, transfer, watchlist


def test_export_has_the_expected_sections(conn):
    config.set_setting(conn, "theme", "light")
    allowlist.add(conn, "indicator", "keep.example", "known good")
    watchlist.add(conn, "domain", "watch.example", "my note")
    conn.execute(
        "INSERT INTO findings (dedupe_key, module, severity, title, status, first_seen, last_seen)"
        " VALUES ('x:1', 'test', 'low', 'Example', 'acknowledged', 'now', 'now')"
    )
    bundle = transfer.export_bundle(conn)
    assert bundle["format"] == transfer.BUNDLE_FORMAT
    assert bundle["bundle_version"] == 1
    assert bundle["settings"]["theme"] == "light"
    assert bundle["allowlist"] == [
        {"kind": "indicator", "value": "keep.example", "reason": "known good"}
    ]
    assert bundle["triage"][0]["dedupe_key"] == "x:1"
    assert bundle["watchlist"] == [
        {"kind": "domain", "value": "watch.example", "note": "my note"}
    ]


def test_import_merges_settings_allowlist_watchlist_and_triage(conn):
    conn.execute(
        "INSERT INTO findings (dedupe_key, module, severity, title, status, first_seen, last_seen)"
        " VALUES ('x:1', 'test', 'low', 'Example', 'new', 'now', 'now')"
    )
    payload = {
        "format": transfer.BUNDLE_FORMAT,
        "bundle_version": 1,
        "settings": {"theme": "light", "not_a_setting": "ignored"},
        "allowlist": [{"kind": "indicator", "value": "keep.example", "reason": "known"}],
        "watchlist": [{"kind": "domain", "value": "watch.example", "note": "note"}],
        "triage": [{"dedupe_key": "x:1", "status": "false_positive"}],
    }
    counts = transfer.import_bundle(conn, payload)
    assert counts == {"settings": 1, "allowlist": 1, "watchlist": 1, "triage": 1}
    assert config.all_settings(conn)["theme"] == "light"
    assert conn.execute(
        "SELECT status FROM findings WHERE dedupe_key = 'x:1'"
    ).fetchone()["status"] == "false_positive"
    assert conn.execute("SELECT COUNT(*) FROM allowlist").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM watchlist").fetchone()[0] == 1


def test_replace_clears_local_sections(conn):
    config.set_setting(conn, "theme", "dark")
    allowlist.add(conn, "indicator", "old.example", "old")
    watchlist.add(conn, "domain", "old-watch.example", "old")
    transfer.import_bundle(
        conn,
        {
            "format": transfer.BUNDLE_FORMAT,
            "bundle_version": 1,
            "settings": {"theme": "light"},
            "allowlist": [{"kind": "indicator", "value": "new.example", "reason": "new"}],
            "watchlist": [{"kind": "domain", "value": "new-watch.example", "note": "new"}],
        },
        replace=True,
    )
    assert config.all_settings(conn)["theme"] == "light"
    assert [row["value"] for row in conn.execute("SELECT value FROM allowlist")] == [
        "new.example"
    ]
    assert [row["value"] for row in conn.execute("SELECT value FROM watchlist")] == [
        "new-watch.example"
    ]


def test_import_rejects_a_foreign_bundle(conn):
    with pytest.raises(ValueError):
        transfer.import_bundle(conn, {"format": "something-else", "bundle_version": 1})


def test_import_rejects_a_newer_bundle(conn):
    with pytest.raises(ValueError, match="unsupported"):
        transfer.import_bundle(
            conn,
            {"format": transfer.BUNDLE_FORMAT, "bundle_version": 99},
        )


def test_import_does_not_apply_triage_to_unknown_findings(conn):
    counts = transfer.import_bundle(
        conn,
        {
            "format": transfer.BUNDLE_FORMAT,
            "bundle_version": 1,
            "triage": [{"dedupe_key": "missing", "status": "resolved"}],
        },
    )
    assert counts["triage"] == 0
