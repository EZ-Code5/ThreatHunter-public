"""Diffing behaviour: baseline suppression, new-entry detection, orphan timing.

These tests encode the noise-control decisions that came out of running the
auditor against a real machine with 600+ auto-start artefacts.
"""

from __future__ import annotations

import os

from hth.collectors.persistence import store
from hth.collectors.persistence.models import LOC_RUN, PersistenceEntry


def make_entry(path, name="EntryA", command=None) -> PersistenceEntry:
    return PersistenceEntry(
        location=LOC_RUN,
        key_path="HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        name=name,
        command=command if command is not None else str(path),
        resolved_path=str(path),
        sig_status="valid",
    )


def fake_binary(directory, name="app.exe"):
    path = directory / name
    path.write_bytes(b"MZ" + b"\x00" * 32)
    return path


def test_baseline_records_entries_without_new_entry_findings(conn, tmp_path):
    binary = fake_binary(tmp_path)
    count, findings = store.sync(conn, [make_entry(binary)], baseline=True)
    assert count == 1
    assert not [f for f in findings if "New auto-start entry" in f.title]
    assert conn.execute("SELECT COUNT(*) FROM persistence_entries").fetchone()[0] == 1


def test_entry_appearing_after_the_baseline_is_flagged(conn, tmp_path):
    first = fake_binary(tmp_path, "first.exe")
    store.sync(conn, [make_entry(first, "First")], baseline=True)

    second = fake_binary(tmp_path, "second.exe")
    _, findings = store.sync(conn, [make_entry(first, "First"), make_entry(second, "Second")])
    new_titles = [f.title for f in findings if "New auto-start entry" in f.title]
    assert any("Second" in title for title in new_titles)
    assert not any("First" in title for title in new_titles)


def test_first_seen_survives_repeated_scans(conn, tmp_path):
    binary = fake_binary(tmp_path)
    store.sync(conn, [make_entry(binary)])
    first_seen = conn.execute("SELECT first_seen FROM persistence_entries").fetchone()[0]
    store.sync(conn, [make_entry(binary)])
    row = conn.execute("SELECT first_seen, last_seen FROM persistence_entries").fetchone()
    assert row["first_seen"] == first_seen


def test_orphan_is_reported_only_on_the_transition(conn, tmp_path):
    binary = fake_binary(tmp_path)
    entry = make_entry(binary)
    store.sync(conn, [entry])

    os.remove(binary)
    _, findings = store.sync(conn, [entry])
    assert [f for f in findings if "Orphaned" in f.title]

    _, findings_again = store.sync(conn, [entry])
    assert not [f for f in findings_again if "Orphaned" in f.title], (
        "a long-broken entry must not be reported on every scan"
    )


def test_new_entry_with_missing_target_is_reported(conn, tmp_path):
    store.sync(conn, [make_entry(fake_binary(tmp_path, "ok.exe"))], baseline=True)
    ghost = tmp_path / "ghost.exe"
    _, findings = store.sync(conn, [make_entry(ghost, "Ghost")])
    assert [f for f in findings if "Orphaned" in f.title]


def test_disappeared_entry_is_reported_once(conn, tmp_path):
    binary = fake_binary(tmp_path)
    store.sync(conn, [make_entry(binary, "Vanishing")])
    _, findings = store.sync(conn, [])
    removed = [f for f in findings if "disappeared" in f.title]
    assert len(removed) == 1
    assert removed[0].severity == "info"

    _, findings_again = store.sync(conn, [])
    assert not [f for f in findings_again if "disappeared" in f.title]


def test_disabled_entries_do_not_raise_findings_again(conn, tmp_path):
    binary = fake_binary(tmp_path)
    entry = make_entry(binary, "Disabled")
    store.sync(conn, [entry], baseline=True)
    conn.execute(
        "UPDATE persistence_entries SET disabled_action_id = 99 WHERE name = 'Disabled'"
    )
    _, findings = store.sync(conn, [entry])
    assert not [f for f in findings if "New auto-start" in f.title]
