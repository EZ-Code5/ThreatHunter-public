"""Quarantine: sealing, hash verification, restore and undo."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from hth.core import actions, quarantine

PAYLOAD = b"MZ" + b"harmless test payload" * 32


def make_file(tmp_path: Path, name: str = "bad.exe") -> Path:
    target = tmp_path / name
    target.write_bytes(PAYLOAD)
    return target


def test_round_trip_restores_identical_bytes(conn, tmp_path):
    target = make_file(tmp_path)
    qid = quarantine.quarantine_file(conn, target, reason="unit test")

    assert not target.exists(), "quarantine moves the file"
    row = conn.execute("SELECT * FROM quarantine WHERE id = ?", (qid,)).fetchone()
    assert row["sha256"] == hashlib.sha256(PAYLOAD).hexdigest()
    assert row["size"] == len(PAYLOAD)
    assert Path(row["blob_path"]).is_file()

    blob = Path(row["blob_path"]).read_bytes()
    assert PAYLOAD not in blob, "the blob must be sealed, not stored in the clear"
    assert blob.startswith(b"\x01\x00\x00\x00") or not blob.startswith(b"MZ")

    restored = quarantine.restore(conn, qid)
    assert Path(restored) == target
    assert target.read_bytes() == PAYLOAD
    assert quarantine.stats(conn)["active"] == 0


def test_restore_never_overwrites_an_existing_file(conn, tmp_path):
    target = make_file(tmp_path)
    qid = quarantine.quarantine_file(conn, target)
    target.write_bytes(b"a different file now")

    restored = quarantine.restore(conn, qid)
    assert Path(restored).name == "bad.restored.exe"
    assert Path(restored).read_bytes() == PAYLOAD
    assert target.read_bytes() == b"a different file now"


def test_quarantine_records_an_undoable_action(conn, tmp_path):
    target = make_file(tmp_path)
    quarantine.quarantine_file(conn, target, reason="unit test")

    action = conn.execute(
        "SELECT * FROM actions WHERE kind = 'quarantine_file' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    assert action is not None
    assert action["target"] == str(target)
    assert "restore_quarantine" in action["undo"]

    actions.undo_action(conn, action["id"])
    assert target.exists()
    assert target.read_bytes() == PAYLOAD
    undone = conn.execute("SELECT undone_at FROM actions WHERE id = ?", (action["id"],)).fetchone()
    assert undone["undone_at"] is not None


def test_restore_is_idempotent(conn, tmp_path):
    target = make_file(tmp_path)
    qid = quarantine.quarantine_file(conn, target)
    quarantine.restore(conn, qid)
    again = quarantine.restore(conn, qid)
    assert Path(again) == target


def test_missing_file_and_unknown_entry(conn, tmp_path):
    with pytest.raises(FileNotFoundError):
        quarantine.quarantine_file(conn, tmp_path / "nope.exe")
    with pytest.raises(ValueError):
        quarantine.restore(conn, 424242)


def test_directory_is_refused(conn, tmp_path):
    with pytest.raises(FileNotFoundError):
        quarantine.quarantine_file(conn, tmp_path)


def test_oversized_file_is_refused_without_touching_it(conn, tmp_path, monkeypatch):
    target = tmp_path / "huge.bin"
    target.write_bytes(b"x" * 32)
    monkeypatch.setattr(quarantine, "MAX_QUARANTINE_BYTES", 16)
    with pytest.raises(ValueError, match="limit"):
        quarantine.quarantine_file(conn, target)
    assert target.read_bytes() == b"x" * 32
    assert conn.execute("SELECT COUNT(*) FROM quarantine").fetchone()[0] == 0


def test_stats_tracks_size(conn, tmp_path):
    quarantine.quarantine_file(conn, make_file(tmp_path))
    stats = quarantine.stats(conn)
    assert stats["active"] == 1
    assert stats["bytes"] == len(PAYLOAD)
