"""Encrypted, reversible quarantine.

Files are sealed with DPAPI (``CryptProtectData``), which ties the blob to the
current Windows user: another account cannot read it, and the ``.qtn`` extension
means it cannot be double-clicked into execution. Nothing is ever deleted
outright - a quarantine is a *move*, and :func:`restore` puts the file back.

Safety rule that matters: the sealed blob is decrypted and compared against the
original hash **before** the source file is removed. If anything about the
sealing step looks wrong, the file stays where it is.
"""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path
from typing import Any

from .. import config
from . import actions
from .findings import utcnow

BLOB_SUFFIX = ".qtn"
MAX_QUARANTINE_BYTES = 128 * 1024 * 1024


def _encrypt(data: bytes) -> bytes:
    import win32crypt

    return win32crypt.CryptProtectData(data, "HomeThreatHunter quarantine", None, None, None, 0)


def _decrypt(blob: bytes) -> bytes:
    import win32crypt

    return win32crypt.CryptUnprotectData(blob, None, None, None, 0)[1]


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def quarantine_dir() -> Path:
    path = config.PATHS.quarantine_dir
    path.mkdir(parents=True, exist_ok=True)
    return path


def quarantine_file(
    conn: sqlite3.Connection,
    path: str | Path,
    *,
    reason: str = "",
) -> int:
    """Seal one file into quarantine. Returns the quarantine row id."""
    source = Path(path)
    if not source.is_file():
        raise FileNotFoundError(str(source))
    size = source.stat().st_size
    if size > MAX_QUARANTINE_BYTES:
        raise ValueError(
            f"file is {size / (1024 * 1024):.1f} MB; the quarantine limit is "
            f"{MAX_QUARANTINE_BYTES // (1024 * 1024)} MB"
        )

    data = source.read_bytes()
    digest = _sha256(data)
    blob = _encrypt(data)
    if _sha256(_decrypt(blob)) != digest:
        raise RuntimeError("quarantine verification failed; the original file was left untouched")

    destination = quarantine_dir() / f"{digest}{BLOB_SUFFIX}"
    destination.write_bytes(blob)

    source.unlink()
    cursor = conn.execute(
        "INSERT INTO quarantine (sha256, original_path, blob_path, size, note, created_at)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        (digest, str(source), str(destination), len(data), reason[:200], utcnow()),
    )
    quarantine_id = int(cursor.lastrowid or 0)

    actions.record_action(
        conn,
        kind="quarantine_file",
        target=str(source),
        detail={
            "sha256": digest,
            "size": len(data),
            "blob": str(destination),
            "reason": reason,
        },
        undo={"operation": "restore_quarantine", "quarantine_id": quarantine_id},
    )
    return quarantine_id


def restore(conn: sqlite3.Connection, quarantine_id: int, *, target: str | None = None) -> str:
    """Decrypt a quarantined file and write it back. Returns the restored path."""
    row = conn.execute("SELECT * FROM quarantine WHERE id = ?", (quarantine_id,)).fetchone()
    if row is None:
        raise ValueError(f"unknown quarantine entry: {quarantine_id}")
    if row["restored_at"]:
        return str(row["original_path"])

    blob_path = Path(row["blob_path"])
    if not blob_path.is_file():
        raise FileNotFoundError(f"quarantine blob is missing: {blob_path}")

    data = _decrypt(blob_path.read_bytes())
    if _sha256(data) != row["sha256"]:
        raise RuntimeError("the quarantine blob does not match its recorded hash")

    destination = Path(target) if target else Path(row["original_path"])
    if destination.exists():
        # Never overwrite: put the file next to the original instead.
        stem = destination.stem
        suffix = destination.suffix
        destination = destination.with_name(f"{stem}.restored{suffix}")

    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(data)
    blob_path.unlink(missing_ok=True)
    conn.execute("UPDATE quarantine SET restored_at = ? WHERE id = ?", (utcnow(), quarantine_id))
    return str(destination)


def list_entries(conn: sqlite3.Connection, *, limit: int = 100) -> list[Any]:
    return list(conn.execute("SELECT * FROM quarantine ORDER BY id DESC LIMIT ?", (limit,)))


def stats(conn: sqlite3.Connection) -> dict[str, int]:
    active = conn.execute(
        "SELECT COUNT(*) FROM quarantine WHERE restored_at IS NULL"
    ).fetchone()[0]
    total_bytes = conn.execute(
        "SELECT COALESCE(SUM(size), 0) FROM quarantine WHERE restored_at IS NULL"
    ).fetchone()[0]
    return {"active": active, "bytes": int(total_bytes)}
