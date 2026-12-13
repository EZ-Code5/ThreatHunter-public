"""Signature resolution with a persistent cache.

Policy
------
* Ask the ``files`` table first, keyed by path + size + mtime.
* For cache misses, trust an embedded-signature verdict of ``valid`` (it cannot
  be a false positive) and skip the expensive call.
* Everything else goes through one batched ``Get-AuthenticodeSignature`` call so
  catalog-signed Microsoft binaries are recognised correctly.
"""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .findings import utcnow
from .winapi.signature import SignatureInfo, extract_signer, verify_batch, verify_embedded


def _stat(path: str) -> tuple[int, float] | None:
    try:
        info = os.stat(path)
    except OSError:
        return None
    return info.st_size, info.st_mtime


def resolve(
    conn: sqlite3.Connection,
    paths: Iterable[str | Path],
    ps_runner: Any,
    *,
    force: bool = False,
) -> dict[str, SignatureInfo]:
    """Return trusted signature info for every path, using and filling the cache."""
    wanted = [str(p) for p in dict.fromkeys(str(p) for p in paths)]
    results: dict[str, SignatureInfo] = {}
    pending: list[str] = []

    for path in wanted:
        stat = _stat(path)
        if stat is None:
            results[path] = SignatureInfo("unknown", None, "file not found")
            continue
        size, mtime = stat
        row = None
        if not force:
            row = conn.execute(
                "SELECT size, mtime, signer, sig_status FROM files WHERE path = ?", (path,)
            ).fetchone()
        if row is not None and row["sig_status"] and row["size"] == size:
            if abs(float(row["mtime"]) - mtime) < 1.0:
                results[path] = SignatureInfo(row["sig_status"], row["signer"], "cached")
                continue
        embedded = verify_embedded(path)
        if embedded.status == "valid" and not force:
            results[path] = SignatureInfo("valid", extract_signer(path), "embedded")
            _cache(conn, path, size, mtime, results[path])
            continue
        pending.append(path)

    if pending:
        from .winapi.runner import run_powershell

        batch = verify_batch(pending, ps_runner or run_powershell)
        for path in pending:
            info = batch.get(path) or SignatureInfo("unknown", None, "no result")
            results[path] = info
            stat = _stat(path)
            if stat is not None:
                _cache(conn, path, stat[0], stat[1], info)

    return results


def _cache(
    conn: sqlite3.Connection,
    path: str,
    size: int,
    mtime: float,
    info: SignatureInfo,
) -> None:
    now = utcnow()
    conn.execute(
        "INSERT INTO files (path, size, mtime, signer, sig_status, first_seen, last_seen)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)"
        " ON CONFLICT(path) DO UPDATE SET size = excluded.size, mtime = excluded.mtime,"
        " signer = excluded.signer, sig_status = excluded.sig_status, last_seen = excluded.last_seen",
        (path, size, mtime, info.signer, info.status, now, now),
    )


def get_cached(conn: sqlite3.Connection, path: str) -> SignatureInfo | None:
    row = conn.execute(
        "SELECT signer, sig_status FROM files WHERE path = ?", (path,)
    ).fetchone()
    if row is None or not row["sig_status"]:
        return None
    return SignatureInfo(row["sig_status"], row["signer"])
