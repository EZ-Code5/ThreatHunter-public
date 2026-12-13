"""Small file-hashing helpers shared by collectors."""

from __future__ import annotations

import hashlib
from pathlib import Path


def file_sha256(path: str | None, *, max_bytes: int = 64 * 1024 * 1024) -> str | None:
    """SHA-256 of a file, or ``None`` when missing/too large/unreadable."""
    if not path:
        return None
    candidate = Path(path)
    try:
        if not candidate.is_file():
            return None
        if candidate.stat().st_size > max_bytes:
            return None
        digest = hashlib.sha256()
        with candidate.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None
