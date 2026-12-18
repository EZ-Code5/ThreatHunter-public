"""SQLite access, connection hygiene and forward-only migrations.

Design notes
------------
* WAL mode is mandatory: the web process and the short-lived worker processes
  (including the optionally elevated one) both write to the same file.
* ``PRAGMA user_version`` tracks how many migration files have been applied.
  Migration files are numbered ``001_*.sql`` and applied in filename order, so
  adding a table in a later phase is just a new file.
* Connections are cheap and must not be shared across threads, so every unit of
  work opens its own connection through :func:`session`.
"""

from __future__ import annotations

import contextlib
import sqlite3
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

from . import config

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"


def connect(db_path: Path | None = None) -> sqlite3.Connection:
    """Open a connection with the pragmas this application depends on."""
    path = db_path or config.PATHS.db_path
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = NORMAL")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 15000")
    return conn


@contextlib.contextmanager
def session(db_path: Path | None = None, *, autocommit: bool = False) -> Iterator[sqlite3.Connection]:
    """Connection scope: commit on success, rollback on error.

    ``autocommit=True`` is used by workers: each statement lands immediately so
    progress bars and partial scan results survive a crash or a cancel.
    """
    conn = connect(db_path)
    if autocommit:
        conn.isolation_level = None
    try:
        yield conn
        if not autocommit:
            conn.commit()
    except BaseException:
        if not autocommit:
            conn.rollback()
        raise
    finally:
        conn.close()


def _migration_files() -> list[Path]:
    return sorted(MIGRATIONS_DIR.glob("*.sql"))


def backup_database(conn: sqlite3.Connection, *, keep: int = 5) -> Path | None:
    """Snapshot the database before a schema upgrade.

    Uses SQLite's online backup API, so it is safe with WAL enabled. The five most
    recent snapshots are kept.
    """
    try:
        row = conn.execute("PRAGMA database_list").fetchone()
    except sqlite3.Error:
        return None
    path = row[2] if row else ""
    if not path or not Path(path).exists():
        return None

    directory = config.PATHS.backup_dir / "db"
    directory.mkdir(parents=True, exist_ok=True)
    version = int(conn.execute("PRAGMA user_version").fetchone()[0])
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S-%f")
    target = directory / f"hunter-v{version}-{stamp}.db"

    try:
        with contextlib.closing(sqlite3.connect(target)) as destination:
            conn.backup(destination)
    except sqlite3.Error:
        target.unlink(missing_ok=True)
        return None

    snapshots = sorted(directory.glob("hunter-v*.db"), key=lambda item: item.stat().st_mtime, reverse=True)
    for stale in snapshots[keep:]:
        stale.unlink(missing_ok=True)
    return target


def migrate(conn: sqlite3.Connection) -> int:
    """Apply pending migrations. Returns the resulting schema version."""
    applied = int(conn.execute("PRAGMA user_version").fetchone()[0])
    files = _migration_files()
    if applied > len(files):
        raise RuntimeError(
            f"database schema v{applied} is newer than this build "
            f"({len(files)} migrations); refusing to run a downgrade"
        )
    for index, path in enumerate(files, start=1):
        prefix = path.name.split("_", 1)[0]
        if not prefix.isdigit() or int(prefix) != index:
            raise RuntimeError(
                f"migration files are not contiguous: expected {index:03d}, found {path.name}"
            )
    pending = len(files) - applied
    if applied > 0 and pending > 0:
        if backup_database(conn) is None and conn.execute("PRAGMA database_list").fetchone()[2]:
            raise RuntimeError("Cannot upgrade the database without a pre-upgrade backup")

    for index, path in enumerate(files, start=1):
        if index <= applied:
            continue
        sql = path.read_text(encoding="utf-8")
        # executescript commits any previous transaction first. Start this one
        # inside the script so an interrupted ALTER and its version roll back together.
        try:
            conn.executescript(f"BEGIN IMMEDIATE;\n{sql}\nPRAGMA user_version = {index};\nCOMMIT;")
        except sqlite3.Error:
            conn.rollback()
            raise
        applied = index
    return applied


def init_db(db_path: Path | None = None) -> Path:
    """Create/upgrade the database and return its path."""
    config.PATHS.ensure()
    with session(db_path) as conn:
        migrate(conn)
    return db_path or config.PATHS.db_path


def reset_for_tests(db_path: Path) -> None:
    """Drop the database file (and WAL sidecars) - test helper only."""
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(str(db_path) + suffix)
        if candidate.exists():
            candidate.unlink()
