"""Filesystem layout and persisted (non-secret) settings.

Everything the application writes at runtime lives under one directory:

    %LOCALAPPDATA%\\HomeThreatHunter\\
        hunter.db          SQLite database
        session.token      UI session token (see hth.security.session)
        quarantine\\        encrypted quarantined files
        backups\\           reversible-action backups (registry JSON, moved files)
        logs\\              application log
        rules\\             compiled YARA artefacts (later phase)

Secrets never live here: they are stored in Windows Credential Manager via
``hth.security.secrets``.
"""

from __future__ import annotations

import json
import os
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

APP_DIRNAME = "HomeThreatHunter"


def local_appdata() -> Path:
    """Return %LOCALAPPDATA%, falling back to a sane per-user path."""
    raw = os.environ.get("LOCALAPPDATA")
    if raw:
        return Path(raw)
    return Path.home() / "AppData" / "Local"


@dataclass(frozen=True, slots=True)
class Paths:
    """All runtime paths for the application."""

    data_dir: Path

    @property
    def db_path(self) -> Path:
        return self.data_dir / "hunter.db"

    @property
    def token_path(self) -> Path:
        return self.data_dir / "session.token"

    @property
    def quarantine_dir(self) -> Path:
        return self.data_dir / "quarantine"

    @property
    def backup_dir(self) -> Path:
        return self.data_dir / "backups"

    @property
    def rules_dir(self) -> Path:
        return self.data_dir / "rules"

    @property
    def cache_dir(self) -> Path:
        return self.data_dir / "cache"

    @property
    def log_dir(self) -> Path:
        return self.data_dir / "logs"

    @property
    def log_path(self) -> Path:
        return self.log_dir / "hunter.log"

    def ensure(self) -> Paths:
        """Create every runtime directory. Safe to call repeatedly."""
        for path in (
            self.data_dir,
            self.quarantine_dir,
            self.backup_dir,
            self.rules_dir,
            self.log_dir,
            self.cache_dir,
        ):
            path.mkdir(parents=True, exist_ok=True)
        return self


def default_paths() -> Paths:
    """Resolve the default per-user data directory."""
    override = os.environ.get("HTH_DATA_DIR")
    base = Path(override) if override else local_appdata() / APP_DIRNAME
    return Paths(base)


PATHS = default_paths()


# --------------------------------------------------------------------------
# Settings
# --------------------------------------------------------------------------

DEFAULT_SETTINGS: dict[str, Any] = {
    # Scheduling / retention
    "retention_days": 180,
    "notify_min_severity": "high",
    # Persistence auditor
    "persistence_include_services": True,
    "persistence_include_wmi": True,
    "persistence_include_extensions": True,
    "persistence_include_tasks": True,
    # UI
    "theme": "dark",
    "rows_per_page": 100,
    # Background tasks (per-task enable and schedule)
    "schedule_audit_time": "02:00",
    "schedule_scan_time": "04:00",
    "schedule_feed_hours": 6,
    "schedule_feed_start": "03:00",
    # Later phases (documented early so the Settings page can show them)
    "indicator_max_age_days": 180,
    "scan_size_limit_mb": 64,
    # Phase 2: change watcher and file checker
    "watch_paths": [],
    "ransomware_burst_threshold": 50,
    "enable_virustotal": True,
    "enable_malwarebazaar": True,
    "enable_geoip": True,
    "enable_urlhaus": True,
    "enable_openphish": True,
    "incident_expected_entities": [],
    # Phase 3: threat scan
    "scan_paths": [],
    "scan_exclusions": [],
    "scan_max_files": 20000,
    "yara_package": "core",
    "scan_include_memory": False,
    "scan_incremental": True,
    "auto_vendor_data": True,
    "network_ssdp": True,
    # Optional local AI assistant (loopback only, disabled by default)
    "ai_enabled": False,
    "ai_base_url": "",
    "ai_model": "",
    "ai_timeout_seconds": 120,
    "ai_max_tokens": 6000,
}


def get_setting(conn: sqlite3.Connection, key: str, default: Any = None) -> Any:
    """Read one setting, falling back to defaults then ``default``."""
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    if row is not None:
        try:
            return json.loads(row["value"])
        except (TypeError, ValueError):
            return row["value"]
    if key in DEFAULT_SETTINGS:
        return DEFAULT_SETTINGS[key]
    return default


def set_setting(conn: sqlite3.Connection, key: str, value: Any) -> None:
    """Persist one non-secret setting as JSON."""
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, json.dumps(value)),
    )


def all_settings(conn: sqlite3.Connection) -> dict[str, Any]:
    """Return defaults merged with everything stored in the database."""
    merged = dict(DEFAULT_SETTINGS)
    for row in conn.execute("SELECT key, value FROM settings"):
        try:
            merged[row["key"]] = json.loads(row["value"])
        except (TypeError, ValueError):
            merged[row["key"]] = row["value"]
    return merged


def get_meta(conn: sqlite3.Connection, key: str, default: str | None = None) -> str | None:
    row = conn.execute("SELECT value FROM app_meta WHERE key = ?", (key,)).fetchone()
    return row["value"] if row is not None else default


def set_meta(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO app_meta (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value),
    )
