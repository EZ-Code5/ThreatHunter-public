"""Test configuration.

``hth.config`` resolves its data directory at import time, so the isolation has
to happen here - before any test module imports the package.
"""

from __future__ import annotations

import os
import tempfile

TEST_DATA_DIR = tempfile.mkdtemp(prefix="hth-test-")
os.environ["HTH_DATA_DIR"] = TEST_DATA_DIR

import pytest  # noqa: E402


@pytest.fixture()
def conn():
    """A migrated database connection scoped to one test, starting empty."""
    from hth import db

    db.init_db()
    with db.session() as connection:
        for table in (
            "findings",
            "persistence_entries",
            "security_state",
            "actions",
            "allowlist",
            "files",
            "baseline",
            "file_checks",
            "file_verdicts",
            "scan_cache",
            "listeners",
            "software",
            "software_updates",
            "software_uninstalls",
            "geoip_ranges",
            "map_peers",
            "intel_lookups",
            "indicators",
            "yara_rules",
            "quarantine",
            "dns_history",
            "dns_requests",
            "dns_signatures",
            "cis_results",
            "cis_history",
            "devices",
            "device_ports",
            "net_endpoints",
            "emails",
            "breaches",
            "reports",
            "scheduled_tasks",
            "usb_devices",
            "execution_artifacts",
            "job_steps",
            "jobs",
            "scan_runs",
            "watchlist",
            "certificates",
            "file_associations",
            "ai_summaries",
            "settings",
            "app_meta",
            "sources",
        ):
            connection.execute(f"DELETE FROM {table}")  # noqa: S608 - fixed table list
        yield connection


@pytest.fixture()
def working_dir(tmp_path):
    return tmp_path
