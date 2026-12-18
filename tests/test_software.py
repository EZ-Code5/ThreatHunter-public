"""Software inventory: winget table parsing and the update summary."""

from __future__ import annotations

from hth import config
from hth.collectors import software
from hth.core import attack
from hth.core.findings import ingest, make_dedupe_key
from hth.core.models import CollectorContext

SAMPLE = """Name                                                         Id                                     Version             Available            Source
---------------------------------------------------------------------------------------------------------------------------------------------------
Adobe AIR                                                    HARMAN.AdobeAIR                        32.0.0.125          51.5.1.2             winget
Git                                                          Git.Git                                2.56.1              2.56.1.2             winget
Microsoft Teams                                              Microsoft.Teams                        26304.1207.5384.858 26304.1215.5447.8183 winget
Microsoft Visual C++ 2013 Redistributable (x64) - 12.0.30501 Microsoft.VCRedist.2013.x64            12.0.30501.0        12.0.40664.0         winget
Uplay                                                        Ubisoft.Connect                        < 175.4.0.13459     175.4.0.13459        winget
22 upgrades available.
"""

NO_UPGRADES = """No installed package found matching input criteria.
"""


def ctx_for(conn, output: str | None = None) -> CollectorContext:
    return CollectorContext(
        conn=conn,
        paths=config.PATHS,
        settings={},
        run_powershell=None,
        run_command=(lambda args: output) if output is not None else None,
    )


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------


def test_normal_rows_are_parsed():
    packages = software.parse_upgrade_table(SAMPLE)
    assert len(packages) == 5
    adobe = packages[0]
    assert adobe.name == "Adobe AIR"
    assert adobe.package_id == "HARMAN.AdobeAIR"
    assert adobe.installed == "32.0.0.125"
    assert adobe.available == "51.5.1.2"
    assert adobe.source == "winget"


def test_an_overflowed_name_is_split_again():
    packages = {item.package_id: item for item in software.parse_upgrade_table(SAMPLE)}
    redist = packages["Microsoft.VCRedist.2013.x64"]
    assert redist.name.endswith("12.0.30501")
    assert redist.available == "12.0.40664.0"


def test_a_version_filling_its_column_is_not_split(conn):
    """A 20-character version fills the column; winget then uses single spaces."""
    packages = {item.package_id: item for item in software.parse_upgrade_table(SAMPLE)}
    teams = packages["Microsoft.Teams"]
    assert teams.name == "Microsoft Teams"
    assert teams.installed == "26304.1207.5384.858"
    assert teams.available == "26304.1215.5447.8183"
    assert teams.source == "winget"


def test_a_version_with_a_space_survives():
    packages = {item.package_id: item for item in software.parse_upgrade_table(SAMPLE)}
    uplay = packages["Ubisoft.Connect"]
    assert uplay.installed == "< 175.4.0.13459"
    assert uplay.available == "175.4.0.13459"


def test_header_separator_and_summary_are_ignored():
    packages = software.parse_upgrade_table(SAMPLE)
    assert all(item.package_id not in {"Id", "Name"} for item in packages)
    assert all("upgrades available" not in item.name for item in packages)


def test_no_upgrades_is_recognised():
    assert software.is_recognised(NO_UPGRADES)
    assert software.parse_upgrade_table(NO_UPGRADES) == []


def test_an_error_is_not_recognised():
    assert not software.is_recognised("winget: command not found")
    assert not software.is_recognised("")


def test_prose_and_summary_lines_never_become_rows():
    text = (
        "Name          Id           Version    Available    Source\n"
        "----          --           -------    ---------    ------\n"
        "A warning about the msstore source that is quite long indeed\n"
        "No installed package found matching input criteria.\n"
        "22 upgrades available.\n"
    )
    assert software.parse_upgrade_table(text) == []


def test_three_column_rows_without_a_source(conn):
    text = (
        "Name          Id                    Version    Available\n"
        "----          --                    -------    ---------\n"
        "Short App     Vendor.ShortApp       1.0        2.0\n"
    )
    packages = software.parse_upgrade_table(text)
    assert packages and packages[0].package_id == "Vendor.ShortApp"
    assert packages[0].source is None


# --------------------------------------------------------------------------
# Storing and findings
# --------------------------------------------------------------------------


def test_run_stores_the_snapshot_and_one_finding(conn):
    result = software.run(ctx_for(conn, SAMPLE), {})
    assert result.items == 5
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.severity == "low"
    assert finding.guidance_key == "software_updates"
    assert finding.evidence["count"] == 5
    assert conn.execute("SELECT COUNT(*) FROM software").fetchone()[0] == 5


def test_a_package_that_was_updated_disappears(conn):
    software.run(ctx_for(conn, SAMPLE), {})
    reduced = "\n".join(line for line in SAMPLE.splitlines() if "Git.Git" not in line)
    software.run(ctx_for(conn, reduced), {})
    ids = {row["package_id"] for row in conn.execute("SELECT package_id FROM software")}
    assert "Git.Git" not in ids
    assert "HARMAN.AdobeAIR" in ids


def test_an_empty_list_resolves_the_summary(conn):
    first = software.run(ctx_for(conn, SAMPLE), {})
    assert first.findings
    ingest(conn, first.findings)

    software.run(ctx_for(conn, NO_UPGRADES), {})
    status = conn.execute(
        "SELECT status FROM findings WHERE dedupe_key = ?",
        (make_dedupe_key("software", "winget:upgrades", "updates_available"),),
    ).fetchone()
    assert status["status"] == "resolved"
    ingest(conn, software.run(ctx_for(conn, SAMPLE), {}).findings)
    row = conn.execute("SELECT status, reopened_at FROM findings").fetchone()
    assert row["status"] == "new" and row["reopened_at"]


def test_unparsed_rows_do_not_close_the_existing_summary(conn):
    ingest(conn, software.run(ctx_for(conn, SAMPLE), {}).findings)
    result = software.run(ctx_for(conn, "Name    Available\n2 upgrades available"), {})
    assert result.unavailable
    assert conn.execute("SELECT status FROM findings").fetchone()[0] == "new"
    assert conn.execute("SELECT count(*) FROM software").fetchone()[0] == 5


def test_missing_winget_is_reported_not_raised(conn):
    result = software.run(ctx_for(conn, None), {})
    assert result.findings == []
    assert result.unavailable and "winget" in result.unavailable[0]


def test_unreadable_output_leaves_the_table_alone(conn):
    software.run(ctx_for(conn, SAMPLE), {})
    result = software.run(ctx_for(conn, "something completely different"), {})
    assert result.unavailable
    assert conn.execute("SELECT COUNT(*) FROM software").fetchone()[0] == 5


def test_stats_count_unknown_versions(conn):
    software.run(ctx_for(conn, SAMPLE), {})
    conn.execute("UPDATE software SET installed = 'Unknown' WHERE package_id = 'Git.Git'")
    stats = software.stats(conn)
    assert stats["total"] == 5
    assert stats["unknown"] == 1


def test_outdated_software_has_no_attack_tag():
    assert attack.for_finding(module="software", guidance_key="software_updates") == []


def test_unknown_severity_guard():
    # Outdated software is a nudge, not a compromise: it must never escalate.
    finding = software.summary_finding(
        [software.Package("App", "Vendor.App", "1.0", "2.0", "winget")]
    )[0]
    assert finding.severity == "low"
    assert finding.escalate is False


# --------------------------------------------------------------------------
# Full Add/Remove Programs inventory
# --------------------------------------------------------------------------


def test_uninstall_entry_filters_system_components_and_updates():
    chrome = software._entry_from_values(
        {
            "DisplayName": "Google Chrome",
            "DisplayVersion": "159.0.8154.58",
            "Publisher": "Google LLC",
            "InstallDate": "20260101",
        }
    )
    assert chrome["name"] == "Google Chrome"
    assert chrome["version"] == "159.0.8154.58"
    assert software._entry_from_values({"DisplayName": "Hidden", "SystemComponent": 1}) is None
    assert software._entry_from_values(
        {"DisplayName": "KB123", "ParentKeyName": "Windows"}
    ) is None
    assert software._entry_from_values({"DisplayName": "Update for Edge"}) is None
    assert software._entry_from_values({"DisplayName": ""}) is None


def test_install_dates_are_readable():
    assert software._format_install_date("20261211") == "2026-12-11"
    assert software._format_install_date("2026-12-11") == "2026-12-11"
    assert software._format_install_date("") == ""


def test_names_are_normalised_for_matching():
    assert software.normalize_name("Google Chrome (x64)") == "google chrome"
    assert software.normalize_name("Microsoft Visual C++ 2015-2022 (x64)") == \
        "microsoft visual c++ 2015-2022"


def test_match_update_uses_the_normalised_name():
    updates = [
        {"name": "Google Chrome (x64)", "package_id": "Google.Chrome", "available": "160.0"},
    ]
    match = software.match_update("Google Chrome", updates)
    assert match is not None
    assert match["available"] == "160.0"
    assert software.match_update("Not Installed", updates) is None


# --------------------------------------------------------------------------
# Merged inventory
# --------------------------------------------------------------------------


def test_build_inventory_merges_current_outdated_and_winget_only():
    apps = [
        {
            "name": "Google Chrome",
            "version": "159.0",
            "publisher": "Google LLC",
            "installed": "2026-12-11",
            "location": "",
        },
        {
            "name": "Old App",
            "version": "1.0",
            "publisher": "Old Co",
            "installed": "",
            "location": "",
        },
        {
            "name": "Mystery App",
            "version": "Unknown",
            "publisher": "",
            "installed": "",
            "location": "",
        },
    ]
    updates = [
        {
            "name": "Old App",
            "package_id": "Old.App",
            "installed": "1.0",
            "available": "2.0",
            "source": "winget",
        },
        {
            "name": "Mystery App",
            "package_id": "Mystery.App",
            "installed": "Unknown",
            "available": "2.0",
            "source": "winget",
        },
        {
            "name": "Store App",
            "package_id": "Store.App",
            "installed": "1.0",
            "available": "1.1",
            "source": "msstore",
        },
    ]
    rows = software.build_inventory(apps, updates)
    by_name = {row["name"]: row for row in rows}
    assert by_name["Google Chrome"]["status"] == "current"
    assert by_name["Google Chrome"]["update"] is None
    assert by_name["Old App"]["status"] == "outdated"
    assert by_name["Old App"]["package_id"] == "Old.App"
    assert by_name["Mystery App"]["status"] == "unknown"
    assert by_name["Store App"]["origin"] == "winget"
    assert by_name["Store App"]["status"] == "outdated"
    assert "Store App" in {row["name"] for row in rows}


def test_filter_inventory_by_updates_unknown_and_query():
    rows = [
        {
            "name": "Chrome",
            "version": "159",
            "publisher": "Google",
            "package_id": "",
            "update": None,
            "status": "current",
        },
        {
            "name": "Old App",
            "version": "1.0",
            "publisher": "Old Co",
            "package_id": "Old.App",
            "update": {"available": "2.0"},
            "status": "outdated",
        },
        {
            "name": "Mystery",
            "version": "Unknown",
            "publisher": "",
            "package_id": "Mystery.App",
            "update": {"available": "2.0"},
            "status": "unknown",
        },
    ]
    assert [row["name"] for row in software.filter_inventory(rows, needs_update=True)] == [
        "Old App",
        "Mystery",
    ]
    assert [row["name"] for row in software.filter_inventory(rows, only_unknown=True)] == [
        "Mystery"
    ]
    assert [row["name"] for row in software.filter_inventory(rows, query="chrome")] == [
        "Chrome"
    ]
    assert [row["name"] for row in software.filter_inventory(rows, query="old co")] == [
        "Old App"
    ]
