"""Event-log hunting: grouping, thresholds and channel availability."""

from __future__ import annotations

import json

from hth import config
from hth.collectors import eventlog
from hth.core import attack
from hth.core.models import CollectorContext


def ctx_for(conn, *, elevated=False, output=None) -> CollectorContext:
    return CollectorContext(
        conn=conn,
        paths=config.PATHS,
        settings={},
        is_elevated=elevated,
        run_powershell=(lambda script, timeout=None: output) if output is not None else None,
        run_command=None,
    )


def event(log: str, event_id: int, time: str = "2026-12-10T02:00:00+00:00") -> dict:
    return {
        "log": log,
        "id": event_id,
        "time": time,
        "provider": "Test",
        "message": "something happened",
    }


def test_log_cleared_is_high_and_grouped_per_day():
    findings = eventlog.build_findings(
        [event("Security", 1102), event("Security", 1102, "2026-12-10T03:00:00+00:00")]
    )
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert findings[0].escalate is True
    assert "2 event(s)" in findings[0].title


def test_different_days_produce_separate_findings():
    findings = eventlog.build_findings(
        [event("Security", 1102, "2026-12-09T23:00:00+00:00"), event("Security", 1102, "2026-12-10T01:00:00+00:00")]
    )
    assert len(findings) == 2


def test_failed_logon_threshold():
    nine = [event("Security", 4625) for _ in range(9)]
    assert eventlog.build_findings(nine) == []

    ten = [event("Security", 4625) for _ in range(10)]
    findings = eventlog.build_findings(ten)
    assert findings and findings[0].severity == "low"


def test_unknown_and_mismatched_logs_are_ignored():
    assert eventlog.build_findings([event("Security", 9999)]) == []
    assert eventlog.build_findings([event("System", 1102)]) == []


def test_service_install_is_medium():
    findings = eventlog.build_findings([event("System", 7045)])
    assert findings[0].severity == "medium"
    assert "service" in findings[0].title.lower()


def test_run_parses_powershell_output(conn):
    payload = json.dumps(
        {
            "events": [event("System", 7045)],
            "security_readable": True,
        }
    )
    result = eventlog.run(ctx_for(conn, output=payload), {})
    assert result.items == 1
    assert len(result.findings) == 1


def test_security_channel_unreadable_is_reported(conn):
    payload = json.dumps({"events": [], "security_readable": False})
    result = eventlog.run(ctx_for(conn, output=payload), {})
    assert any("Security event log" in item for item in result.unavailable)
    assert any("no matching events" in note for note in result.notes)


def test_missing_powershell_marks_unavailable(conn):
    result = eventlog.run(ctx_for(conn, output=None), {})
    assert any("Event logs" in item for item in result.unavailable)


def test_unparseable_output_is_contained(conn):
    result = eventlog.run(ctx_for(conn, output="not json"), {})
    assert any("unparseable" in item for item in result.unavailable)


def test_rules_are_well_formed():
    keys = [rule.key for rule in eventlog.RULES]
    assert len(keys) == len(set(keys))
    assert all(rule.severity in {"high", "medium", "low", "info"} for rule in eventlog.RULES)
    assert all(rule.log in {"Security", "System"} for rule in eventlog.RULES)


# --------------------------------------------------------------------------
# Sysmon (optional)
# --------------------------------------------------------------------------

SYSMON_TEMP = {
    "log": "Sysmon",
    "id": 1,
    "time": "2026-12-12T02:00:00+00:00",
    "message": (
        "Process Create:\n"
        r"Image: C:\Users\bob\AppData\Local\Temp\dropper.exe" "\n"
        r"ParentImage: C:\Windows\explorer.exe" "\n"
        r"CommandLine: dropper.exe /silent"
    ),
}
SYSMON_OFFICE = {
    "log": "Sysmon",
    "id": 1,
    "time": "2026-12-12T03:00:00+00:00",
    "message": (
        "Process Create:\n"
        r"Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" "\n"
        r"ParentImage: C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE" "\n"
        r"CommandLine: powershell -enc AAAA"
    ),
}


def test_sysmon_field_parsing():
    fields = eventlog.sysmon_fields(SYSMON_OFFICE["message"])
    assert fields["parentimage"].lower().endswith("winword.exe")
    assert fields["image"].lower().endswith("powershell.exe")


def test_sysmon_flags_temp_launch():
    findings = eventlog.sysmon_findings([SYSMON_TEMP])
    assert len(findings) == 1
    assert "temporary folder" in findings[0].title
    assert findings[0].severity == "medium"


def test_sysmon_flags_office_spawning_a_shell():
    findings = eventlog.sysmon_findings([SYSMON_OFFICE])
    assert len(findings) == 1
    assert "spawned a shell" in findings[0].title
    assert "winword.exe" in findings[0].evidence["examples"][0]["parent"].lower()


def test_sysmon_ignores_ordinary_processes():
    ordinary = {
        "log": "Sysmon",
        "id": 1,
        "time": "2026-12-12T04:00:00+00:00",
        "message": (
            r"Image: C:\Program Files\App\app.exe" "\n"
            r"ParentImage: C:\Windows\explorer.exe"
        ),
    }
    assert eventlog.sysmon_findings([ordinary]) == []


def test_sysmon_findings_are_grouped_per_day():
    findings = eventlog.sysmon_findings([SYSMON_TEMP, {**SYSMON_TEMP, "time": "2026-12-12T05:00:00+00:00"}])
    assert len(findings) == 1
    assert findings[0].evidence["count"] == 2


def test_sysmon_absent_is_recorded(conn):
    payload = json.dumps({"events": [], "security_readable": False, "sysmon": {"present": False}})
    eventlog.run(ctx_for(conn, output=payload), {})
    info = eventlog.sysmon_info(conn)
    assert info["known"] is True
    assert info["present"] is False


def test_sysmon_present_is_recorded(conn):
    payload = json.dumps(
        {
            "events": [SYSMON_TEMP],
            "security_readable": True,
            "sysmon": {"present": True, "record_count": 1234},
        }
    )
    result = eventlog.run(ctx_for(conn, output=payload), {})
    info = eventlog.sysmon_info(conn)
    assert info["present"] is True
    assert info["records"] == 1234
    assert any("temporary folder" in f.title for f in result.findings)


# --------------------------------------------------------------------------
# 4688 command-line hunting
# --------------------------------------------------------------------------

CREATION_4688 = (
    "A new process has been created.\r\n\r\n"
    "Creator Subject:\r\n\tSecurity ID:\t\tS-1-5-21\r\n"
    "Process Information:\r\n"
    "\tNew Process ID:\t\t0x1a2b\r\n"
    "\tNew Process Name:\tC:\\Windows\\System32\\{image}\r\n"
    "\tCreator Process Name:\tC:\\Windows\\explorer.exe\r\n"
    "\tCommandLine:\t{command}\r\n"
)


def process_event(image: str, command: str, time: str = "2026-12-12T02:00:00+00:00") -> dict:
    return {
        "log": "Security",
        "id": 4688,
        "time": time,
        "message": CREATION_4688.format(image=image, command=command),
    }


def test_event_field_parsing():
    fields = eventlog.event_fields(process_event("cmd.exe", "cmd.exe /c whoami")["message"])
    assert fields["new process name"].lower().endswith("cmd.exe")
    assert fields["commandline"] == "cmd.exe /c whoami"


def test_shadow_copy_deletion_is_high():
    findings = eventlog.command_line_findings(
        [process_event("vssadmin.exe", "vssadmin.exe delete shadows /all /quiet")]
    )
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert findings[0].escalate is True
    assert "T1490" in attack.label(
        attack.for_finding(module="eventlog", guidance_key=findings[0].guidance_key)
    )


def test_encoded_powershell_is_medium():
    findings = eventlog.command_line_findings(
        [process_event("powershell.exe", "powershell.exe -nop -w hidden -enc SQBFAFgA")]
    )
    assert findings and findings[0].severity == "medium"


def test_benign_command_has_no_finding():
    assert eventlog.command_line_findings(
        [process_event("notepad.exe", "notepad.exe C:\\Users\\bob\\notes.txt")]
    ) == []


def test_missing_command_line_is_skipped():
    event = {"log": "Security", "id": 4688, "time": "2026-12-12T02:00:00+00:00", "message": "nothing useful"}
    assert eventlog.command_line_findings([event]) == []


def test_command_findings_group_per_day():
    findings = eventlog.command_line_findings(
        [
            process_event("vssadmin.exe", "vssadmin delete shadows /all"),
            process_event("vssadmin.exe", "vssadmin delete shadows /all", "2026-12-12T09:00:00+00:00"),
        ]
    )
    assert len(findings) == 1
    assert findings[0].evidence["count"] == 2


def test_run_surfaces_4688_findings(conn):
    payload = json.dumps(
        {
            "events": [process_event("vssadmin.exe", "vssadmin delete shadows /all")],
            "security_readable": True,
            "sysmon": {"present": False},
        }
    )
    result = eventlog.run(ctx_for(conn, output=payload), {})
    assert any("Suspicious command executed" in f.title for f in result.findings)


def test_sysmon_event_ids_are_stored_and_exposed(conn):
    payload = json.dumps(
        {
            "events": [],
            "security_readable": False,
            "sysmon": {"present": True, "record_count": 42, "event_ids": [22]},
        }
    )
    eventlog.run(ctx_for(conn, output=payload), {})
    info = eventlog.sysmon_info(conn)
    assert info["present"] is True
    assert info["records"] == 42
    assert info["event_ids"] == [22]

