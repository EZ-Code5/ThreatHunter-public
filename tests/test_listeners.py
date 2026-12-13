"""ATT&CK mapping, the listener inventory, and 4688 command-line hunting."""

from __future__ import annotations

import json

from hth import config
from hth.collectors import listeners
from hth.core import attack
from hth.core.models import CollectorContext


def ctx_for(conn, **kwargs) -> CollectorContext:
    defaults = dict(conn=conn, paths=config.PATHS, settings={}, run_powershell=None, run_command=None)
    defaults.update(kwargs)
    return CollectorContext(**defaults)


# --------------------------------------------------------------------------
# ATT&CK mapping
# --------------------------------------------------------------------------


def test_persistence_locations_map_to_techniques():
    assert attack.label(
        attack.for_finding(module="persistence", guidance_key="new_entry", evidence={"location": "run"})
    ) == "T1547.001"
    assert attack.label(
        attack.for_finding(
            module="persistence", guidance_key="new_entry", evidence={"location": "scheduled_task"}
        )
    ) == "T1053.005"
    assert attack.label(
        attack.for_finding(module="persistence", evidence={"location": "wmi_subscription"})
    ) == "T1546.003"


def test_command_lines_map_to_techniques():
    assert attack.label(
        attack.for_finding(module="eventlog", guidance_key="lolbin_vssadmin_delete")
    ) == "T1490"
    assert "T1059.001" in attack.label(
        attack.for_finding(module="eventlog", guidance_key="lolbin_powershell_encoded")
    )
    assert "T1562.004" in attack.label(
        attack.for_finding(module="eventlog", guidance_key="lolbin_netsh_firewall")
    )


def test_event_and_posture_rules_map():
    assert attack.label(attack.for_finding(module="eventlog", guidance_key="log_cleared")) == "T1070.001"
    assert attack.label(
        attack.for_finding(module="defender", guidance_key="defender_realtime")
    ) == "T1562.001"
    assert attack.label(
        attack.for_finding(module="persistence", guidance_key="broad_extension_permissions")
    ) == "T1176"


def test_unmapped_findings_get_no_tags():
    assert attack.for_finding(module="threatscan", guidance_key="ioc_hash") == []
    assert attack.for_finding(module="unknown", guidance_key=None) == []


def test_technique_label():
    techniques = [attack.Technique("T1", "one"), attack.Technique("T2", "two")]
    assert attack.label(techniques) == "T1, T2"


# --------------------------------------------------------------------------
# Listening ports
# --------------------------------------------------------------------------


def make_listener(**kwargs) -> listeners.Listener:
    defaults = dict(proto="tcp", address="0.0.0.0", port=445, process="svchost.exe",
                    exe=r"C:\Windows\System32\svchost.exe", pid=100)
    defaults.update(kwargs)
    return listeners.Listener(**defaults)


def test_expected_ports():
    assert listeners.is_expected_port(445)
    assert listeners.is_expected_port(3389)
    assert listeners.is_expected_port(51000)  # dynamic Windows range
    assert not listeners.is_expected_port(4444)


def test_scope_classification():
    assert make_listener(address="127.0.0.1").scope == "loopback"
    assert make_listener(address="::1").scope == "loopback"
    assert make_listener(address="0.0.0.0").scope == "lan"
    assert make_listener(address="::").scope == "lan"
    assert make_listener(address="10.0.0.5").scope == "lan"


def test_notable_rules(monkeypatch):
    monkeypatch.setattr(listeners, "is_system_path", lambda path: False)

    backdoor = make_listener(port=4444, expected=False)
    reasons = [reason for reason, _title, _why in listeners._notable(backdoor)]
    assert "listener_backdoor_port" in reasons

    writable = make_listener(port=9000, exe=r"C:\Users\bob\AppData\Local\Temp\x.exe",
                             expected=False, sig_status="unsigned")
    monkeypatch.setattr(listeners, "is_user_writable", lambda path: True)
    reasons = [reason for reason, _t, _w in listeners._notable(writable)]
    assert "listener_user_writable" in reasons

    unsigned = make_listener(port=9001, expected=False, sig_status="unsigned")
    monkeypatch.setattr(listeners, "is_user_writable", lambda path: False)
    reasons = [reason for reason, _t, _w in listeners._notable(unsigned)]
    assert "listener_unsigned_exposed" in reasons

    benign = make_listener(port=445, expected=True, sig_status="valid")
    assert listeners._notable(benign) == []


def test_sync_stores_without_a_first_scan_flood(conn, monkeypatch):
    monkeypatch.setattr(listeners, "resolve_signatures", lambda *a, **k: {})
    monkeypatch.setattr(listeners, "is_user_writable", lambda path: False)
    monkeypatch.setattr(listeners, "is_system_path", lambda path: True)

    ctx = ctx_for(conn)
    first, added = listeners.sync(ctx, [make_listener(port=445, expected=True, sig_status="valid")])
    assert added == 1
    assert first == [], "the first inventory is a baseline and must stay quiet"
    assert conn.execute("SELECT COUNT(*) FROM listeners").fetchone()[0] == 1

    second, added_again = listeners.sync(ctx, [make_listener(port=445, expected=True, sig_status="valid")])
    assert added_again == 0
    assert second == [], "an unchanged listener must not be reported twice"


def test_a_genuinely_new_listener_is_reported(conn, monkeypatch):
    monkeypatch.setattr(listeners, "resolve_signatures", lambda *a, **k: {})
    monkeypatch.setattr(listeners, "is_user_writable", lambda path: False)
    monkeypatch.setattr(listeners, "is_system_path", lambda path: True)

    ctx = ctx_for(conn)
    listeners.sync(ctx, [make_listener(port=445, expected=True, sig_status="valid")])
    findings, added = listeners.sync(
        ctx,
        [
            make_listener(port=445, expected=True, sig_status="valid"),
            make_listener(port=8443, expected=True, sig_status="valid"),
        ],
    )
    assert added == 1
    assert [f.guidance_key for f in findings] == ["listener_new"]
    assert "8443" in findings[0].title


def test_dual_stack_bindings_report_once(conn, monkeypatch):
    monkeypatch.setattr(listeners, "resolve_signatures", lambda *a, **k: {})
    monkeypatch.setattr(listeners, "is_user_writable", lambda path: False)
    monkeypatch.setattr(listeners, "is_system_path", lambda path: True)

    ctx = ctx_for(conn)
    listeners.sync(ctx, [make_listener(port=445, expected=True, sig_status="valid")])
    findings, _added = listeners.sync(
        ctx,
        [
            make_listener(port=445, expected=True, sig_status="valid"),
            make_listener(port=9012, address="0.0.0.0", expected=True, sig_status="valid"),
            make_listener(port=9012, address="::", expected=True, sig_status="valid"),
        ],
    )
    new_findings = [f for f in findings if f.guidance_key == "listener_new"]
    assert len(new_findings) == 1


def test_run_reports_counts(conn, monkeypatch):
    monkeypatch.setattr(listeners, "resolve_signatures", lambda *a, **k: {})
    monkeypatch.setattr(
        listeners,
        "collect",
        lambda: [
            make_listener(port=445, expected=True, sig_status="valid"),
            make_listener(port=4444, expected=False, sig_status="valid"),
        ],
    )
    result = listeners.run(ctx_for(conn), {})
    assert result.items == 2
    assert any("2 listening socket" in note for note in result.notes)
    assert any("backdoor port" in finding.title for finding in result.findings)


def test_stats(conn, monkeypatch):
    monkeypatch.setattr(listeners, "resolve_signatures", lambda *a, **k: {})
    ctx = ctx_for(conn)
    listeners.sync(
        ctx,
        [
            make_listener(port=445, expected=True, sig_status="valid"),
            make_listener(port=4444, address="127.0.0.1", expected=False, sig_status="unsigned"),
        ],
    )
    stats = listeners.stats(conn)
    assert stats["total"] == 2
    assert stats["exposed"] == 1
    assert stats["unexpected"] == 1
    assert stats["unsigned"] == 1


# --------------------------------------------------------------------------
# 4688 command-line hunting lives in the eventlog suite
# --------------------------------------------------------------------------


def test_attack_tags_are_json_safe():
    tags = attack.for_finding(module="persistence", evidence={"location": "run"})
    assert json.dumps([t.id for t in tags]) == '["T1547.001"]'
