"""CIS benchmark: parsing, per-control evaluation, scoring and persistence."""

from __future__ import annotations

import json

from hth import config
from hth.collectors import cis
from hth.core import guidance
from hth.core.models import CollectorContext

NET_ACCOUNTS = """
Force user logoff how long after time expires?:       Never
Minimum password age (days):                          1
Maximum password age (days):                          365
Minimum password length:                              8
Length of password history maintained:                24
Lockout threshold:                                    Never
Lockout duration (minutes):                           30
Lockout observation window (minutes):                 30
Computer role:                                        WORKSTATION
"""

AUDITPOL = """Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting
PC,System,Logon,{0cce9215-69ae-11d9-bed3-505054503030},Success and Failure,
PC,System,User Account Management,{0cce9235-69ae-11d9-bed3-505054503030},Success,
PC,System,Audit Policy Change,{0cce922f-69ae-11d9-bed3-505054503030},No Auditing,
"""


def probe_with(reg_values=None, **data) -> cis.Probe:
    values = reg_values or {}

    def reg(hive: str, path: str, name: str):
        return values.get((hive, path, name))

    return cis.Probe(
        reg=reg,
        data=data.get("data", {}),
        audit=data.get("audit", {}),
        accounts=data.get("accounts", {}),
        browsers=data.get("browsers", {}),
    )


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------


def test_parse_net_accounts():
    parsed = cis._parse_net_accounts(NET_ACCOUNTS)
    assert parsed["min_length"] == 8
    assert parsed["history"] == 24
    assert parsed["max_age"] == 365
    assert parsed["lockout_threshold"] == -1  # Never
    assert parsed["lockout_duration"] == 30
    assert parsed["lockout_window"] == 30


def test_parse_net_accounts_tolerates_garbage():
    assert cis._parse_net_accounts("") == {}
    assert cis._parse_net_accounts("no colon here") == {}


def test_password_history_none_means_zero():
    text = "Length of password history maintained:                None\n"
    assert cis._parse_net_accounts(text)["history"] == 0


def test_missing_policy_defaults_to_fail_but_secure_defaults_pass():
    """CIS measures policy: an unset policy is a failure unless the default is secure."""
    probe = probe_with()
    assert control("lpol.lm_hash").evaluate(probe)[0] == cis.FAIL
    assert control("lpol.wdigest").evaluate(probe)[0] == cis.PASS
    assert control("at.wu_auto").evaluate(probe)[0] == cis.PASS


def test_lsa_ppl_accepts_uefi_lock():
    assert control("lpol.lsa_ppl").evaluate(
        probe_with({("HKLM", cis.LSA, "RunAsPPL"): 2})
    )[0] == cis.PASS


def test_autorun_reads_hkcu_policy_too():
    assert control("lpol.autorun").evaluate(
        probe_with({("HKCU", cis.EXPLORER_POLICY, "NoDriveTypeAutoRun"): 0xFF})
    )[0] == cis.PASS
    assert control("lpol.autorun").evaluate(
        probe_with({("HKLM", cis.EXPLORER_POLICY, "NoDriveTypeAutoRun"): 0x95})
    )[0] == cis.FAIL


def test_parse_auditpol():
    parsed = cis._parse_auditpol(AUDITPOL)
    assert parsed["logon"] == (True, True)
    assert parsed["user account management"] == (True, False)
    assert parsed["audit policy change"] == (False, False)


def test_parse_auditpol_without_header():
    assert cis._parse_auditpol("garbage\n") == {}


# --------------------------------------------------------------------------
# Individual controls
# --------------------------------------------------------------------------


def control(control_id: str) -> cis.Control:
    return cis.CONTROLS_BY_ID[control_id]


def test_llmnr_control():
    llmnr = control("net.llmnr.disabled")
    assert llmnr.evaluate(probe_with({("HKLM", cis.DNS_CLIENT, "EnableMulticast"): 0}))[0] == cis.PASS
    assert llmnr.evaluate(probe_with({("HKLM", cis.DNS_CLIENT, "EnableMulticast"): 1}))[0] == cis.FAIL
    # Missing means "enabled by default" on Windows, which is a failure.
    status, observed = llmnr.evaluate(probe_with())
    assert status == cis.FAIL
    assert "default" in observed


def test_lm_hash_and_lanman_controls():
    probe = probe_with(
        {
            ("HKLM", cis.LSA, "NoLMHash"): 1,
            ("HKLM", cis.LSA, "LmCompatibilityLevel"): 3,
        }
    )
    assert control("lpol.lm_hash").evaluate(probe)[0] == cis.PASS
    assert control("lpol.lanman.level").evaluate(probe)[0] == cis.FAIL


def test_password_policy_controls():
    good = probe_with(accounts={"min_length": 14, "history": 24, "max_age": -1,
                                "lockout_threshold": 5, "lockout_duration": 15, "lockout_window": 15})
    assert control("acct.password.length").evaluate(good)[0] == cis.PASS
    assert control("acct.password.history").evaluate(good)[0] == cis.PASS
    assert control("acct.password.max_age").evaluate(good)[0] == cis.PASS
    assert control("acct.lockout.threshold").evaluate(good)[0] == cis.PASS

    bad = probe_with(accounts={"min_length": 8, "lockout_threshold": -1})
    assert control("acct.password.length").evaluate(bad)[0] == cis.FAIL
    assert control("acct.lockout.threshold").evaluate(bad)[0] == cis.FAIL
    assert control("acct.password.history").evaluate(probe_with())[0] == cis.UNKNOWN


def test_firewall_control():
    ok = probe_with(data={"firewall": [
        {"name": "Domain", "enabled": True, "inbound": "Block"},
        {"name": "Private", "enabled": True, "inbound": "Block"},
        {"name": "Public", "enabled": True, "inbound": "Block"},
    ]})
    assert control("net.firewall.enabled").evaluate(ok)[0] == cis.PASS

    disabled = probe_with(data={"firewall": [
        {"name": "Domain", "enabled": True, "inbound": "Block"},
        {"name": "Public", "enabled": False, "inbound": "Block"},
    ]})
    status, observed = control("net.firewall.enabled").evaluate(disabled)
    assert status == cis.FAIL and "Public" in observed

    assert control("net.firewall.enabled").evaluate(probe_with())[0] == cis.UNKNOWN


def test_defender_controls():
    probe = probe_with(data={"defender": {"realtime": True, "tamper": False, "asr": [1, 0]}})
    assert control("defender.realtime").evaluate(probe)[0] == cis.PASS
    assert control("defender.tamper").evaluate(probe)[0] == cis.FAIL
    assert control("defender.asr.block").evaluate(probe)[0] == cis.PASS
    assert control("defender.realtime").evaluate(probe_with()) [0] == cis.UNKNOWN


def test_audit_controls():
    probe = probe_with(audit={"logon": (True, True), "audit policy change": (False, False)})
    assert control("audit.logon").evaluate(probe)[0] == cis.PASS
    assert control("audit.policy_change").evaluate(probe)[0] == cis.FAIL
    assert control("audit.process").evaluate(probe)[0] == cis.UNKNOWN


def test_browser_checks_are_not_applicable_when_absent():
    assert control("edge.smartscreen").evaluate(probe_with())[0] == cis.NA
    assert control("chrome.safebrowsing").evaluate(probe_with())[0] == cis.NA


def test_browser_policy_pass_fail_and_unknown():
    edge = control("edge.smartscreen")
    assert edge.evaluate(probe_with({("HKLM", cis.EDGE_POLICY, "SmartScreenEnabled"): 1},
                                    browsers={"edge": True}))[0] == cis.PASS
    assert edge.evaluate(probe_with({("HKLM", cis.EDGE_POLICY, "SmartScreenEnabled"): 0},
                                    browsers={"edge": True}))[0] == cis.FAIL
    assert edge.evaluate(probe_with(browsers={"edge": True}))[0] == cis.UNKNOWN

    chrome = control("chrome.safebrowsing")
    assert chrome.evaluate(probe_with(
        {("HKLM", cis.CHROME_POLICY, "SafeBrowsingProtectionLevel"): 2},
        browsers={"chrome": True},
    ))[0] == cis.PASS
    assert chrome.evaluate(probe_with(
        {("HKLM", cis.CHROME_POLICY, "SafeBrowsingProtectionLevel"): 0},
        browsers={"chrome": True},
    ))[0] == cis.FAIL


def test_control_errors_become_unknown():
    """A control that raises must not abort the assessment."""

    def boom(probe):
        raise RuntimeError("nope")

    broken = cis.Control("x", "s", "t", "", "low", "", "", (), boom)
    results = cis.assess(probe_with(), controls=[broken])
    assert results[0].status == cis.UNKNOWN
    assert "RuntimeError" in results[0].observed or "error" in results[0].observed


# --------------------------------------------------------------------------
# Scoring
# --------------------------------------------------------------------------


def make_results(*statuses: str) -> list[cis.Result]:
    base = cis.CONTROLS[0]
    return [cis.Result(base, status, "observed") for status in statuses]


def test_score_and_grade():
    summary = cis.score(make_results(cis.PASS, cis.PASS, cis.PASS, cis.FAIL))
    assert summary["score"] == 75
    assert summary["grade"] == "C"
    assert summary["applicable"] == 4


def test_unknown_and_na_are_excluded_from_the_score():
    summary = cis.score(
        make_results(cis.PASS, cis.PASS, cis.FAIL, cis.UNKNOWN, cis.NA)
    )
    assert summary["score"] == 67
    assert summary["unknown"] == 1
    assert summary["not_applicable"] == 1
    assert summary["total"] == 5


def test_grade_bands():
    assert cis.score(make_results(*([cis.PASS] * 10)))["grade"] == "A"
    assert cis.score(make_results(*([cis.PASS] * 9), cis.FAIL))["grade"] == "A"
    assert cis.score(make_results(*([cis.FAIL] * 10)))["grade"] == "F"
    assert cis.score([])["score"] == 0


# --------------------------------------------------------------------------
# Persistence and the job
# --------------------------------------------------------------------------


def test_persist_and_summary(conn):
    results = [
        cis.Result(control("net.llmnr.disabled"), cis.PASS, "0"),
        cis.Result(control("lpol.lm_hash"), cis.FAIL, "None"),
    ]
    cis.persist(conn, results)
    summary = cis.summary(conn)
    assert summary["total"] == 2
    assert summary["score"] == 50
    assert summary["grade"] == "F"
    assert summary["checked_at"]

    rows = cis.result_rows(conn, status=cis.FAIL)
    assert [row["control_id"] for row in rows] == ["lpol.lm_hash"]

    sections = cis.sections(conn)
    assert sections and sections[0][1][0]["status"] == cis.FAIL, "failing sections come first"


def test_summary_before_any_assessment(conn):
    summary = cis.summary(conn)
    assert summary["total"] == 0
    assert summary["grade"] == "-"


def test_run_assesses_and_records(conn):
    def powershell(script, timeout=None):
        return json.dumps(
            {
                "defender": {"realtime": True, "behaviour": True, "ioav": True, "tamper": True,
                             "pua": "1", "cloud": "2", "asr": [1]},
                "firewall": [{"name": "Domain", "enabled": True, "inbound": "Block"}],
                "smb1": False,
                "smb_signing": True,
                "secureboot": True,
            }
        )

    def command(argv, timeout=None):
        if "auditpol" in argv[0]:
            return AUDITPOL
        return NET_ACCOUNTS

    ctx = CollectorContext(
        conn=conn,
        paths=config.PATHS,
        settings={},
        run_powershell=powershell,
        run_command=command,
    )
    result = cis.run(ctx, {})

    assert result.items == len(cis.CONTROLS)
    summary = cis.summary(conn)
    assert summary["total"] == len(cis.CONTROLS)
    assert summary["passed"] > 0
    assert any("CIS L1 aligned" in note for note in result.notes)

    history = cis.history(conn)
    assert len(history) == 1
    assert history[0]["score"] == summary["score"]
    assert history[0]["grade"] == summary["grade"]


# --------------------------------------------------------------------------
# Guidance
# --------------------------------------------------------------------------


def test_guidance_covers_llmnr_with_steps_and_a_command():
    entry = guidance.for_key("llmnr_disabled")
    assert entry is not None
    assert "multicast" in entry.what.lower()
    assert entry.how and entry.command and "EnableMulticast" in entry.command


def test_guidance_prefix_fallback_for_lolbins():
    entry = guidance.for_key("lolbin_certutil")
    assert entry is not None
    assert entry.key == "lolbin_powershell_encoded"


def test_guidance_unknown_key_returns_none():
    assert guidance.for_key("not-a-real-key", module="nope") is None
