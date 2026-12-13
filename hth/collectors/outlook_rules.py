"""Best-effort read-only Outlook inbox-rule audit.

Classic Outlook exposes rules through its COM object model. The collector only
runs when an Outlook profile directory exists, never changes a rule, and treats a
missing profile, a disabled COM object or a timeout as unavailable. New Outlook
may not expose rules this way; that is reported as unavailable, not clean.
"""

from __future__ import annotations

import json
import os
from typing import Any

from ..core.findings import resolve_clean_check
from ..core.models import CollectorContext, CollectorResult, RawFinding
from .common import state_finding, upsert_state

MODULE = "outlook"
CHECK = "outlook_rules"
ACTION_LABELS = {
    1: "move to folder",
    2: "copy to folder",
    3: "delete",
    4: "forward",
    5: "forward as attachment",
    6: "reply",
    7: "assign category",
    8: "mark as task",
    9: "display alert",
    10: "display message",
    11: "play sound",
    12: "mark as read",
    13: "run script",
    14: "stop processing",
    15: "new item alert",
}
SUSPICIOUS = {3, 4, 5, 13}
HIGH_SIGNAL = {4, 5, 13}

_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$outlook = New-Object -ComObject Outlook.Application
$ns = $outlook.GetNamespace('MAPI')
$rules = $ns.DefaultStore.GetRules()
$out = @()
foreach ($rule in $rules) {
    $actions = @()
    $conditions = @()
    try { foreach ($action in $rule.Actions) { $actions += [int]$action.ActionType } } catch {}
    try { foreach ($condition in $rule.Conditions) { $conditions += [int]$condition.ConditionType } } catch {}
    $out += [pscustomobject]@{
        name = [string]$rule.Name
        enabled = [bool]$rule.Enabled
        actions = $actions
        conditions = $conditions
    }
}
$out | ConvertTo-Json -Compress -Depth 4
"""


def profile_present() -> bool:
    candidates = [
        os.path.join(os.environ.get("LOCALAPPDATA", ""), "Microsoft", "Outlook"),
        os.path.join(os.environ.get("APPDATA", ""), "Microsoft", "Outlook"),
    ]
    return any(path and os.path.isdir(path) for path in candidates)


def _read_rules(ctx: CollectorContext) -> list[dict[str, Any]]:
    raw = ctx.run_powershell(_SCRIPT, timeout=30)
    if not raw or not raw.strip():
        return []
    try:
        parsed = json.loads(raw.strip())
    except ValueError:
        return []
    if isinstance(parsed, dict):
        parsed = [parsed]
    return [item for item in parsed if isinstance(item, dict)]


def run(ctx: CollectorContext, params: dict[str, Any] | None = None) -> CollectorResult:
    result = CollectorResult()
    if not profile_present():
        upsert_state(
            ctx.conn,
            CHECK,
            MODULE,
            "unavailable",
            {"reason": "no classic Outlook profile directory"},
        )
        result.unavailable.append("Outlook rules (no classic profile)")
        return result

    rules = _read_rules(ctx)
    if not rules:
        upsert_state(
            ctx.conn,
            CHECK,
            MODULE,
            "unavailable",
            {"reason": "Outlook COM returned no rules (New Outlook or COM unavailable)"},
        )
        result.unavailable.append("Outlook rules (COM unavailable)")
        return result

    suspects: list[dict[str, Any]] = []
    high_signal = False
    for rule in rules:
        if not rule.get("enabled", True):
            continue
        actions = [int(item) for item in rule.get("actions") or [] if isinstance(item, int)]
        hits = [item for item in actions if item in SUSPICIOUS]
        if not hits:
            continue
        high_signal = high_signal or any(item in HIGH_SIGNAL for item in hits)
        suspects.append(
            {
                "name": str(rule.get("name") or "unnamed rule")[:120],
                "actions": [ACTION_LABELS.get(item, f"action {item}") for item in hits],
                "conditions": rule.get("conditions") or [],
            }
        )

    status = "fail" if suspects else "ok"
    upsert_state(
        ctx.conn,
        CHECK,
        MODULE,
        status,
        {"rules": len(rules), "suspects": len(suspects)},
    )
    result.items = len(rules)
    if not suspects:
        resolve_clean_check(ctx.conn, MODULE, CHECK)
        return result

    high = high_signal
    findings: list[RawFinding] = [
        state_finding(
            CHECK,
            MODULE,
            f"Outlook has {len(suspects)} rule(s) that delete, forward or run a script",
            "Inbox rules can hide or exfiltrate mail. Forwarding and script actions are the "
            "highest-signal; verify each rule name, whether it is enabled, and who created it.",
            "medium" if high else "low",
            {"count": len(suspects), "rules": suspects[:20]},
        )
    ]
    result.findings.extend(findings)
    return result
