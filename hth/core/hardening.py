"""A deliberately tiny set of reversible hardening actions.

Only three settings are offered, each one strengthening the machine:

* **LLMNR off** - stops multicast name resolution being used for spoofing.
* **AutoPlay/AutoRun off** - stops removable media starting programs.
* **4688 command lines** - records command lines in process-creation events.

Every write is preceded by a JSON backup of the exact previous values, recorded
in the audit log with an undo payload, and applied only by an elevated worker
that the user launches through UAC. Nothing runs automatically and there is no
free-form command entry.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .. import config
from ..core.findings import utcnow
from .winapi import registry

MODULE = "hardening"
AUDIT_SUBCATEGORY = "Process Creation"
REG_DWORD = registry.winreg.REG_DWORD

LSA = r"SYSTEM\CurrentControlSet\Control\Lsa"
SYSTEM_POLICY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
EXPLORER_POLICY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"
SMARTSCREEN_POLICY = r"SOFTWARE\Policies\Microsoft\Windows\System"
PS_LOGGING = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
SMB_CLIENT = r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters"
SMB_SERVER = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
WINRM = r"SYSTEM\CurrentControlSet\Services\WinRM"


@dataclass(frozen=True, slots=True)
class RegSpec:
    hive: str
    path: str
    name: str
    value: int

    @property
    def target(self) -> str:
        return f"{self.hive}\\{self.path}\\{self.name}"


@dataclass(frozen=True, slots=True)
class HardeningAction:
    key: str
    title: str
    summary: str
    why: str
    registry: tuple[RegSpec, ...]
    audit: bool = False
    caveat: str = ""
    preview: tuple[str, ...] = field(default_factory=tuple)


LLMNR = RegSpec(
    "HKLM",
    r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
    "EnableMulticast",
    0,
)
AUTORUN = RegSpec(
    "HKLM",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer",
    "NoDriveTypeAutoRun",
    255,
)
AUTOPLAY = RegSpec(
    "HKLM",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer",
    "NoAutoplayfornonVolume",
    1,
)
AUDIT = RegSpec(
    "HKLM",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit",
    "ProcessCreationIncludeCmdLine_Enabled",
    1,
)

ACTIONS: dict[str, HardeningAction] = {
    "llmnr": HardeningAction(
        key="llmnr",
        title="Disable LLMNR",
        summary="Stop Windows from answering multicast name queries.",
        why=(
            "LLMNR lets any machine on the local network answer for a name. It is how "
            "responder-style tools collect hashes and redirect traffic. DNS still works; "
            "only the fallback multicast lookup is disabled."
        ),
        registry=(LLMNR,),
        caveat="On a network that relies on LLMNR for discovery, other devices may take longer to appear.",
        preview=(
            'reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient" '
            "/v EnableMulticast /t REG_DWORD /d 0 /f",
        ),
    ),
    "autorun": HardeningAction(
        key="autorun",
        title="Disable AutoPlay and AutoRun",
        summary="Stop USB drives and other media starting programs by themselves.",
        why=(
            "AutoRun executes whatever the media says when it is connected. Removable-media "
            "malware - including the shortcut-worm family - depends on it."
        ),
        registry=(AUTORUN, AUTOPLAY),
        caveat="You will still see the drive in Explorer; only the automatic prompt/launch is suppressed.",
        preview=(
            'reg add "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer" '
            "/v NoDriveTypeAutoRun /t REG_DWORD /d 255 /f",
            'reg add "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer" '
            "/v NoAutoplayfornonVolume /t REG_DWORD /d 1 /f",
        ),
    ),
    "audit_4688": HardeningAction(
        key="audit_4688",
        title="Record command lines in 4688 events",
        summary="Turn on process-creation auditing and include the command line.",
        why=(
            "Without this policy Windows records that a process started but not what it "
            "ran. It is what makes the app's 4688 hunting (shadow-copy deletion, encoded "
            "PowerShell, bcdedit) useful."
        ),
        registry=(AUDIT,),
        audit=True,
        caveat="The Security log grows faster; Windows rotates it. Failure auditing is left as it was.",
        preview=(
            'auditpol /set /subcategory:"Process Creation" /success:enable',
            'reg add "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit" '
            "/v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f",
        ),
    ),
    "ps_logging": HardeningAction(
        key="ps_logging",
        title="Turn on PowerShell script-block logging",
        summary="Record the PowerShell blocks that run, including obfuscated ones.",
        why=(
            "Encoded and fileless PowerShell is one of the most common execution paths. "
            "Script-block logging captures the code itself, not just the fact that powershell.exe ran."
        ),
        registry=(RegSpec("HKLM", PS_LOGGING, "EnableScriptBlockLogging", 1),),
        caveat="The event log grows with PowerShell use; Windows rotates it.",
        preview=(
            'reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging" '
            "/v EnableScriptBlockLogging /t REG_DWORD /d 1 /f",
        ),
    ),
    "smartscreen": HardeningAction(
        key="smartscreen",
        title="Enforce SmartScreen",
        summary="Block known-bad downloads and apps before they run.",
        why=(
            "SmartScreen checks reputation at launch. The policy makes the setting explicit so "
            "another program cannot quietly turn it off."
        ),
        registry=(RegSpec("HKLM", SMARTSCREEN_POLICY, "EnableSmartScreen", 1),),
        caveat="You may see an extra 'Windows protected your PC' prompt for new installers.",
        preview=(
            'reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System" '
            "/v EnableSmartScreen /t REG_DWORD /d 1 /f",
        ),
    ),
    "last_user": HardeningAction(
        key="last_user",
        title="Hide the last signed-in user",
        summary="Do not show the account name on the sign-in screen.",
        why="The account name half-solves a guess for someone standing at the keyboard.",
        registry=(RegSpec("HKLM", SYSTEM_POLICY, "DontDisplayLastUserName", 1),),
        preview=(
            'reg add "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" '
            "/v DontDisplayLastUserName /t REG_DWORD /d 1 /f",
        ),
    ),
    "anon_shares": HardeningAction(
        key="anon_shares",
        title="Block anonymous share and account enumeration",
        summary="Stop anonymous users listing shares and local accounts.",
        why="Anonymous enumeration gives an attacker a map of the machine before trying anything.",
        registry=(
            RegSpec("HKLM", LSA, "RestrictAnonymous", 1),
            RegSpec("HKLM", LSA, "RestrictAnonymousSAM", 1),
        ),
        caveat="Legacy devices that rely on anonymous share listing may stop seeing this PC.",
        preview=(
            'reg add "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa" '
            "/v RestrictAnonymous /t REG_DWORD /d 1 /f",
            'reg add "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa" '
            "/v RestrictAnonymousSAM /t REG_DWORD /d 1 /f",
        ),
    ),
    "smb_signing": HardeningAction(
        key="smb_signing",
        title="Require SMB signing (client and server)",
        summary="Reject unsigned SMB traffic in both directions.",
        why="Unsigned SMB can be relayed or tampered with on a shared network.",
        registry=(
            RegSpec("HKLM", SMB_CLIENT, "RequireSecuritySignature", 1),
            RegSpec("HKLM", SMB_SERVER, "RequireSecuritySignature", 1),
        ),
        caveat="An old NAS or printer that does not sign SMB may stop connecting. Undo if so.",
        preview=(
            'reg add "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters" '
            "/v RequireSecuritySignature /t REG_DWORD /d 1 /f",
            'reg add "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters" '
            "/v RequireSecuritySignature /t REG_DWORD /d 1 /f",
        ),
    ),
    "lanman": HardeningAction(
        key="lanman",
        title="Allow only NTLMv2 (LAN Manager level 5)",
        summary="Refuse LM and NTLMv1 authentication.",
        why="LM and NTLMv1 challenge-response hashes are crackable with commodity tools.",
        registry=(RegSpec("HKLM", LSA, "LmCompatibilityLevel", 5),),
        caveat="Very old devices that only speak NTLMv1 will no longer connect.",
        preview=(
            'reg add "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa" '
            "/v LmCompatibilityLevel /t REG_DWORD /d 5 /f",
        ),
    ),
}


def _backup_dir() -> Path:
    path = config.PATHS.backup_dir / "hardening"
    path.mkdir(parents=True, exist_ok=True)
    return path


# --------------------------------------------------------------------------
# Reading current state
# --------------------------------------------------------------------------


def _registry_state(spec: RegSpec) -> dict[str, Any]:
    current = registry.read_value(spec.hive, spec.path, spec.name)
    return {
        "hive": spec.hive,
        "path": spec.path,
        "name": spec.name,
        "target": spec.target,
        "exists": current is not None,
        "value": current.value if current is not None else None,
        "type_code": current.type_code if current is not None else None,
        "applied": current is not None and current.value == spec.value,
    }


def _describe(action: HardeningAction, values: list[dict[str, Any]]) -> str:
    if action.key == "llmnr":
        row = values[0]
        if not row["exists"]:
            return "not set - LLMNR is on"
        return "disabled" if row["applied"] else f"set to {row['value']} - LLMNR is on"
    if action.key == "autorun":
        row = values[0]
        if not row["exists"]:
            return "not set - AutoRun is on"
        return "disabled" if row["applied"] else f"set to {row['value']} - AutoRun is on"
    if action.audit:
        row = values[0]
        if not row["exists"]:
            return "command lines are not recorded"
        return "command lines are recorded" if row["applied"] else "policy present but not 1"
    if all(row["applied"] for row in values):
        return "applied"
    if all(not row["exists"] for row in values):
        return "not configured"
    current = ", ".join(
        f"{row['target'].rsplit('\\\\', 1)[-1]}={row['value']}" for row in values
    )
    return f"partially set ({current})"


def read_state(conn: Any, key: str) -> dict[str, Any]:
    action = ACTIONS[key]
    values = [_registry_state(spec) for spec in action.registry]
    return {
        "applied": all(row["applied"] for row in values),
        "values": values,
        "current": _describe(action, values),
        "audit_policy": "read when applied" if action.audit else None,
    }


def cards(conn: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for key, action in ACTIONS.items():
        state = read_state(conn, key)
        last = conn.execute(
            "SELECT * FROM actions WHERE kind = 'hardening' AND target = ?"
            " AND undone_at IS NULL ORDER BY id DESC LIMIT 1",
            (key,),
        ).fetchone()
        out.append(
            {
                "key": key,
                "title": action.title,
                "summary": action.summary,
                "why": action.why,
                "caveat": action.caveat,
                "preview": action.preview,
                "applied": state["applied"],
                "current": state["current"],
                "audit_policy": state["audit_policy"],
                "last_action": last,
            }
        )
    return out


# --------------------------------------------------------------------------
# Audit policy (only read/written by the elevated worker)
# --------------------------------------------------------------------------


def _audit_get(ctx: Any) -> int:
    script = (
        '$out = & auditpol /get /subcategory:"' + AUDIT_SUBCATEGORY + '" /r 2>&1 | Out-String; '
        "if ($LASTEXITCODE -ne 0) { 'HTH_FAIL'; $out } else { 'HTH_OK'; $out }"
    )
    text = ctx.run_powershell(script) if ctx.run_powershell else None
    if not text or not text.lstrip().startswith("HTH_OK"):
        raise RuntimeError("could not read the current audit policy; refusing to change it")
    for line in reversed(text.splitlines()):
        parts = [part.strip() for part in line.split(",")]
        if parts and parts[-1].isdigit() and int(parts[-1]) in {0, 1, 2, 3}:
            return int(parts[-1])
    raise RuntimeError("could not parse the current audit policy; refusing to change it")


def _audit_set(ctx: Any, bits: int) -> None:
    success = "enable" if bits & 1 else "disable"
    failure = "enable" if bits & 2 else "disable"
    script = (
        '$out = & auditpol /set /subcategory:"' + AUDIT_SUBCATEGORY + '" '
        f"/success:{success} /failure:{failure} 2>&1 | Out-String; "
        "if ($LASTEXITCODE -ne 0) { 'HTH_FAIL'; $out } else { 'HTH_OK' }"
    )
    text = ctx.run_powershell(script) if ctx.run_powershell else None
    if not text or not text.lstrip().startswith("HTH_OK"):
        raise RuntimeError("auditpol refused the change")


# --------------------------------------------------------------------------
# Apply / restore
# --------------------------------------------------------------------------


def capture(ctx: Any, action: HardeningAction) -> dict[str, Any]:
    values = [_registry_state(spec) for spec in action.registry]
    audit_bits = _audit_get(ctx) if action.audit else None
    return {
        "action": action.key,
        "captured_at": utcnow(),
        "registry": values,
        "audit_bits": audit_bits,
    }


def _write_backup(action: HardeningAction, payload: dict[str, Any]) -> Path:
    stamp = utcnow().replace(":", "").replace("+", "_")
    path = _backup_dir() / f"{action.key}-{stamp}.json"
    path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    return path


def _apply_registry(spec: RegSpec) -> None:
    if not registry.write_value(spec.hive, spec.path, spec.name, spec.value, REG_DWORD):
        raise PermissionError(f"could not write {spec.target} (administrator rights are required)")


def _restore_payload(ctx: Any, payload: dict[str, Any]) -> None:
    for row in payload.get("registry") or []:
        hive = str(row.get("hive") or "HKLM")
        path = str(row.get("path") or _path_from_target(str(row.get("target"))))
        name = str(row.get("name") or "")
        if row.get("exists"):
            ok = registry.write_value(
                hive,
                path,
                name,
                row.get("value"),
                int(row.get("type_code") or REG_DWORD),
            )
        else:
            ok = registry.delete_value(hive, path, name)
        if not ok:
            raise PermissionError(f"could not restore {row.get('target')}")
    if payload.get("audit_bits") is not None:
        _audit_set(ctx, int(payload["audit_bits"]))


def _path_from_target(target: str) -> str:
    """``HKLM\\SOFTWARE\\...\\Value`` -> the key path (used by older backups)."""
    parts = target.split("\\")
    if len(parts) < 2:
        return ""
    return "\\".join(parts[1:-1])


def apply(ctx: Any, key: str) -> tuple[int, Path]:
    """Back up and apply one action. Returns (action id, backup path)."""
    from ..core import actions

    if not ctx.is_elevated:
        raise PermissionError("this change needs administrator approval")
    action = ACTIONS[key]
    backup = capture(ctx, action)
    path = _write_backup(action, backup)

    try:
        for spec in action.registry:
            _apply_registry(spec)
        if action.audit:
            _audit_set(ctx, int(backup["audit_bits"]) | 1)
        state = read_state(ctx.conn, key)
        if action.audit and (_audit_get(ctx) & 1) == 0:
            raise RuntimeError("process-creation auditing did not turn on")
        if not state["applied"]:
            raise RuntimeError("the registry value did not take effect")
    except Exception:
        import contextlib

        with contextlib.suppress(Exception):
            _restore_payload(ctx, backup)
        raise

    action_id = actions.record_action(
        ctx.conn,
        kind="hardening",
        target=key,
        detail={"backup_file": str(path), "title": action.title},
        undo={
            "operation": "hardening_restore",
            "action": key,
            "backup": str(path),
        },
    )
    return action_id, path


def restore(ctx: Any, *, backup: str, action_id: int | None = None) -> None:
    """Put the previous values back; the caller must already be elevated."""
    if not ctx.is_elevated:
        raise PermissionError("restoring this change needs administrator approval")
    path = Path(backup)
    if not path.is_file():
        raise FileNotFoundError(str(path))
    payload = json.loads(path.read_text(encoding="utf-8"))
    _restore_payload(ctx, payload)
    if action_id is not None:
        ctx.conn.execute(
            "UPDATE actions SET undone_at = ? WHERE id = ?", (utcnow(), action_id)
        )


def run(ctx: Any, params: dict[str, Any] | None = None) -> Any:
    """Job handler for applying or restoring one hardening action."""
    from ..core.models import CollectorResult

    result = CollectorResult()
    options = params or {}
    key = str(options.get("action") or "")
    if key not in ACTIONS:
        result.unavailable.append(f"unknown hardening action: {key or '(none)'}")
        return result
    if not ctx.is_elevated:
        result.unavailable.append("administrator approval was not granted")
        return result

    if options.get("undo"):
        restore(
            ctx,
            backup=str(options.get("backup") or ""),
            action_id=int(options["action_id"]) if options.get("action_id") else None,
        )
        result.items = 1
        result.notes.append(f"Restored the previous state of {ACTIONS[key].title}.")
        return result

    action_id, path = apply(ctx, key)
    result.items = 1
    result.notes.append(f"Applied {ACTIONS[key].title}. Backup: {path.name}")
    ctx.note(f"hardening {key}: action {action_id}")
    return result
