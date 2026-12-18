"""Authenticode signature checking.

There are two different questions and they need different mechanisms:

1. **Embedded signature** - the PKCS#7 blob inside the PE file. ``WinVerifyTrust``
   through ``ctypes`` answers this in ~4 ms and needs no subprocess.
2. **Catalog signature** - most Microsoft binaries (including ``notepad.exe``)
   are signed only through a security catalog (``.cat`` file), not inline. A
   naive WinVerifyTrust call reports every one of them as "unsigned", which
   would generate hundreds of false findings.

``Get-AuthenticodeSignature`` handles both, so it is the source of truth. It is
slow per process start (~250 ms) but fast in a loop, so the whole set of
uncached paths is checked in one batched PowerShell call
(:func:`verify_batch`) and cached in the ``files`` table by
:mod:`hth.core.signatures`.
"""

from __future__ import annotations

import ctypes
import json
import re
from ctypes import wintypes
from pathlib import Path
from typing import Any, Literal, NamedTuple

SigStatus = Literal["valid", "invalid", "unsigned", "untrusted", "unknown"]

TRUST_E_NOSIGNATURE = 0x800B0100
TRUST_E_SUBJECT_FORM_UNKNOWN = 0x800B0003
TRUST_E_PROVIDER_UNKNOWN = 0x800B0001
CERT_E_UNTRUSTEDROOT = 0x800B0109
CERT_E_CHAINING = 0x800B010A
TRUST_E_EXPLICIT_DISTRUST = 0x800B0111
TRUST_E_BAD_DIGEST = 0x80096010

_UNSIGNED_CODES = {TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN, TRUST_E_PROVIDER_UNKNOWN}
_UNTRUSTED_CODES = {CERT_E_UNTRUSTEDROOT, CERT_E_CHAINING, TRUST_E_EXPLICIT_DISTRUST}

_WTD_UI_NONE = 2
_WTD_REVOKE_NONE = 0
_WTD_CHOICE_FILE = 1
_WTD_STATEACTION_IGNORE = 0
_WTD_REVOCATION_CHECK_NONE = 0x10
_WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000

# PowerShell Status -> our vocabulary
_PS_STATUS_MAP: dict[str, SigStatus] = {
    "valid": "valid",
    "notsigned": "unsigned",
    "hashmismatch": "invalid",
    "nottrusted": "untrusted",
    "unknownerror": "unknown",
    "notsupportedfileformat": "unknown",
    "incompatible": "unknown",
}

_CN_RE = re.compile(r'(?:^|,\s*)CN=("(?:[^"]|"")*"|[^,]+)')

IS_WINDOWS = hasattr(ctypes, "windll")


class SignatureInfo(NamedTuple):
    """Trust verdict plus a human-readable publisher."""

    status: SigStatus
    signer: str | None = None
    detail: str = ""

    @property
    def is_valid(self) -> bool:
        return self.status == "valid"

    @property
    def is_trusted(self) -> bool:
        return self.status in {"valid", "untrusted"}


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _WINTRUST_FILE_INFO(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pcwszFilePath", wintypes.LPCWSTR),
        ("hFile", wintypes.HANDLE),
        ("pgKnownSubject", ctypes.POINTER(_GUID)),
    ]


class _WINTRUST_DATA(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pPolicyCallbackData", ctypes.c_void_p),
        ("pSIPClientData", ctypes.c_void_p),
        ("dwUIChoice", wintypes.DWORD),
        ("fdwRevocationChecks", wintypes.DWORD),
        ("dwUnionChoice", wintypes.DWORD),
        ("pFile", ctypes.POINTER(_WINTRUST_FILE_INFO)),
        ("dwStateAction", wintypes.DWORD),
        ("hWVTStateData", wintypes.HANDLE),
        ("pwszURLReference", wintypes.LPCWSTR),
        ("dwProvFlags", wintypes.DWORD),
        ("dwUIContext", wintypes.DWORD),
        ("pSignatureSettings", ctypes.c_void_p),
    ]


_VERIFY_V2 = _GUID(
    0xAAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE)
)


def verify_embedded(path: str | Path) -> SignatureInfo:
    """Check the inline signature only. Fast, but blind to catalog signatures."""
    if not IS_WINDOWS:
        return SignatureInfo("unknown", None, "not running on Windows")
    file_path = str(path)
    try:
        if not Path(file_path).is_file():
            return SignatureInfo("unknown", None, "file not found")
        wintrust = ctypes.WinDLL("wintrust.dll")  # type: ignore[attr-defined]
        file_info = _WINTRUST_FILE_INFO(
            ctypes.sizeof(_WINTRUST_FILE_INFO),
            file_path,
            None,
            None,
        )
        data = _WINTRUST_DATA(
            ctypes.sizeof(_WINTRUST_DATA),
            None,
            None,
            _WTD_UI_NONE,
            _WTD_REVOKE_NONE,
            _WTD_CHOICE_FILE,
            ctypes.pointer(file_info),
            _WTD_STATEACTION_IGNORE,
            None,
            None,
            _WTD_REVOCATION_CHECK_NONE | _WTD_CACHE_ONLY_URL_RETRIEVAL,
            0,
            None,
        )
        code = int(wintrust.WinVerifyTrust(None, ctypes.byref(_VERIFY_V2), ctypes.byref(data)))
        code &= 0xFFFFFFFF
        if code == 0:
            return SignatureInfo("valid", None, "embedded")
        if code in _UNSIGNED_CODES:
            return SignatureInfo("unsigned", None, f"0x{code:08X} (no embedded signature)")
        if code in _UNTRUSTED_CODES:
            return SignatureInfo("untrusted", None, f"0x{code:08X}")
        return SignatureInfo("invalid", None, f"0x{code:08X}")
    except Exception as exc:  # pragma: no cover - defensive
        return SignatureInfo("unknown", None, f"{type(exc).__name__}: {exc}")


def extract_signer(path: str | Path) -> str | None:
    """Publisher name from an *embedded* signature (offline fallback)."""
    try:
        from signify.authenticode.signed_file import SignedPEFile
    except Exception:  # pragma: no cover - optional dependency
        return None
    try:
        with open(path, "rb") as handle:
            pe = SignedPEFile(handle)
            for signed_data in pe.signed_datas:
                for certificate in signed_data.certificates:
                    name = _certificate_common_name(certificate)
                    if name:
                        return name
    except Exception:
        return None
    return None


def _certificate_common_name(certificate: Any) -> str | None:
    subject = getattr(certificate, "subject", None)
    if subject is None:
        return None
    method = getattr(subject, "rfc4514_string", None)
    if callable(method):
        try:
            match = _CN_RE.search(str(method()))
        except Exception:
            match = None
        if match:
            return match.group(1).strip()
    legacy = getattr(subject, "human_friendly", None)
    if callable(legacy):
        try:
            match = _CN_RE.search(str(legacy()))
        except Exception:
            match = None
        if match:
            return match.group(1).strip()
    native = getattr(subject, "native", None)
    if isinstance(native, dict):
        value = native.get("common_name")
        if isinstance(value, str):
            return value
    return None


# --------------------------------------------------------------------------
# Authoritative batch check (handles catalog signatures)
# --------------------------------------------------------------------------

_BATCH_SCRIPT = r"""
# A parent shell can put incompatible PowerShell modules first in PSModulePath.
Import-Module "$PSHOME\Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1" -ErrorAction Stop
$items = @({paths})
$out = @()
foreach ($p in $items) {{
    try {{
        $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
        $subject = $null
        if ($sig.SignerCertificate) {{ $subject = $sig.SignerCertificate.Subject }}
        $out += [pscustomobject]@{{ path = $p; status = [string]$sig.Status; subject = $subject }}
    }} catch {{
        $out += [pscustomobject]@{{ path = $p; status = 'Error'; subject = $null }}
    }}
}}
ConvertTo-Json -InputObject $out -Compress -Depth 3
"""

CHUNK_SIZE = 60


def _ps_quote(path: str) -> str:
    return "'" + path.replace("'", "''") + "'"


def map_ps_status(status: str, subject: str | None) -> SignatureInfo:
    """Translate a ``Get-AuthenticodeSignature`` Status into our model."""
    signer = None
    if subject:
        match = _CN_RE.search(subject)
        signer = match.group(1).strip() if match else subject
        if signer.startswith('"') and signer.endswith('"'):
            signer = signer[1:-1].replace('""', '"')
    verdict = _PS_STATUS_MAP.get(status.strip().lower(), "unknown")
    return SignatureInfo(verdict, signer, status)


def verify_batch(
    paths: list[str | Path],
    run_powershell: Any,
    *,
    chunk_size: int = CHUNK_SIZE,
) -> dict[str, SignatureInfo]:
    """Authoritatively check many files, chunked into few PowerShell calls.

    ``run_powershell`` has the signature ``(script: str) -> str | None`` and is
    injected so tests never launch a real process.
    """
    unique = [str(Path(p)) for p in dict.fromkeys(str(p) for p in paths)]
    results: dict[str, SignatureInfo] = {}
    if not unique or run_powershell is None:
        return results

    for start in range(0, len(unique), chunk_size):
        chunk = unique[start : start + chunk_size]
        script = _BATCH_SCRIPT.format(paths=", ".join(_ps_quote(p) for p in chunk))
        raw = run_powershell(script)
        if not raw:
            continue
        try:
            parsed = json.loads(raw.strip())
        except ValueError:
            continue
        if isinstance(parsed, dict):
            parsed = [parsed]
        for item in parsed:
            if not isinstance(item, dict):
                continue
            path = str(item.get("path") or "")
            if not path:
                continue
            status = str(item.get("status") or "Error")
            if status.lower() == "error":
                results[path] = SignatureInfo("unknown", None, "powershell error")
                continue
            results[path] = map_ps_status(status, item.get("subject"))
    return results
