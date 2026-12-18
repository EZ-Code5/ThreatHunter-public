"""Read-only Windows AppxPackaging.h checks for an installed package member."""

from __future__ import annotations

import ctypes as ct
import os
from contextlib import ExitStack
from pathlib import Path
from uuid import UUID

_FACTORY = UUID("5842a140-ff9f-4166-8f5c-62f5b7b0c781")
_INTERFACE = UUID("beb94909-e451-438b-b5a7-d79e767b75d8")


def validate_member(root: Path, member: Path) -> bool | None:
    """True for a signed map and matching bytes, False for a hash mismatch.

    Unsupported, absent and unverifiable members return None. The caller checks
    package registration, signer trust, file types and stability separately.
    """
    if os.name != "nt" or not member.is_relative_to(root) or ".." in member.parts:
        return None
    ptr = ct.c_void_p
    text = ct.c_wchar_p
    ole = ct.windll.ole32
    with ExitStack() as stack:
        def output():
            obj = ptr()
            stack.callback(lambda: ct.WINFUNCTYPE(ct.c_ulong)(2, "Release")(obj) if obj else None)
            return obj

        def stream(path: Path):
            obj = output()
            # STGM_READ | STGM_SHARE_DENY_WRITE. Never create or modify files.
            hr = ct.windll.shlwapi.SHCreateStreamOnFileEx(
                text(str(path)), 0x20, 0, False, None, ct.byref(obj)
            )
            if hr != 0 or not obj:
                raise OSError("Package stream unavailable")
            return obj

        try:
            hr = ole.CoInitializeEx(None, 0)
            if hr in (0, 1):
                stack.callback(ole.CoUninitialize)
            elif hr != -2147417850:  # RPC_E_CHANGED_MODE: already initialized as STA
                return None
            factory = output()
            if ole.CoCreateInstance(_FACTORY.bytes_le, None, 1, _INTERFACE.bytes_le,
                                    ct.byref(factory)) != 0 or not factory:
                return None
            # Slots follow IUnknown and the interface order in AppxPackaging.h.
            create = ct.WINFUNCTYPE(ct.HRESULT, ptr, text, ct.POINTER(ptr))(
                7, "CreateValidatedBlockMapReader")
            get_file = ct.WINFUNCTYPE(ct.HRESULT, text, ct.POINTER(ptr))(3, "GetFile")
            validate = ct.WINFUNCTYPE(ct.HRESULT, ptr, ct.POINTER(ct.c_int))(
                7, "ValidateFileHash")
            reader = output()
            create(factory, stream(root / "AppxBlockMap.xml"),
                   str(root / "AppxSignature.p7x"), ct.byref(reader))
            if not reader:
                return None
            entry = output()
            get_file(reader, str(member.relative_to(root)), ct.byref(entry))
            if not entry:
                return None
            valid = ct.c_int()
            validate(entry, stream(member), ct.byref(valid))
            return bool(valid.value)
        except (OSError, ValueError, ct.ArgumentError):
            return None
