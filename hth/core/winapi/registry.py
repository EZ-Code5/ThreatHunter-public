"""Registry helpers with JSON-friendly hive names.

All state that must survive a restart is described by plain strings
(``"HKLM"``, ``"HKCU"``, a key path and a value name), so a reversible action's
undo payload can be serialised to JSON and replayed later.
"""

from __future__ import annotations

import winreg
from typing import Any, NamedTuple

HIVES: dict[str, int] = {
    "HKLM": winreg.HKEY_LOCAL_MACHINE,
    "HKCU": winreg.HKEY_CURRENT_USER,
    "HKCR": winreg.HKEY_CLASSES_ROOT,
    "HKU": winreg.HKEY_USERS,
}

VALUE_TYPE_NAMES: dict[int, str] = {
    winreg.REG_SZ: "REG_SZ",
    winreg.REG_EXPAND_SZ: "REG_EXPAND_SZ",
    winreg.REG_BINARY: "REG_BINARY",
    winreg.REG_DWORD: "REG_DWORD",
    winreg.REG_DWORD_BIG_ENDIAN: "REG_DWORD_BIG_ENDIAN",
    winreg.REG_MULTI_SZ: "REG_MULTI_SZ",
    winreg.REG_QWORD: "REG_QWORD",
}


class RegValue(NamedTuple):
    """One registry value with its type preserved for restoration."""

    name: str
    value: Any
    type_code: int

    @property
    def type_name(self) -> str:
        return VALUE_TYPE_NAMES.get(self.type_code, str(self.type_code))


def open_key(hive: str, path: str, *, writable: bool = False):
    """Open a registry key, returning ``None`` instead of raising."""
    try:
        return winreg.OpenKey(
            HIVES[hive],
            path,
            0,
            winreg.KEY_READ | (winreg.KEY_WRITE if writable else 0),
        )
    except OSError:
        return None


def read_values(hive: str, path: str) -> list[RegValue]:
    """All values under a key; empty list when the key does not exist."""
    key = open_key(hive, path)
    if key is None:
        return []
    values: list[RegValue] = []
    try:
        with key:
            index = 0
            while True:
                try:
                    name, value, type_code = winreg.EnumValue(key, index)
                except OSError:
                    break
                values.append(RegValue(name or "(Default)", value, type_code))
                index += 1
    except OSError:
        return values
    return values


def read_value(hive: str, path: str, name: str) -> RegValue | None:
    key = open_key(hive, path)
    if key is None:
        return None
    try:
        with key:
            value, type_code = winreg.QueryValueEx(key, name)
        return RegValue(name, value, type_code)
    except OSError:
        return None


def key_exists(hive: str, path: str) -> bool:
    key = open_key(hive, path)
    if key is None:
        return False
    key.Close()
    return True


def subkey_names(hive: str, path: str) -> list[str]:
    """Names of immediate subkeys, or an empty list."""
    key = open_key(hive, path)
    if key is None:
        return []
    names: list[str] = []
    try:
        with key:
            index = 0
            while True:
                try:
                    names.append(winreg.EnumKey(key, index))
                except OSError:
                    break
                index += 1
    except OSError:
        return names
    return names


def delete_value(hive: str, path: str, name: str) -> bool:
    """Delete one value. The caller is responsible for having backed it up."""
    key = open_key(hive, path, writable=True)
    if key is None:
        return False
    try:
        with key:
            winreg.DeleteValue(key, name)
        return True
    except OSError:
        return False


def write_value(hive: str, path: str, name: str, value: Any, type_code: int) -> bool:
    """Create the key if needed and write one value (used by undo)."""
    try:
        with winreg.CreateKeyEx(HIVES[hive], path, 0, winreg.KEY_WRITE) as key:
            winreg.SetValueEx(key, name, 0, type_code, value)
        return True
    except OSError:
        return False
