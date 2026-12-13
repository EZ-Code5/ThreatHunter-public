"""Read committed, readable memory of another process for YARA scanning.

Only used when the user explicitly asks for a memory scan **and** the worker is
elevated. Caps are deliberately tight: reading a whole process tree unbounded
would stall the machine, and protected processes (Defender, PPL services) will
always refuse the handle.

Chunked reads mean a string that straddles a 1 MB boundary can be missed. That
is an accepted trade-off called out in the README.
"""

from __future__ import annotations

import ctypes
from collections.abc import Iterator
from ctypes import wintypes

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010

MEM_COMMIT = 0x1000
PAGE_NOACCESS = 0x01
PAGE_GUARD = 0x100

#: Protection values whose pages can be read with ReadProcessMemory.
_READABLE = {0x02, 0x04, 0x20, 0x40, 0x80}

#: Safety caps.
MAX_BYTES_PER_PROCESS = 48 * 1024 * 1024
MAX_REGIONS = 4096
MAX_REGION_SIZE = 512 * 1024 * 1024
CHUNK_SIZE = 1024 * 1024


class _MemoryBasicInformation(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]


def _kernel32():
    return ctypes.WinDLL("kernel32", use_last_error=True)


def is_readable_protection(protect: int) -> bool:
    """True for committed pages that can be read and are not guarded."""
    if protect & PAGE_GUARD:
        return False
    base = protect & 0xFF
    return base in _READABLE and base != PAGE_NOACCESS


def _enumerate_regions(handle: int, kernel32) -> list[tuple[int, int]]:
    regions: list[tuple[int, int]] = []
    address = 0
    info = _MemoryBasicInformation()
    size = ctypes.sizeof(info)
    while len(regions) < MAX_REGIONS:
        ok = kernel32.VirtualQueryEx(
            handle, ctypes.c_void_p(address), ctypes.byref(info), size
        )
        if not ok:
            break
        region_size = int(info.RegionSize)
        if (
            int(info.State) == MEM_COMMIT
            and is_readable_protection(int(info.Protect))
            and 0 < region_size <= MAX_REGION_SIZE
        ):
            regions.append((int(info.BaseAddress or address), region_size))
        step = region_size or 0x1000
        if step <= 0:
            break
        address += step
    return regions


def read_process_memory(
    pid: int,
    *,
    max_bytes: int = MAX_BYTES_PER_PROCESS,
    chunk_size: int = CHUNK_SIZE,
) -> Iterator[bytes]:
    """Yield readable chunks of a process. Yields nothing when it cannot open."""
    if pid <= 0:
        return
    kernel32 = _kernel32()
    handle = kernel32.OpenProcess(
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, int(pid)
    )
    if not handle:
        return
    try:
        remaining = max_bytes
        for base, region_size in _enumerate_regions(handle, kernel32):
            if remaining <= 0:
                break
            to_read = min(region_size, chunk_size, remaining)
            buffer = ctypes.create_string_buffer(to_read)
            read = ctypes.c_size_t(0)
            ok = kernel32.ReadProcessMemory(
                handle,
                ctypes.c_void_p(base),
                buffer,
                ctypes.c_size_t(to_read),
                ctypes.byref(read),
            )
            if not ok or read.value == 0:
                continue
            remaining -= int(read.value)
            yield buffer.raw[: int(read.value)]
    finally:
        kernel32.CloseHandle(handle)
