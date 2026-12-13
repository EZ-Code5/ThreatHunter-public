"""Process memory reads used by an elevated YARA memory scan."""

from __future__ import annotations

import os

from hth.core.winapi.process_mem import (
    CHUNK_SIZE,
    is_readable_protection,
    read_process_memory,
)


def test_readable_protection_rules():
    assert is_readable_protection(0x02)  # PAGE_READONLY
    assert is_readable_protection(0x04)  # PAGE_READWRITE
    assert is_readable_protection(0x20)  # PAGE_EXECUTE_READ
    assert is_readable_protection(0x40)  # PAGE_EXECUTE_READWRITE
    assert not is_readable_protection(0x01)  # PAGE_NOACCESS
    assert not is_readable_protection(0x04 | 0x100)  # PAGE_READWRITE + PAGE_GUARD
    assert not is_readable_protection(0x00)


def test_reads_own_process_within_the_cap():
    """Opening our own process needs no admin, so this is safe in CI."""
    cap = 512 * 1024
    chunks = list(read_process_memory(os.getpid(), max_bytes=cap))
    assert chunks, "expected at least one readable region in our own process"
    total = sum(len(chunk) for chunk in chunks)
    assert 0 < total <= cap + CHUNK_SIZE


def test_invalid_pids_yield_nothing():
    assert list(read_process_memory(0)) == []
    assert list(read_process_memory(-1)) == []


def test_unopenable_process_yields_nothing():
    # PID 4 (System) is never openable from a user process.
    assert list(read_process_memory(4)) == []


def test_scan_process_memory_is_a_noop_without_rules(conn, monkeypatch):
    from hth import config
    from hth.collectors import threatscan
    from hth.core.models import CollectorContext

    ctx = CollectorContext(
        conn=conn, paths=config.PATHS, settings={}, run_powershell=None, run_command=None
    )
    assert threatscan._scan_process_memory(ctx, None, set()) == []
