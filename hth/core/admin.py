"""One place to answer "what is still invisible without administrator rights?".

Windows hides a handful of sources from a standard process. Rather than repeat
"unknown"/"unavailable" in five places, the UI shows one badge, one short list
and one elevated-audit button.
"""

from __future__ import annotations

from typing import Any

from . import audits

UNLOCKS: tuple[str, ...] = (
    "Security event log (4688 process creation, log clearing)",
    "Audit policy checks",
    "Secure Boot and BitLocker state",
    "Defender exclusion lists",
    "Unsigned-driver detail",
)


def status(conn: Any) -> dict[str, Any]:
    """Whether an elevated run is still needed, and what it would unlock."""
    elevated = audits.latest(conn, elevated=True)
    unknown = conn.execute(
        "SELECT COUNT(*) FROM cis_results WHERE status = 'unknown'"
    ).fetchone()[0]
    return {
        "needed": elevated is None,
        "elevated_at": elevated["finished_at"] if elevated else None,
        "unknown_controls": int(unknown or 0),
        "unlocks": list(UNLOCKS),
    }
