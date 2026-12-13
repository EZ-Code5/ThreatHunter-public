"""One place to answer "what is still invisible without administrator rights?".

Windows hides a handful of sources from a standard process. Rather than repeat
"unknown"/"unavailable" in five places, the UI shows one badge, one short list
and one elevated-audit button.
"""

from __future__ import annotations

from typing import Any

UNLOCKS: tuple[str, ...] = (
    "Security event log (4688 process creation, log clearing)",
    "Amcache execution history",
    "Audit policy checks (four CIS controls)",
    "Secure Boot and BitLocker state",
    "Defender exclusion lists",
    "Unsigned-driver detail",
    "Process-memory scanning (opt-in)",
)


def status(conn: Any) -> dict[str, Any]:
    """Whether an elevated run is still needed, and what it would unlock."""
    elevated = conn.execute(
        "SELECT finished_at FROM jobs WHERE kind = 'audit' AND elevated = 1"
        " AND state = 'done' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    unknown = conn.execute(
        "SELECT COUNT(*) FROM cis_results WHERE status = 'unknown'"
    ).fetchone()[0]
    return {
        "needed": elevated is None,
        "elevated_at": elevated["finished_at"] if elevated else None,
        "unknown_controls": int(unknown or 0),
        "unlocks": list(UNLOCKS),
    }
