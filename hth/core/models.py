"""Shared value objects used by collectors and the findings engine.

Collectors are intentionally dumb: they return :class:`RawFinding` objects and
may write their own domain tables. Only :mod:`hth.core.findings` decides what a
finding is deduplicated against and when a severity escalates.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Any, Literal

Severity = Literal["high", "medium", "low", "info"]

SEVERITY_ORDER: dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3}

SEVERITY_LABELS: dict[str, str] = {
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
}


def severity_rank(severity: str) -> int:
    return SEVERITY_ORDER.get(severity, 0)


def max_severity(*severities: str) -> str:
    """Return the highest of the given severities (``info`` when empty)."""
    best = "info"
    for severity in severities:
        if severity_rank(severity) > severity_rank(best):
            best = severity
    return best


@dataclass(slots=True)
class RawFinding:
    """A finding as produced by a collector, before dedupe/severity policy."""

    module: str
    title: str
    description: str = ""
    severity: Severity = "info"
    dedupe_key: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    entity_ref: str | None = None
    escalate: bool = False
    """Set only when the collector has hard evidence; allows ``high`` severity.

    Without this flag the findings engine caps everything at ``medium`` so a
    single noisy heuristic cannot shout "High".
    """

    allow_downgrade: bool = False
    """Let this observation *lower* the stored severity.

    Normal behaviour is "severity never goes down for the same problem", so a
    real escalation is never forgotten. A collector that deliberately reclassifies
    known-benign noise (for example a signed, system-path service install) sets
    this so the correction sticks.
    """

    guidance_key: str | None = None
    """Key into :mod:`hth.core.guidance`, so the UI can explain and fix the finding."""

    scan_ref: int | None = None
    """``scan_runs.id`` of the scan that produced this observation, when there is one."""

    def as_evidence(self) -> str:
        import json

        return json.dumps(self.evidence, ensure_ascii=False, sort_keys=True, default=str)


@dataclass(slots=True)
class CollectorContext:
    """Everything a collector is allowed to touch.

    ``run_powershell`` / ``run_command`` are injected so tests can replace them
    without touching the real operating system.
    """

    conn: Any
    paths: Any
    settings: dict[str, Any]
    is_elevated: bool = False
    run_powershell: Any = None  # Callable[[str], str | None]
    run_command: Any = None     # Callable[[list[str]], str | None]
    log: Any = None             # Callable[[str], None]
    progress: Any = None        # Callable[[int, int, str], None]
    cancel_requested: Any = None  # Callable[[], bool]
    job_id: int | None = None
    # Workers commit each refresh stage before publishing its completion.
    publish_stage: Any = None  # Callable[[list[RawFinding]], None]

    def note(self, message: str) -> None:
        if self.log is not None:
            self.log(message)

    def advance(self, current: int, total: int, message: str = "") -> None:
        if self.progress is not None:
            self.progress(current, total, message)


@dataclass(slots=True)
class CollectorResult:
    """What a collector reports back to the job runner."""

    findings: list[RawFinding] = field(default_factory=list)
    items: int = 0
    notes: list[str] = field(default_factory=list)
    unavailable: list[str] = field(default_factory=list)

    def extend(self, other: CollectorResult) -> CollectorResult:
        self.findings.extend(other.findings)
        self.items += other.items
        self.notes.extend(other.notes)
        self.unavailable.extend(other.unavailable)
        return self

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)
