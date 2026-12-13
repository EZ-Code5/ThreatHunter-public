"""Deterministic daily-delta anomalies for the timeline.

Counts one metric per day, compares today with the previous week, and returns
only meaningful spikes. The model, when enabled, explains these facts; it never
decides what is anomalous.
"""

from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta
from typing import Any

WINDOW_DAYS = 14
BASELINE_DAYS = 7
MIN_TODAY = 3

METRICS: tuple[tuple[str, str, str, str], ...] = (
    (
        "new_findings",
        "New findings",
        "first_seen",
        "SELECT substr(first_seen, 1, 10) AS day, COUNT(*) AS n FROM findings"
        " WHERE first_seen >= ? GROUP BY day",
    ),
    (
        "new_domains",
        "New domains",
        "first_seen",
        "SELECT substr(first_seen, 1, 10) AS day, COUNT(DISTINCT name) AS n"
        " FROM dns_history WHERE first_seen >= ? GROUP BY day",
    ),
    (
        "new_devices",
        "New devices",
        "first_seen",
        "SELECT substr(first_seen, 1, 10) AS day, COUNT(*) AS n FROM devices"
        " WHERE first_seen >= ? GROUP BY day",
    ),
    (
        "new_listeners",
        "New listening sockets",
        "first_seen",
        "SELECT substr(first_seen, 1, 10) AS day, COUNT(*) AS n FROM listeners"
        " WHERE first_seen >= ? GROUP BY day",
    ),
    (
        "new_endpoints",
        "New outbound destinations",
        "first_seen",
        "SELECT substr(first_seen, 1, 10) AS day, COUNT(*) AS n FROM net_endpoints"
        " WHERE first_seen >= ? GROUP BY day",
    ),
    (
        "failed_jobs",
        "Failed jobs",
        "finished_at",
        "SELECT substr(finished_at, 1, 10) AS day, COUNT(*) AS n FROM jobs"
        " WHERE state = 'failed' AND finished_at >= ? GROUP BY day",
    ),
)


def _days(now: datetime) -> list[str]:
    return [
        (now - timedelta(days=offset)).date().isoformat()
        for offset in range(WINDOW_DAYS)
    ]


def detect(conn: Any, *, now: datetime | None = None) -> list[dict[str, Any]]:
    """Return metrics whose last complete day is a meaningful spike."""
    reference = now or datetime.now(UTC)
    days = _days(reference)
    cutoff = days[-1]
    found: list[dict[str, Any]] = []
    for key, label, _date_column, sql in METRICS:
        try:
            counts = {
                str(row["day"]): int(row["n"])
                for row in conn.execute(sql, (cutoff,))
            }
        except Exception:  # noqa: BLE001 - a missing table must not break the page
            continue
        today = counts.get(days[0], 0)
        if today < MIN_TODAY:
            continue
        baseline = [counts.get(day, 0) for day in days[1 : BASELINE_DAYS + 1]]
        mean = sum(baseline) / len(baseline)
        variance = sum((value - mean) ** 2 for value in baseline) / len(baseline)
        stddev = math.sqrt(variance)
        ratio = float("inf") if mean == 0 else today / mean
        zscore = float("inf") if mean == 0 else (today - mean) / (stddev or 1.0)
        if not (mean == 0 or (ratio >= 2.0 and zscore >= 2.0)):
            continue
        found.append(
            {
                "key": key,
                "label": label,
                "today": today,
                "baseline_mean": round(mean, 2),
                "baseline_days": BASELINE_DAYS,
                "ratio": None if ratio == float("inf") else round(ratio, 2),
                "score": None if zscore == float("inf") else round(zscore, 2),
                "window_days": WINDOW_DAYS,
            }
        )
    found.sort(
        key=lambda item: (
            item["score"] if item["score"] is not None else 999,
            item["ratio"] if item["ratio"] is not None else 999,
        ),
        reverse=True,
    )
    return found
