"""Tiny inline SVG sparkline, no chart library."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any


def sparkline(
    values: Iterable[Any],
    *,
    width: float = 160.0,
    height: float = 36.0,
    padding: float = 2.0,
) -> dict[str, Any]:
    """Return the polyline/area strings for a set of numeric values."""
    points_in: list[float] = []
    for value in values:
        try:
            points_in.append(float(value))
        except (TypeError, ValueError):
            continue
    if not points_in:
        return {"points": "", "area": "", "min": None, "max": None, "last": None, "count": 0}

    low, high = min(points_in), max(points_in)
    if high == low:
        # A flat series should sit in the middle, not on the baseline.
        low, high = low - 1.0, high + 1.0
    span = high - low
    usable_w = max(1.0, width - 2 * padding)
    usable_h = max(1.0, height - 2 * padding)
    step = usable_w / (len(points_in) - 1) if len(points_in) > 1 else usable_w

    points: list[tuple[float, float]] = []
    for index, value in enumerate(points_in):
        x = padding + (index * step if len(points_in) > 1 else usable_w / 2)
        y = height - padding - ((value - low) / span) * usable_h
        points.append((round(x, 1), round(y, 1)))

    line = " ".join(f"{x},{y}" for x, y in points)
    baseline = round(height - padding, 1)
    area = (
        f"M{points[0][0]},{baseline} "
        + " ".join(f"L{x},{y}" for x, y in points)
        + f" L{points[-1][0]},{baseline} Z"
    )
    return {
        "points": line,
        "area": area,
        "min": low,
        "max": high,
        "last": points_in[-1],
        "end": {"x": points[-1][0], "y": points[-1][1]},
        "count": len(points_in),
    }
