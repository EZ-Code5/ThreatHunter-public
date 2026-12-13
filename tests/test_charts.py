"""The inline sparkline geometry."""

from __future__ import annotations

from hth.core import charts


def test_an_empty_series_has_no_geometry():
    spark = charts.sparkline([])
    assert spark["points"] == ""
    assert spark["area"] == ""
    assert spark["count"] == 0


def test_a_series_maps_into_the_box():
    spark = charts.sparkline([40, 60, 50, 80], width=100, height=40, padding=2)
    assert spark["count"] == 4
    assert spark["min"] == 40
    assert spark["max"] == 80
    assert spark["last"] == 80
    points = [tuple(map(float, item.split(","))) for item in spark["points"].split()]
    assert len(points) == 4
    assert all(2 <= x <= 98 for x, _y in points)
    assert all(2 <= y <= 38 for _x, y in points)
    assert points[0][1] > points[1][1], "a higher score is higher on the chart"
    assert spark["area"].startswith("M") and spark["area"].endswith("Z")


def test_a_flat_series_does_not_divide_by_zero():
    spark = charts.sparkline([50, 50, 50])
    assert spark["points"]
    assert spark["min"] == 49
    assert spark["max"] == 51
    y = [float(item.split(",")[1]) for item in spark["points"].split()]
    assert all(abs(value - 18) < 2 for value in y), "a flat line is vertically centred"


def test_a_single_point_is_centered():
    spark = charts.sparkline([70], width=100, height=40)
    x, y = map(float, spark["points"].split(","))
    assert 45 <= x <= 55
    assert 2 <= y <= 38
    assert spark["end"]["x"] == x
    assert spark["end"]["y"] == y


def test_non_numeric_values_are_skipped():
    spark = charts.sparkline([10, None, "20", "n/a"])
    assert spark["count"] == 2
