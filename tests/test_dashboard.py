"""Lifecycle chart builder tests over synthetic curves - no database.

The lifecycle tab tells one story on two axes: maturity (weeks since series
start) and the shared calendar.  Both charts must hover the same calendar
detail (date, release, jump, cumulative) for every point, the calendar chart
must keep pre-CNA-era backfill noise off its axis, and the jump table must
rank the biggest single-release steps.
"""

import os
import re
import sys
from datetime import date

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from kcvt import trends
from kcvt.dashboard import (
    _jump_rows,
    _lifecycle_calendar_chart,
    _lifecycle_chart,
    _point_titles,
)
from kcvt.svgchart import PALETTE


def _curve(series, start, active, rows):
    """Synthesize a curve; ``rows`` are (released_on, version, n_cves)."""
    c = trends.LifecycleCurve(series=series, series_start=start, active=active)
    running = 0
    for d, version, n in rows:
        running += n
        c.points.append(((d - start).days / 7.0, running))
        c.releases.append((d, version, n))
    if rows:
        c.latest_release = rows[-1][1]
    return c


CURVES = {
    "6.6": _curve("6.6", date(2023, 10, 30), True, [
        (date(2024, 3, 4), "6.6.10", 5),
        (date(2025, 1, 6), "6.6.20", 214),
        (date(2026, 11, 23), "6.6.163", 1230),
    ]),
    # completed: one fix release, then a fix-less one (flat extension)
    "5.4": _curve("5.4", date(2019, 11, 25), False, [
        (date(2024, 4, 2), "5.4.300", 12),
        (date(2024, 6, 3), "5.4.301", 0),
    ]),
}
COLORS = {"6.6": PALETTE[0]}
ERA = date(2024, 1, 1)


def test_maturity_chart_hovers_carry_calendar_dates():
    svg = _lifecycle_chart(CURVES, ["6.6"], COLORS)
    assert "2024-03-04 · 6.6.10 · +5 → 5 cumulative" in svg
    assert "2025-01-06 · 6.6.20 · +214 → 219 cumulative" in svg
    assert "2026-11-23 · 6.6.163 · +1,230 → 1,449 cumulative" in svg


def test_point_titles_cover_every_point_in_order():
    assert _point_titles(CURVES["6.6"]) == [
        "2024-03-04 · 6.6.10 · +5 → 5 cumulative",
        "2025-01-06 · 6.6.20 · +214 → 219 cumulative",
        "2026-11-23 · 6.6.163 · +1,230 → 1,449 cumulative",
    ]


def test_calendar_chart_uses_month_ticks_and_date_hovers():
    svg = _lifecycle_calendar_chart(
        CURVES, ["6.6"], COLORS, trusted_before=date(2026, 11, 1), since=ERA
    )
    labels = re.findall(r">([A-Z][a-z]{2} 20\d\d)<", svg)
    assert labels[0] == "Apr 2024"
    assert labels[-1] == "Oct 2026"
    # completed series are drawn too (gray), with the same hover detail
    assert "2024-04-02 · 5.4.300 · +12 → 12 cumulative" in svg
    # active series get their legend entry
    assert ">6.6<" in svg


def test_calendar_chart_drops_pre_era_backfill_noise():
    # a CNA-era id whose fix shipped in 2016 must not stretch the axis
    noisy = dict(CURVES)
    noisy["3.2"] = _curve("3.2", date(2012, 1, 12), False, [
        (date(2016, 6, 16), "3.2.81", 1),
    ])
    svg = _lifecycle_calendar_chart(
        noisy, ["6.6"], COLORS, trusted_before=date(2026, 11, 1), since=ERA
    )
    assert "2016" not in svg
    labels = re.findall(r">([A-Z][a-z]{2} 20\d\d)<", svg)
    assert labels[0] == "Apr 2024"


def test_jump_rows_rank_and_format():
    rows = _jump_rows(CURVES)
    assert [r[0] for r in rows] == [
        "2026-11-23", "2025-01-06", "2024-04-02", "2024-03-04",
    ]
    top = rows[0]
    assert top[1] == "6.6"
    assert top[2] == "6.6.163"
    assert top[3] == ("+1,230", "num")
    assert top[4] == ("1,449", "num")
    # fix-less extension points are not jumps; completed series gray out
    assert ("5.4", "done") in [r[1] for r in rows]
    assert "5.4.301" not in [r[2] for r in rows]


def test_chart_markup_from_data_is_escaped():
    evil = "<b>6.9</b>"
    curves = {evil: _curve(evil, date(2024, 1, 1), True, [
        (date(2024, 3, 4), "<b>6.9.1</b>", 5),
    ])}
    svg = _lifecycle_calendar_chart(
        curves, [evil], {evil: PALETTE[0]}, date(2026, 11, 1), ERA
    )
    assert "<b>6.9</b>" not in svg
    assert "&lt;b&gt;6.9&lt;/b&gt;" in svg


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"PASS {name}")
    print("all dashboard tests passed")
