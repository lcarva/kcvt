"""Chart tests: calendar-axis behavior, hovers, labels and escaping.

The Chart is the dashboard's only drawing surface.  Series names, versions
and other text come from the database and must always be HTML-escaped.  The
calendar (``x_is_date``) x axis must show month-aligned ticks instead of raw
day ordinals, hover titles show ISO dates, printed labels stay inside the
frame, and the provisional-window span stays inside the axes.
"""

import os
import re
import sys
from datetime import date

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from kcvt.core.svgchart import Chart, _date_ticks


def _text_y(svg: str, marker: str):
    """Baseline y of the ``<text>`` element whose content contains ``marker``."""
    for m in re.finditer(r'<text [^>]*?y="([\d.]+)"[^>]*>([^<]*)</text>', svg):
        if marker in m.group(2):
            return float(m.group(1))
    return None


def _chart_with_legend():
    chart = Chart()
    chart.set_domains([0, 10], [0, 10], y_zero=True)
    chart.line([(0, 1), (5, 6)], "#2563eb", "6.6")
    chart.line([(0, 4), (5, 2)], "#0891b2", "6.12")
    return chart


def test_title_is_drawn_above_the_legend_row():
    # regression: title and legend shared the y = m_top - 10 baseline, so
    # the chart title painted over the first series labels
    svg = _chart_with_legend().render("All active series - CVEs fixed (cumulative)")
    title_y = _text_y(svg, "All active series")
    legend_y = _text_y(svg, "6.6")
    assert title_y is not None and legend_y is not None
    # own line, clear of the 13px title's descent and the legend's ascent
    assert legend_y - title_y >= 14
    # every legend label keeps its baseline just above the plot area
    assert _text_y(svg, "6.6") == _text_y(svg, "6.12") == 46  # default m_top - 10


def test_title_without_legend_keeps_its_baseline():
    svg = Chart().render("just a title")
    assert _text_y(svg, "just a title") == 46  # default m_top - 10, unchanged


def test_no_title_renders_legend_as_before():
    svg = _chart_with_legend().render()
    assert _text_y(svg, "All active series") is None
    assert _text_y(svg, "6.6") == 46


def test_title_is_escaped():
    svg = _chart_with_legend().render("<script>alert(1)</script>")
    assert "<script>alert(1)</script>" not in svg
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in svg


# --------------------------------------------------- Chart calendar x axis

_CNA_SPAN = (date(2024, 2, 20).toordinal(), date(2026, 12, 19).toordinal())


def test_date_axis_renders_month_labels_not_ordinals():
    lo, hi = _CNA_SPAN
    chart = Chart(x_is_date=True)
    chart.set_domains([lo, hi], [0, 100], y_zero=True)
    chart.line([(lo, 0), (hi, 100)], "#2563eb", "6.6")
    svg = chart.render()
    labels = re.findall(r">([A-Z][a-z]{2} 20\d\d)<", svg)
    # quarter-stepped month labels across the ~3-year CNA-era span
    assert labels[0] == "Apr 2024"
    assert labels[-1] == "Oct 2026"
    assert len(labels) <= 12
    # raw day ordinals (~739,000) must never leak onto the axis
    assert ">738" not in svg
    assert ">739" not in svg


def test_date_axis_hover_titles_show_iso_dates():
    d0, d1 = date(2025, 1, 15), date(2025, 3, 20)
    chart = Chart(x_is_date=True)
    chart.set_domains([d0.toordinal(), d1.toordinal()], [0, 10], y_zero=True)
    chart.line([(d0.toordinal(), 3), (d1.toordinal(), 7)], "#059669", titles=True)
    svg = chart.render()
    assert "<title>2025-01-15: 3</title>" in svg
    assert "<title>2025-03-20: 7</title>" in svg
    assert str(d0.toordinal()) not in svg  # the ordinal itself never shows


def test_title_texts_replace_default_hover_text():
    chart = Chart()
    chart.set_domains([0, 2], [0, 2], y_zero=True)
    chart.line(
        [(0, 1), (1, 2)],
        "#dc2626",
        title_texts=["2025-01-15 · 6.6.74 · +214 → 1,234 cumulative", "second"],
    )
    svg = chart.render()
    assert "2025-01-15 · 6.6.74 · +214 → 1,234 cumulative" in svg
    assert "second" in svg


def test_hover_title_text_is_escaped():
    # version strings come from the database; hovers must escape them
    chart = Chart()
    chart.set_domains([0, 2], [0, 2], y_zero=True)
    chart.line(
        [(0, 1), (1, 2)],
        "#0891b2",
        title_texts=["<script>alert(1)</script>", "ok"],
    )
    svg = chart.render()
    assert "<script>alert(1)</script>" not in svg
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in svg


def test_long_lines_keep_their_hover_points():
    # regression: hover circles silently vanished above 80 points, which is
    # every big series on the dashboard's charts (6.6 ships ~140 point
    # releases in the CNA era) - exactly the lines that need date hovers
    pts = [(float(i), i) for i in range(150)]
    chart = Chart()
    chart.set_domains([0, 150], [0, 150], y_zero=True)
    chart.line(pts, "#2563eb", titles=True)
    assert chart.render().count("<circle") == 150


def test_date_ticks_step_up_as_the_span_grows():
    # ~3 years -> quarter steps aligned to Jan/Apr/Jul/Oct
    lo, hi = _CNA_SPAN
    ticks = _date_ticks(lo, hi)
    assert ticks[0] == (date(2024, 4, 1).toordinal(), "Apr 2024")
    assert ticks[-1] == (date(2026, 10, 1).toordinal(), "Oct 2026")
    assert len(ticks) <= 12
    # a decade -> bare-year labels, one per January
    ticks = _date_ticks(date(2018, 3, 1).toordinal(), date(2026, 12, 1).toordinal())
    assert [label for _o, label in ticks] == [str(y) for y in range(2019, 2027)]
    # a short span -> monthly labels, none before the domain start
    ticks = _date_ticks(date(2026, 6, 5).toordinal(), date(2026, 8, 20).toordinal())
    assert ticks == [
        (date(2026, 7, 1).toordinal(), "Jul 2026"),
        (date(2026, 8, 1).toordinal(), "Aug 2026"),
    ]


# ---------------------------------------------------- printed point labels


def test_label_point_prints_escaped_label_and_ring():
    chart = Chart()
    chart.set_domains([0, 10], [0, 10], y_zero=True)
    chart.label_point(5, 6, "<b>6.6.20</b>", "#dc2626")
    svg = chart.render()
    assert "<b>6.6.20</b>" not in svg
    assert "&lt;b&gt;6.6.20&lt;/b&gt;" in svg
    # the emphasized ring around the point, bold small label text
    assert 'r="4.2" fill="none"' in svg
    assert 'font-weight="600"' in svg


def test_label_point_clamps_anchor_at_the_edges():
    chart = Chart()
    chart.set_domains([0, 10], [0, 10], y_zero=True)
    chart.label_point(10, 5, "6.6.163", "#2563eb")  # at the right edge
    chart.label_point(0, 5, "6.6.1", "#2563eb")     # at the left edge
    chart.label_point(5, 5, "6.6.50", "#2563eb")    # mid-plot
    svg = chart.render()
    anchors = {
        m.group(2): m.group(1)
        for m in re.finditer(
            r'<text [^>]*?text-anchor="(\w+)"[^>]*>([^<]+)</text>', svg
        )
    }
    assert anchors["6.6.163"] == "end"
    assert anchors["6.6.1"] == "start"
    assert anchors["6.6.50"] == "middle"


def test_label_point_places_text_above_or_below_the_point():
    chart = Chart()
    chart.set_domains([0, 10], [0, 10], y_zero=True)
    chart.label_point(5, 5, "above", "#2563eb", above=True)
    chart.label_point(5, 5, "below", "#2563eb", above=False)
    svg = chart.render()
    y_above, y_below = _text_y(svg, "above"), _text_y(svg, "below")
    assert y_above is not None and y_below is not None
    assert y_above < y_below


def test_vspan_stays_inside_the_frame():
    # a provisional window starting left of the domain must not spill over
    # the y-axis labels
    lo, hi = _CNA_SPAN
    chart = Chart(x_is_date=True)
    chart.set_domains([lo, hi], [0, 100], y_zero=True)
    chart.vspan(lo - 400, "#fef9c3")
    rect = re.search(r'<rect x="([\d.]+)" y="(\d+)" width="([\d.]+)"', chart.render())
    assert rect is not None
    assert float(rect.group(1)) >= chart.m_left
    assert float(rect.group(1)) + float(rect.group(3)) <= chart.w - chart.m_right


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"PASS {name}")
    print("all svgchart tests passed")
