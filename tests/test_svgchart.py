"""Table rendering tests: the escaping contract of ``svgchart.table()``.

Series names, versions and other cell content come from the database and
must always be HTML-escaped; only cells explicitly wrapped in ``Raw`` are
emitted verbatim. The overview signals table relies on ``Raw`` to embed
badge markup without showing raw HTML in the trend column.
"""

import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from kcvt.svgchart import Chart, Raw, table


def _text_y(svg: str, marker: str):
    """Baseline y of the ``<text>`` element whose content contains ``marker``."""
    for m in re.finditer(r'<text [^>]*?y="([\d.]+)"[^>]*>([^<]*)</text>', svg):
        if marker in m.group(2):
            return float(m.group(1))
    return None


def test_plain_cells_are_escaped():
    out = table(["h"], [['<script>alert(1)</script>']])
    assert "<td>&lt;script&gt;alert(1)&lt;/script&gt;</td>" in out
    assert "<script>" not in out


def test_headers_are_escaped():
    out = table(["<b>bold</b>"], [[]])
    assert "<th>&lt;b&gt;bold&lt;/b&gt;</th>" in out


def test_tuple_cells_get_class_and_escape_text():
    out = table(["h"], [[("5<small>", "num prov")]])
    assert '<td class="num prov">5&lt;small&gt;</td>' in out


def test_raw_cells_pass_through_verbatim():
    out = table(["h"], [[Raw('<span class="badge flat">steady</span>')]])
    assert '<td><span class="badge flat">steady</span></td>' in out
    assert "&lt;span" not in out


def test_raw_cell_next_to_plain_cells():
    # regression: the signals table mixes escaped data cells with a Raw badge
    row = ["6.6<rc>", Raw('<span class="badge heat">heating up +76.0%</span>')]
    out = table(["series", "trend"], [row])
    assert "<td>6.6&lt;rc&gt;</td>" in out
    assert '<td><span class="badge heat">heating up +76.0%</span></td>' in out


# ------------------------------------------------------------------ Chart


def _chart_with_legend():
    chart = Chart()
    chart.set_domains([0, 10], [0, 10], y_zero=True)
    chart.band([0, 5], [8, 8], [2, 2], "#93c5fd", "completed-series range (p10-p90)")
    chart.line([(0, 1), (5, 6)], "#2563eb", "6.6")
    return chart


def test_title_is_drawn_above_the_legend_row():
    # regression: title and legend shared the y = m_top - 10 baseline, so the
    # lifecycle chart's title painted over the "p10-p90" band label and the
    # first series labels
    svg = _chart_with_legend().render("Lifecycle curves - cumulative CVEs fixed per series")
    title_y = _text_y(svg, "Lifecycle curves")
    legend_y = _text_y(svg, "completed-series range (p10-p90)")
    assert title_y is not None and legend_y is not None
    # own line, clear of the 13px title's descent and the legend's ascent
    assert legend_y - title_y >= 14
    # every legend label keeps its baseline just above the plot area
    assert _text_y(svg, "6.6") == legend_y == 46  # default m_top - 10


def test_title_without_legend_keeps_its_baseline():
    svg = Chart().render("just a title")
    assert _text_y(svg, "just a title") == 46  # default m_top - 10, unchanged


def test_no_title_renders_legend_as_before():
    svg = _chart_with_legend().render()
    assert _text_y(svg, "Lifecycle curves") is None
    assert _text_y(svg, "completed-series range (p10-p90)") == 46


def test_title_is_escaped():
    svg = _chart_with_legend().render("<script>alert(1)</script>")
    assert "<script>alert(1)</script>" not in svg
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in svg


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"PASS {name}")
    print("all svgchart tests passed")
