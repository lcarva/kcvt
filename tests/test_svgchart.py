"""Table rendering tests: the escaping contract of ``svgchart.table()``.

Series names, versions and other cell content come from the database and
must always be HTML-escaped; only cells explicitly wrapped in ``Raw`` are
emitted verbatim. The overview signals table relies on ``Raw`` to embed
badge markup without showing raw HTML in the trend column.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from kcvt.svgchart import Raw, table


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


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"PASS {name}")
    print("all svgchart tests passed")
