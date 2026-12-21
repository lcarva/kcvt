"""Per-series severity chart builders over synthetic curves - no database.

The dashboard is one cumulative-CVEs-fixed chart per active series, drawn
once per severity bucket and toggled client-side.  These tests pin the
builder contracts: every point hovers its calendar detail (date, release,
per-bucket jump, cumulative), variants only count their own bucket, notable
releases (biggest jumps + latest) get printed labels while the rest stay
hover-only, pre-CNA-era backfill noise stays off the axis, and the
provisional publish-lag window is shaded.

One end-to-end test renders the whole page against an in-memory database.
"""

import os
import sqlite3
import sys
import tempfile
from datetime import date

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from kcvt import db
from kcvt.dashboard import (
    SEVERITIES,
    _notable_indices,
    _render,
    _series_chart,
    _series_panel,
    _severity_buttons,
)
from kcvt.records import CveRecord, DyadRange
from kcvt.trends import SeverityCurve


def _curve(series, rows, latest=None):
    """Synthesize a curve; ``rows`` are (released_on, version, {sev: n})."""
    return SeverityCurve(
        series=series,
        latest_release=latest or rows[-1][1],
        events=[(d, v, dict(deltas)) for d, v, deltas in rows],
    )


TRUSTED_BEFORE = date(2025, 11, 1)
AS_OF = date(2025, 12, 5)
ERA = date(2024, 1, 1)
COLOR = "#2563eb"

CURVE = _curve("7.3", [
    (date(2025, 5, 4), "7.3", {"HIGH": 2, "UNSCORED": 10}),
    (date(2025, 5, 18), "7.3.1", {"CRITICAL": 1, "UNSCORED": 5}),
    (date(2025, 6, 15), "7.3.2", {"HIGH": 1}),
    (date(2025, 7, 20), "7.3.3", {"HIGH": 1}),
    (date(2025, 9, 14), "7.3.9", {"CRITICAL": 3, "HIGH": 4, "UNSCORED": 50}),
    (date(2025, 10, 5), "7.3.10", {"UNSCORED": 7}),
    (date(2025, 12, 1), "7.3.11", {}),  # fix-less latest release
])
INFO = {"latest": "7.3.11"}


def _chart_svg(curve, sev):
    """The chart SVG for one severity variant, as the panel builder builds it."""
    visible = [e for e in curve.events if e[0] >= ERA]
    xs = [d.toordinal() for d, _v, _deltas in visible]
    totals = [sum(deltas.values()) for _d, _v, deltas in visible]
    notable = _notable_indices(xs, totals)
    return _series_chart(
        curve.series, curve, sev, visible, notable, COLOR,
        TRUSTED_BEFORE, AS_OF, ERA,
    )


def test_all_variant_hovers_every_point():
    svg = _chart_svg(CURVE, "ALL")
    assert "2025-05-04 · 7.3 · +12 → 12 cumulative" in svg
    assert "2025-09-14 · 7.3.9 · +57 → 77 cumulative" in svg
    assert "2025-12-01 · 7.3.11 · +0 → 84 cumulative" in svg
    # 7 hover points plus a ring per printed label (4 notables, see below)
    assert svg.count("<circle") == 7 + 4
    # the provisional publish-lag window is shaded
    assert 'fill="#fef9c3"' in svg


def test_severity_variant_counts_only_its_bucket():
    svg = _chart_svg(CURVE, "CRITICAL")
    assert "2025-05-04 · 7.3 · +0 → 0 cumulative" in svg
    assert "2025-06-15 · 7.3.2 · +0 → 1 cumulative" in svg
    assert "2025-09-14 · 7.3.9 · +3 → 4 cumulative" in svg
    # all-severity totals must not leak into the filtered variant
    assert "+57" not in svg
    assert "→ 77 cumulative" not in svg


def test_notable_releases_get_printed_labels():
    svg = _chart_svg(CURVE, "ALL")
    # the three biggest jumps (7.3 +12, 7.3.9 +57, 7.3.10 +7) and always the
    # latest release get printed labels
    for version in ("7.3", "7.3.9", "7.3.10", "7.3.11"):
        assert f">{version}</text>" in svg
    # everything else stays hover-only
    for version in ("7.3.1", "7.3.2", "7.3.3"):
        assert f">{version}</text>" not in svg


def test_every_variant_gets_the_same_notable_labels():
    # labels are chosen from the all-severity curve and applied to every
    # variant, so a label can sit on a flat step in a filtered view
    for sev in SEVERITIES:
        svg = _chart_svg(CURVE, sev)
        assert ">7.3.9</text>" in svg
        assert ">7.3.11</text>" in svg


def test_panel_wraps_all_variants_with_toggle_classes():
    panel = _series_panel("7.3", CURVE, INFO, COLOR, TRUSTED_BEFORE, AS_OF, ERA)
    assert panel.count('<div class="sevview') == len(SEVERITIES)
    assert 'class="sevview sev-ALL show"' in panel
    for sev in SEVERITIES[1:]:
        assert f'class="sevview sev-{sev}"' in panel
    assert "<h2>7.3 · latest 7.3.11</h2>" in panel


def test_panel_skips_series_without_era_fixes():
    empty = SeverityCurve(series="7.4", latest_release="7.4", events=[])
    for curve in (empty, None):
        panel = _series_panel(
            "7.4", curve, {"latest": "7.4"}, COLOR, TRUSTED_BEFORE, AS_OF, ERA
        )
        assert "No CNA-era CVE fixes" in panel
        assert "<svg" not in panel


def test_pre_era_backfill_stays_off_the_axis_but_counted():
    noisy = _curve("6.6", [
        (date(2016, 6, 16), "6.6.81", {"HIGH": 1}),  # pre-era backfill noise
        (date(2024, 4, 2), "6.6.10", {"CRITICAL": 2}),
    ])
    svg = _chart_svg(noisy, "ALL")
    assert "2016" not in svg
    # the cumulative still counts the backfilled fix
    assert "2024-04-02 · 6.6.10 · +2 → 3 cumulative" in svg


def test_chart_markup_is_escaped():
    evil = _curve("<b>6.9</b>", [
        (date(2025, 5, 4), "<b>6.9.1</b>", {"HIGH": 5}),
    ])
    panel = _series_panel(
        "<b>6.9</b>", evil, {"latest": "<b>6.9.2</b>"}, COLOR,
        TRUSTED_BEFORE, AS_OF, ERA,
    )
    assert "<b>6.9</b>" not in panel
    assert "&lt;b&gt;6.9&lt;/b&gt;" in panel
    assert "<b>6.9.1</b>" not in panel
    assert "&lt;b&gt;6.9.1&lt;/b&gt;" in panel


def test_notable_indices_spread_jumps_and_pin_the_latest():
    # span 300 -> min gap 18: the +40 at x=103 is too close to the +40 at
    # x=100, so the next candidate (x=200) takes the slot instead
    xs = [0, 100, 103, 200, 300]
    totals = [1, 40, 40, 40, 0]
    assert _notable_indices(xs, totals) == [0, 1, 3, 4]
    # the latest release is always pinned, jump or not
    assert _notable_indices([0, 50], [9, 0]) == [0, 1]
    # a flat tail (all pre-era) labels nothing but the latest
    assert _notable_indices([0, 10], [0, 0]) == [1]


def test_severity_buttons_toggle_one_variant_at_a_time():
    buttons = _severity_buttons()
    assert buttons.count('class="sevbtn') == len(SEVERITIES)
    assert (
        'class="sevbtn active" onclick="sev(\'sev-ALL\', this)">All</button>'
        in buttons
    )
    for sev in SEVERITIES[1:]:
        assert f"onclick=\"sev('sev-{sev}', this)\"" in buttons
    assert buttons.count("active") == 1  # only All is active by default


# ------------------------------------------------------------------ end to end


def test_render_produces_one_panel_per_active_series():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(db.SCHEMA)
    records = [
        CveRecord(
            cve_id="CVE-2024-0001",
            state="published",
            id_year=2024,
            title="t",
            ranges=[DyadRange("2.6.27", "i" * 40, "6.12.5", "f" * 40)],
            cvss_severity="CRITICAL",
        ),
    ]
    assert db.load_records(conn, records)["loaded"] == len(records)
    conn.executemany(
        "INSERT INTO releases(version, series, released_at, moniker, eol) VALUES(?,?,?,?,?)",
        [
            ("6.12", "6.12", "2024-01-01", None, 0),
            ("6.12.5", "6.12", "2024-05-01", "longterm", 0),
            ("5.15", "5.15", "2022-10-01", None, 0),  # not active: no moniker
        ],
    )
    fd, out = tempfile.mkstemp(suffix=".html")
    os.close(fd)
    try:
        _render(conn, ".", out, 2024, False)
        with open(out, encoding="utf-8") as fh:
            page = fh.read()
    finally:
        os.unlink(out)
        conn.close()
    assert page.startswith("<!DOCTYPE html>")
    # one panel for the one active series, all variants inside it
    assert page.count('<div class="panel">') == 1
    assert page.count('<div class="sevview') == len(SEVERITIES)
    assert "sev('sev-CRITICAL', this)" in page
    assert "2024-05-01 · 6.12.5 · +1 → 1 cumulative" in page


def test_render_orders_panels_highest_series_first():
    # Panels must follow version order (6.18 > 6.12 > 6.6 > 6.1 > 5.15),
    # not string order, which would put "6.6" above "6.18".
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(db.SCHEMA)
    active = [
        ("6.18.2", "6.18", "2025-05-01", "stable"),
        ("6.12.5", "6.12", "2024-05-01", "longterm"),
        ("6.6.30", "6.6", "2024-05-02", "longterm"),
        ("6.1.90", "6.1", "2024-05-03", "longterm"),
        ("5.15.100", "5.15", "2024-05-04", "longterm"),
    ]
    records = [
        CveRecord(
            cve_id=f"CVE-2024-{i:04d}",
            state="published",
            id_year=2024,
            title="t",
            ranges=[DyadRange("2.6.27", "i" * 40, version, "f" * 40)],
            cvss_severity="HIGH",
        )
        for i, (version, _s, _d, _m) in enumerate(active, start=1)
    ]
    assert db.load_records(conn, records)["loaded"] == len(records)
    conn.executemany(
        "INSERT INTO releases(version, series, released_at, moniker, eol) VALUES(?,?,?,?,0)",
        [(v, s, d, m) for v, s, d, m in active],
    )
    fd, out = tempfile.mkstemp(suffix=".html")
    os.close(fd)
    try:
        _render(conn, ".", out, 2024, False)
        with open(out, encoding="utf-8") as fh:
            page = fh.read()
    finally:
        os.unlink(out)
        conn.close()
    assert page.count('<div class="panel">') == len(active)
    expected = ["6.18", "6.12", "6.6", "6.1", "5.15"]
    positions = [page.index(f"<h2>{s} · latest") for s in expected]
    assert positions == sorted(positions)


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"PASS {name}")
    print("all dashboard tests passed")
