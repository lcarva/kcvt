"""Combined all-series severity chart builders over synthetic curves - no database.

The dashboards overlay every active series on a shared calendar axis in two
charts, each drawn once per severity bucket and toggled client-side: the
cumulative CVEs-fixed trend and its per-release mirror, where every release
plots its own additional fix count.  These tests pin the builder contracts
against the kernel project adapter: every point hovers its calendar detail
(date, release, per-bucket jump - and the running total on the cumulative
chart), variants only count their own bucket, the biggest jumps across all
series get printed labels on both charts while the rest stay hover-only, a
coordinated release day yields one label instead of one per series,
pre-CNA-era backfill noise stays off the axis, and the provisional
publish-lag window is shaded.  A second end-to-end test renders the curl
adapter over synthetic data to pin the parameterization itself.

One end-to-end test renders the whole page against an in-memory database.
"""

import os
import sqlite3
import sys
import tempfile
from datetime import date

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from kcvt.core import db
from kcvt.core.dashboard import (
    _chart_panels,
    _combined_chart,
    _headline,
    _notable_events,
    _per_release_chart,
    _render,
    _series_entries,
    _severity_buttons,
)
from kcvt.core.model import CveRecord, FixRange
from kcvt.core.trends import SeverityCurve
from kcvt.projects import CURL, KERNEL

SEVERITIES = KERNEL.severities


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

CURVE = _curve("7.3", [
    (date(2025, 5, 4), "7.3", {"HIGH": 2, "UNSCORED": 10}),
    (date(2025, 5, 18), "7.3.1", {"CRITICAL": 1, "UNSCORED": 5}),
    (date(2025, 6, 15), "7.3.2", {"HIGH": 1}),
    (date(2025, 7, 20), "7.3.3", {"HIGH": 1}),
    (date(2025, 9, 14), "7.3.9", {"CRITICAL": 3, "HIGH": 4, "UNSCORED": 50}),
    (date(2025, 10, 5), "7.3.10", {"UNSCORED": 7}),
    (date(2025, 12, 1), "7.3.11", {}),  # fix-less latest release
])
ACTIVE = {"7.3": {"latest": "7.3.11"}}


def _chart_svg(active, curves, sev):
    """The combined chart SVG for one severity variant, as the panels build it."""
    series, _skipped = _series_entries(KERNEL, active, curves, ERA)
    return _combined_chart(sev, series, _notable_events(series), TRUSTED_BEFORE, AS_OF)


def _delta_svg(active, curves, sev):
    """The per-release chart SVG for one severity variant."""
    series, _skipped = _series_entries(KERNEL, active, curves, ERA)
    return _per_release_chart(sev, series, _notable_events(series), TRUSTED_BEFORE, AS_OF)


def test_all_variant_hovers_every_point():
    svg = _chart_svg(ACTIVE, {"7.3": CURVE}, "ALL")
    assert "2025-05-04 · 7.3 · +12 → 12 cumulative" in svg
    assert "2025-09-14 · 7.3.9 · +57 → 77 cumulative" in svg
    assert "2025-12-01 · 7.3.11 · +0 → 84 cumulative" in svg
    # 7 hover points plus a ring per printed label: on a one-series fleet
    # every non-zero jump fits the label budget (see _notable_events)
    assert svg.count("<circle") == 7 + 6
    # the provisional publish-lag window is shaded
    assert 'fill="#fef9c3"' in svg


def test_severity_variant_counts_only_its_bucket():
    svg = _chart_svg(ACTIVE, {"7.3": CURVE}, "CRITICAL")
    assert "2025-05-04 · 7.3 · +0 → 0 cumulative" in svg
    assert "2025-06-15 · 7.3.2 · +0 → 1 cumulative" in svg
    assert "2025-09-14 · 7.3.9 · +3 → 4 cumulative" in svg
    # all-severity totals must not leak into the filtered variant
    assert "+57" not in svg
    assert "→ 77 cumulative" not in svg


def test_labels_mark_the_fleet_wide_biggest_jumps():
    # a second series with bigger jumps takes the label budget, so 7.3's
    # smaller jumps and both fix-less latest releases stay hover-only
    big = _curve("6.6", [
        (date(2024, 2, 15), "6.6.10", {"HIGH": 150}),
        (date(2024, 6, 1), "6.6.20", {"HIGH": 100}),
        (date(2025, 2, 10), "6.6.50", {"UNSCORED": 200}),
        (date(2025, 8, 1), "6.6.60", {"HIGH": 30}),
        (date(2025, 11, 20), "6.6.75", {}),
    ])
    active = {"7.3": {"latest": "7.3.11"}, "6.6": {"latest": "6.6.75"}}
    svg = _chart_svg(active, {"7.3": CURVE, "6.6": big}, "ALL")
    for version in ("6.6.10", "6.6.20", "6.6.50", "6.6.60", "7.3", "7.3.9"):
        assert f">{version}</text>" in svg
    for version in ("7.3.1", "7.3.2", "7.3.3", "7.3.10", "7.3.11", "6.6.75"):
        assert f">{version}</text>" not in svg


def test_labels_are_shared_by_every_variant():
    # labels are chosen from the all-severity curve and applied to every
    # variant, so a label can sit on a flat step in a filtered view; the
    # fix-less latest release is never pinned as a label any more
    for sev in SEVERITIES:
        svg = _chart_svg(ACTIVE, {"7.3": CURVE}, sev)
        assert ">7.3.9</text>" in svg
        assert ">7.3.11</text>" not in svg


def test_coordinated_release_day_gets_one_label():
    # two series shipping coordinated releases on the same day is one
    # calendar event: the bigger jump takes the single printed label
    a = _curve("6.12", [
        (date(2025, 1, 10), "6.12.10", {"HIGH": 10}),
        (date(2025, 6, 1), "6.12.20", {"HIGH": 50}),
    ])
    b = _curve("6.6", [
        (date(2025, 1, 10), "6.6.60", {"HIGH": 5}),
        (date(2025, 6, 1), "6.6.70", {"HIGH": 80}),
    ])
    active = {"6.12": {"latest": "6.12.20"}, "6.6": {"latest": "6.6.70"}}
    series, _skipped = _series_entries(KERNEL, active, {"6.12": a, "6.6": b}, ERA)
    svg = _combined_chart("ALL", series, _notable_events(series), TRUSTED_BEFORE, AS_OF)
    assert ">6.6.70</text>" in svg   # the bigger same-day jump
    assert ">6.12.10</text>" in svg  # the isolated earlier one
    for version in ("6.12.20", "6.6.60"):
        assert f">{version}</text>" not in svg


# -------------------------------------------------------- per-release chart


def test_per_release_variant_hovers_each_release_delta():
    svg = _delta_svg(ACTIVE, {"7.3": CURVE}, "ALL")
    # every release plots its own jump - never a running total
    assert "2025-05-04 · 7.3 · +12" in svg
    assert "2025-09-14 · 7.3.9 · +57" in svg
    assert "2025-12-01 · 7.3.11 · +0" in svg
    assert "cumulative" not in svg
    # 7 hover points plus a ring per printed label, like the chart above
    assert svg.count("<circle") == 7 + 6
    # the provisional publish-lag window is shaded here too
    assert 'fill="#fef9c3"' in svg


def test_per_release_severity_variant_counts_only_its_bucket():
    svg = _delta_svg(ACTIVE, {"7.3": CURVE}, "CRITICAL")
    assert "2025-05-04 · 7.3 · +0" in svg
    assert "2025-06-15 · 7.3.2 · +0" in svg
    assert "2025-09-14 · 7.3.9 · +3" in svg
    # all-severity jumps must not leak into the filtered variant
    assert "+57" not in svg
    assert "+12" not in svg


def test_per_release_labels_mark_the_fleet_wide_biggest_jumps():
    # the notable-events list is shared, so both charts print the same
    # releases - here pinned at their per-release spike heights
    big = _curve("6.6", [
        (date(2024, 2, 15), "6.6.10", {"HIGH": 150}),
        (date(2024, 6, 1), "6.6.20", {"HIGH": 100}),
        (date(2025, 2, 10), "6.6.50", {"UNSCORED": 200}),
        (date(2025, 8, 1), "6.6.60", {"HIGH": 30}),
        (date(2025, 11, 20), "6.6.75", {}),
    ])
    active = {"7.3": {"latest": "7.3.11"}, "6.6": {"latest": "6.6.75"}}
    svg = _delta_svg(active, {"7.3": CURVE, "6.6": big}, "ALL")
    for version in ("6.6.10", "6.6.20", "6.6.50", "6.6.60", "7.3", "7.3.9"):
        assert f">{version}</text>" in svg
    for version in ("7.3.1", "7.3.2", "7.3.3", "7.3.10", "7.3.11", "6.6.75"):
        assert f">{version}</text>" not in svg


def test_per_release_ignores_pre_era_backfill():
    # backfill events stay off the axis, and with no running total they
    # leave no trace at all on the per-release chart
    noisy = _curve("6.6", [
        (date(2016, 6, 16), "6.6.81", {"HIGH": 1}),  # pre-era backfill noise
        (date(2024, 4, 2), "6.6.10", {"CRITICAL": 2}),
    ])
    svg = _delta_svg({"6.6": {"latest": "6.6.10"}}, {"6.6": noisy}, "ALL")
    assert "2016" not in svg
    assert "2024-04-02 · 6.6.10 · +2" in svg


def test_notable_events_spread_jumps_apart():
    # span Jan 1 -> Jun 1 = 151 days, so labels need ~9 days of separation:
    # the +40 on Feb 4 loses its slot to the +40 on Feb 1
    c = _curve("6.12", [
        (date(2025, 1, 1), "6.12.1", {"HIGH": 1}),
        (date(2025, 2, 1), "6.12.2", {"HIGH": 40}),
        (date(2025, 2, 4), "6.12.3", {"HIGH": 40}),
        (date(2025, 3, 15), "6.12.4", {"HIGH": 40}),
        (date(2025, 6, 1), "6.12.5", {}),
    ])
    series, _skipped = _series_entries(
        KERNEL, {"6.12": {"latest": "6.12.5"}}, {"6.12": c}, ERA
    )
    assert _notable_events(series) == [(0, 0), (0, 1), (0, 3)]
    # a series whose only in-era event is a fix-less release labels nothing
    flat = _curve("6.12", [
        (date(2023, 12, 1), "6.12.1", {"HIGH": 5}),  # pre-era backfill
        (date(2025, 6, 1), "6.12.5", {}),            # flat latest
    ])
    series, _skipped = _series_entries(
        KERNEL, {"6.12": {"latest": "6.12.5"}}, {"6.12": flat}, ERA
    )
    assert _notable_events(series) == []


def test_panels_wrap_all_variants_with_toggle_classes():
    series, skipped = _series_entries(KERNEL, ACTIVE, {"7.3": CURVE}, ERA)
    panels = _chart_panels(
        KERNEL, series, _notable_events(series), skipped, TRUSTED_BEFORE, AS_OF
    )
    # one panel per chart, each holding every severity variant
    assert panels.count('<div class="panel">') == 2
    assert panels.count('<div class="sevview') == 2 * len(SEVERITIES)
    assert panels.count('class="sevview sev-ALL show"') == 2
    for sev in SEVERITIES[1:]:
        assert panels.count(f'class="sevview sev-{sev}"') == 2
    # each chart's title and axis label distinguish it
    assert "CVEs fixed (cumulative)" in panels
    assert "CVEs fixed per release" in panels
    # the legend names every series on both charts
    assert panels.count('fill="#374151">7.3</text>') == 2 * len(SEVERITIES)


def test_panels_list_series_that_stay_off_the_chart():
    empty = SeverityCurve(series="7.4", latest_release="7.4", events=[])
    active = {"7.3": {"latest": "7.3.11"}, "7.4": {"latest": "7.4"}}
    series, skipped = _series_entries(
        KERNEL, active, {"7.3": CURVE, "7.4": empty}, ERA
    )
    assert [s.name for s in series] == ["7.3"]
    panels = _chart_panels(
        KERNEL, series, _notable_events(series), skipped, TRUSTED_BEFORE, AS_OF
    )
    assert panels.count("<svg") == 2 * len(SEVERITIES)
    # one shared note explains the missing series for both charts
    assert panels.count("Not shown:") == 1
    assert (
        "Not shown: 7.4 — no CNA-era CVE fixes recorded yet "
        "(latest release 7.4)" in panels
    )

    # pre-era-only fixes keep a series off the axis too
    pre_era = _curve("5.15", [
        (date(2016, 6, 16), "5.15.1", {"HIGH": 1}),
    ])
    series, skipped = _series_entries(
        KERNEL, {"5.15": {"latest": "5.15.1"}}, {"5.15": pre_era}, ERA
    )
    assert series == []
    assert skipped == ["5.15 — all of its CNA-era fixes predate 2024-01-01"]

    # every series off the charts leaves one bare explanatory panel
    series, skipped = _series_entries(
        KERNEL, {"7.4": {"latest": "7.4"}}, {"7.4": empty}, ERA
    )
    panels = _chart_panels(
        KERNEL, series, _notable_events(series), skipped, TRUSTED_BEFORE, AS_OF
    )
    assert "<svg" not in panels
    assert "No CNA-era CVE fixes recorded" in panels


def test_pre_era_backfill_stays_off_the_axis_but_counted():
    noisy = _curve("6.6", [
        (date(2016, 6, 16), "6.6.81", {"HIGH": 1}),  # pre-era backfill noise
        (date(2024, 4, 2), "6.6.10", {"CRITICAL": 2}),
    ])
    svg = _chart_svg({"6.6": {"latest": "6.6.10"}}, {"6.6": noisy}, "ALL")
    assert "2016" not in svg
    # the cumulative still counts the backfilled fix
    assert "2024-04-02 · 6.6.10 · +2 → 3 cumulative" in svg


def test_chart_markup_is_escaped():
    evil = _curve("<b>6.9</b>", [
        (date(2025, 5, 4), "<b>6.9.1</b>", {"HIGH": 5}),
    ])
    active = {"<b>6.9</b>": {"latest": "<b>6.9.2</b>"}}
    series, _skipped = _series_entries(KERNEL, active, {"<b>6.9</b>": evil}, ERA)
    panels = _chart_panels(
        KERNEL, series, _notable_events(series), [], TRUSTED_BEFORE, AS_OF
    )
    assert "<b>6.9</b>" not in panels
    assert "&lt;b&gt;6.9&lt;/b&gt;" in panels  # the legend entry
    assert "<b>6.9.1</b>" not in panels
    assert "&lt;b&gt;6.9.1&lt;/b&gt;" in panels  # hover + printed label


def test_severity_buttons_toggle_one_variant_at_a_time():
    buttons = _severity_buttons(KERNEL.severities)
    assert buttons.count('class="sevbtn') == len(KERNEL.severities)
    assert (
        'class="sevbtn active" onclick="sev(\'sev-ALL\', this)">All</button>'
        in buttons
    )
    for sev in KERNEL.severities[1:]:
        assert f"onclick=\"sev('sev-{sev}', this)\"" in buttons
    assert buttons.count("active") == 1  # only All is active by default


# ------------------------------------------------------------------ end to end


def test_headline_counts_and_cna_era_gate():
    # _headline feeds the dashboard note: published + CNA-era only, so the
    # rejected record and the pre-CNA backfill id are excluded
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(db.SCHEMA)
    records = [
        CveRecord(
            cve_id="CVE-2024-000001", state="published", id_year=2024,
            title="t", cvss_score=9.0, cvss_severity="CRITICAL",
            ranges=[FixRange("2.6.27", "i" * 40, "6.12.113", "f" * 40)],
        ),
        CveRecord(
            cve_id="CVE-2024-000002", state="published", id_year=2024,
            title="t",
            ranges=[FixRange("2.6.27", "i" * 40, "6.12.50", "f" * 40)],
        ),
        CveRecord(
            cve_id="CVE-2025-000003", state="published", id_year=2025,
            title="t",
            ranges=[FixRange("6.1.50", "i" * 40, "6.1.90", "f" * 40)],
        ),
        CveRecord(
            cve_id="CVE-2026-000004", state="published", id_year=2026,
            title="t",
            ranges=[FixRange("7.2.6", "i" * 40, "0", "f" * 40)],
        ),
        CveRecord(
            cve_id="CVE-2022-000005", state="published", id_year=2022,
            title="t",
            ranges=[FixRange("3.2", "i" * 40, "5.10.1", "f" * 40)],
        ),
        CveRecord(
            cve_id="CVE-2024-000006", state="rejected", id_year=2024,
            title="t",
            ranges=[FixRange("2.6.27", "i" * 40, "6.12.113", "f" * 40)],
        ),
    ]
    assert db.load_records(conn, records)["loaded"] == len(records)
    head = _headline(conn, 2024)
    assert head["published_total"] == 4
    assert head["scored_total"] == 1
    sev = {r["severity"]: r["n"] for r in head["by_severity"]}
    assert sev == {"CRITICAL": 1, "UNSCORED": 3}
    conn.close()


def test_render_overlays_every_active_series_in_two_panels():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(db.SCHEMA)
    records = [
        CveRecord(
            cve_id="CVE-2024-0001",
            state="published",
            id_year=2024,
            title="t",
            ranges=[FixRange("2.6.27", "i" * 40, "6.12.5", "f" * 40)],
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
        _render(conn, KERNEL, out, False)
        with open(out, encoding="utf-8") as fh:
            page = fh.read()
    finally:
        os.unlink(out)
        conn.close()
    assert page.startswith("<!DOCTYPE html>")
    # one panel per chart, all severity variants of each inside
    assert page.count('<div class="panel">') == 2
    assert page.count('<div class="sevview') == 2 * len(KERNEL.severities)
    assert "sev('sev-CRITICAL', this)" in page
    # the cumulative hover carries the running total; the per-release one
    # stops at the release's own jump
    assert "2024-05-01 · 6.12.5 · +1 → 1 cumulative" in page
    assert "<title>2024-05-01 · 6.12.5 · +1</title>" in page
    # the one active series names itself in the legend of both charts
    assert page.count('fill="#374151">6.12</text>') == 2 * len(KERNEL.severities)
    # the kernel project's own wording shows up, not another project's
    assert "Linux kernel CVEs per release" in page
    assert "CVSS base severity" in page


def test_render_orders_series_highest_first():
    # The legend must follow version order (6.18 > 6.12 > 6.6 > 6.1 > 5.15),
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
            ranges=[FixRange("2.6.27", "i" * 40, version, "f" * 40)],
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
        _render(conn, KERNEL, out, False)
        with open(out, encoding="utf-8") as fh:
            page = fh.read()
    finally:
        os.unlink(out)
        conn.close()
    assert page.count('<div class="panel">') == 2
    # all five series share one chart: every legend entry, in version
    # order, lives in the cumulative chart's default (All) variant SVG
    first_svg = page.split("<svg")[1]
    expected = ["6.18", "6.12", "6.6", "6.1", "5.15"]
    positions = [
        first_svg.index(f'fill="#374151">{s}</text>') for s in expected
    ]
    assert positions == sorted(positions)
    # every series' releases are hovered in that same SVG, one polyline per
    # series per severity variant per chart across the page
    for _v, series, _d, _m in active:
        assert f"· {series}." in first_svg
    assert page.count("<polyline") == len(active) * len(KERNEL.severities) * 2


def test_render_curl_project_is_parameterized():
    # The same renderer serves curl - and curl is a single linear release
    # stream, so everything maps to one series and the charts draw one
    # curve over the stream: its own heading, its window-based
    # active-series rule, its chart title, and its severity note.
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(db.SCHEMA)
    records = [
        CveRecord(
            cve_id="CVE-2024-0001", state="published", id_year=2024,
            title="t", cvss_severity="HIGH",
            ranges=[FixRange("8.12.0", "", "8.14.4", ""),
                    FixRange("8.15.0", "", "8.16.3", "")],
        ),
        CveRecord(
            cve_id="CVE-2024-0002", state="published", id_year=2024,
            title="t", cvss_severity="LOW",
            ranges=[FixRange("8.15.0", "", "8.16.3", "")],
        ),
        # a version with no release row (commercial branch backport):
        # counted in the ranges, never a calendar point
        CveRecord(
            cve_id="CVE-2024-0003", state="published", id_year=2024,
            title="t", cvss_severity="MEDIUM",
            ranges=[FixRange("8.12.0", "", "8.14.4", "")],
        ),
    ]
    assert db.load_records(conn, records)["loaded"] == len(records)
    stream = CURL.series_of("8.14.4")
    conn.executemany(
        "INSERT INTO releases(version, series, released_at, moniker, eol) VALUES(?,?,?,?,0)",
        [
            ("8.14.4", stream, "2025-05-01", None),
            ("8.16.3", stream, "2025-05-02", None),
        ],
    )
    fd, out = tempfile.mkstemp(suffix=".html")
    os.close(fd)
    try:
        _render(conn, CURL, out, False)
        with open(out, encoding="utf-8") as fh:
            page = fh.read()
    finally:
        os.unlink(out)
        conn.close()
    assert "curl CVEs per release" in page
    assert "Linux kernel" not in page
    assert "curl release stream" in page  # the stream chart title
    assert "severity rating" in page  # the curl severity note (HTML-escaped)
    assert "UNSCORED = published without a rating" in page
    # ONE curve over the stream: the legend names the single series, and
    # the releases climb one cumulative line in calendar order.  A CVE
    # counts at every release that carries its fix - the same semantics
    # the kernel already applies to its 25 multi-release-per-series CVEs.
    assert page.count(f'fill="#374151">{stream}</text>') == 2 * len(CURL.severities)
    assert "2025-05-01 · 8.14.4 · +2 → 2 cumulative" in page
    assert "2025-05-02 · 8.16.3 · +2 → 4 cumulative" in page
    assert 'fill="#374151">8.14</text>' not in page  # no per-minor series
    assert 'fill="#374151">8.16</text>' not in page


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"PASS {name}")
    print("all dashboard tests passed")
