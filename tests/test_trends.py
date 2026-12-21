"""Lifecycle-curve and severity-curve tests against an in-memory database.

``lifecycle_curves`` must keep ``points`` and ``releases`` in lockstep - same
length, same order, each point's weeks-since-start x value exactly matching
its release date.  The dashboard re-anchors those points to a shared calendar
axis and builds hover text from the parallel list, so any drift would
mislabel dates or attribute a jump to the wrong release.

``severity_curves`` feeds the dashboard's per-series charts: per-release
events carrying per-CVSS-severity deltas, active series only, always
terminated at the latest release.  Buckets, era/state gates and the
attribution itself are pinned here so every severity variant of a chart
aggregates the identical set of CVEs.
"""

import os
import sqlite3
import sys
from datetime import date, timedelta

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from kcvt import db, trends
from kcvt.records import CveRecord, DyadRange


def _rec(cve_id, fixed_versions, severity=None, state="published"):
    year = int(cve_id.split("-")[1])
    return CveRecord(
        cve_id=cve_id,
        state=state,
        id_year=year,
        title=cve_id + " title",
        ranges=[
            DyadRange("2.6.27", "i" * 40, v, "f" * 40) for v in fixed_versions
        ],
        cvss_severity=severity,
    )


def build():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(db.SCHEMA)
    records = [
        # fixes across two series; a CVE counts once per series
        _rec("CVE-2024-0001", ["6.6.10"]),
        _rec("CVE-2024-0002", ["6.6.11", "5.4.300"]),
        _rec("CVE-2024-0003", ["6.6.11"]),
        _rec("CVE-2025-0004", ["6.6.20"]),
    ]
    assert db.load_records(conn, records)["loaded"] == len(records)
    conn.executemany(
        "INSERT INTO releases(version, series, released_at, moniker, eol) VALUES(?,?,?,?,?)",
        [
            # active series: first release 2024-01-01, then fix-carrying ones
            ("6.6", "6.6", "2024-01-01", None, 0),
            ("6.6.10", "6.6", "2024-03-04", None, 0),
            ("6.6.11", "6.6", "2024-03-18", None, 0),
            ("6.6.20", "6.6", "2025-01-06", "longterm", 0),
            # completed series: one fix release, then a fix-less release that
            # must still terminate the curve (the flat extension)
            ("5.4", "5.4", "2019-11-25", None, 0),
            ("5.4.300", "5.4", "2024-04-02", None, 0),
            ("5.4.301", "5.4", "2024-06-03", None, 0),
        ],
    )
    return conn


def test_points_and_releases_stay_parallel():
    conn = build()
    try:
        curves = trends.lifecycle_curves(conn)
    finally:
        conn.close()
    assert set(curves) == {"6.6", "5.4"}
    for curve in curves.values():
        assert len(curve.points) == len(curve.releases)
        for (weeks, cum), (d, version, delta) in zip(curve.points, curve.releases):
            # the weeks-since-start x value is exactly the release date's offset
            assert curve.series_start + timedelta(weeks=weeks) == d
        # per-release deltas sum to the curve's cumulative total
        assert sum(delta for _d, _v, delta in curve.releases) == curve.total


def test_curve_terminates_at_the_latest_release():
    conn = build()
    try:
        curves = trends.lifecycle_curves(conn)
    finally:
        conn.close()
    c = curves["5.4"]
    # the fix-less 5.4.301 still gets a point: the flat extension
    assert [v for _d, v, _n in c.releases] == ["5.4.300", "5.4.301"]
    assert c.releases[-1] == (date(2024, 6, 3), "5.4.301", 0)
    assert c.points[-1][1] == c.points[0][1] == 1
    assert curves["6.6"].active and not c.active


def test_active_curve_accumulates_in_release_order():
    conn = build()
    try:
        curves = trends.lifecycle_curves(conn)
    finally:
        conn.close()
    c = curves["6.6"]
    assert [(v, n) for _d, v, n in c.releases] == [
        ("6.6.10", 1),
        ("6.6.11", 2),
        ("6.6.20", 1),
    ]
    assert [cum for _w, cum in c.points] == [1, 3, 4]
    assert c.total == 4
    # no flat extension: the latest release itself carried fixes
    assert c.releases[-1][1] == c.latest_release == "6.6.20"


# ------------------------------------------------------------ severity curves


def build_severity():
    """In-memory DB exercising the severity-curve contract.

    6.12's latest release carries fixes (it terminates the events); 6.6's
    newest release carries none (flat-terminator event); 5.15 is completed
    (no moniker -> not active -> no curve).  A pre-CNA id and a rejected
    record must never count.
    """
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(db.SCHEMA)
    records = [
        _rec("CVE-2024-0101", ["6.12.5"], "CRITICAL"),
        _rec("CVE-2024-0102", ["6.12.6", "5.15.200"], "HIGH"),  # once per series
        _rec("CVE-2024-0103", ["6.6.10"]),                      # NULL -> UNSCORED
        _rec("CVE-2024-0104", ["6.6.11"], "CRITICAL"),
        _rec("CVE-2023-0100", ["6.6.11"], "HIGH"),              # pre-CNA id
        _rec("CVE-2024-0105", ["6.6.11"], "LOW", state="rejected"),
    ]
    assert db.load_records(conn, records)["loaded"] == len(records)
    conn.executemany(
        "INSERT INTO releases(version, series, released_at, moniker, eol) VALUES(?,?,?,?,?)",
        [
            ("6.12", "6.12", "2024-01-01", None, 0),
            ("6.12.5", "6.12", "2024-05-01", None, 0),
            ("6.12.6", "6.12", "2024-06-01", "longterm", 0),
            ("6.6", "6.6", "2024-01-01", None, 0),
            ("6.6.10", "6.6", "2024-05-01", None, 0),
            ("6.6.11", "6.6", "2024-06-01", None, 0),
            ("6.6.12", "6.6", "2024-07-01", "stable", 0),
            ("5.15", "5.15", "2022-10-01", None, 0),
            ("5.15.200", "5.15", "2024-06-15", None, 0),
        ],
    )
    return conn


def test_severity_curves_split_deltas_by_bucket():
    conn = build_severity()
    try:
        curves = trends.severity_curves(conn)
    finally:
        conn.close()
    # active series only: 5.15 has no moniker, so it gets no curve
    assert set(curves) == {"6.6", "6.12"}
    c = curves["6.12"]
    assert [(d.isoformat(), v, deltas) for d, v, deltas in c.events] == [
        ("2024-05-01", "6.12.5", {"CRITICAL": 1}),
        ("2024-06-01", "6.12.6", {"HIGH": 1}),
    ]
    # the fix in 5.15.200 belongs to 5.15, and 6.12.6 (the latest, fix-carrying
    # release) terminates the events with no flat extension
    assert c.latest_release == "6.12.6"
    assert c.total == 2


def test_severity_curves_gates_and_flat_terminator():
    conn = build_severity()
    try:
        curves = trends.severity_curves(conn)
    finally:
        conn.close()
    c = curves["6.6"]
    assert [(d.isoformat(), v, deltas) for d, v, deltas in c.events] == [
        ("2024-05-01", "6.6.10", {"UNSCORED": 1}),  # NULL severity bucketed
        ("2024-06-01", "6.6.11", {"CRITICAL": 1}),  # pre-CNA + rejected excluded
        ("2024-07-01", "6.6.12", {}),               # fix-less latest: flat terminator
    ]
    assert c.latest_release == "6.6.12"
    assert c.total == 2


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"PASS {name}")
    print("all trends tests passed")
