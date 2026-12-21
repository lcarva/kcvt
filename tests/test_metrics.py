"""Metrics tests against an in-memory database with synthetic records.

Covers the three per-release metrics, the CNA-era filter, rejected exclusion,
and the strak-style affecting semantics end to end through the SQL layer.
"""

import os
import sqlite3
import sys
from datetime import date, datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from kcvt import db, metrics
from kcvt.records import CveRecord, DyadRange


def _iso(d: date) -> str:
    return d.isoformat() + "T12:00:00+00:00"


def _rec(cve_id, ranges, state="published", score=None, severity=None):
    year = int(cve_id.split("-")[1])
    return CveRecord(
        cve_id=cve_id,
        state=state,
        id_year=year,
        title=cve_id + " title",
        cvss_score=score,
        cvss_severity=severity,
        ranges=[
            DyadRange(i, "i" * 40, f, "f" * 40) for i, f in ranges
        ],
    )


def build():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(db.SCHEMA)
    records = [
        # mainline-era CVE fixed everywhere incl. 7.3
        _rec("CVE-2024-000001", [("2.6.27", "6.12.113"), ("2.6.27", "7.3")], score=9.0, severity="CRITICAL"),
        # affects 6.12 forever? no: fixed at 6.12.113
        # CVE never backported to 6.6: unfixed there
        _rec("CVE-2024-000002", [("2.6.27", "6.6.100"), ("2.6.27", "6.12.50")]),
        # bug introduced on the 6.1 branch only
        _rec("CVE-2025-000003", [("6.1.50", "6.1.90")]),
        # GSD backfill id (pre-CNA era) - must be filtered by default
        _rec("CVE-2022-000004", [("3.2", "5.10.1")]),
        # rejected
        _rec("CVE-2024-000005", [("2.6.27", "6.12.113")], state="rejected"),
        # bug introduced in 7.2.6, never fixed on 7.2
        _rec("CVE-2026-000006", [("7.2.6", "0")]),
    ]
    stats = db.load_records(conn, records)
    assert stats["loaded"] == len(records)
    # calendar
    conn.executemany(
        "INSERT INTO releases(version, series, released_at, moniker, eol) VALUES(?,?,?,?,?)",
        [
            ("6.12", "6.12", "2024-11-17", None, 0),
            ("6.12.50", "6.12", "2025-01-01", None, 0),
            ("6.12.113", "6.12", "2026-11-01", None, 0),
            ("6.6.100", "6.6", "2025-01-01", None, 0),
            ("6.1.50", "6.1", "2024-06-01", None, 0),
            ("6.1.90", "6.1", "2025-06-01", None, 0),
            ("7.2.6", "7.2", "2026-02-01", None, 1),
            ("7.3", "7.3", "2026-10-25", "stable", 0),
            ("5.10.1", "5.10", "2024-12-01", None, 0),
        ],
    )
    # publication dates
    for cid, d in [
        ("CVE-2024-000001", date(2026, 11, 10)),
        ("CVE-2024-000002", date(2026, 11, 10)),
        ("CVE-2025-000003", date(2025, 6, 15)),
        ("CVE-2022-000004", date(2024, 5, 1)),
        ("CVE-2024-000005", date(2024, 3, 1)),
        ("CVE-2026-000006", date(2026, 3, 1)),
    ]:
        db.set_timeline(conn, cid, published_at=_iso(d), last_changed_at=_iso(d))
    return conn


def test_fixed_in():
    conn = build()
    rows = metrics.fixed_in(conn, "6.12.113")
    ids = {r["cve_id"] for r in rows}
    assert ids == {"CVE-2024-000001"}  # rejected + pre-CNA excluded by default
    rows_all = metrics.fixed_in(conn, "6.12.113", all_years=True)
    assert {r["cve_id"] for r in rows_all} == {"CVE-2024-000001"}
    rows_all = metrics.fixed_in(conn, "5.10.1", all_years=True)
    assert {r["cve_id"] for r in rows_all} == {"CVE-2022-000004"}
    assert metrics.fixed_in(conn, "6.6.100")[0]["cve_id"] == "CVE-2024-000002"


def test_introduced_in():
    conn = build()
    ids = {r["cve_id"] for r in metrics.introduced_in(conn, "6.1.50")}
    assert ids == {"CVE-2025-000003"}
    ids = {r["cve_id"] for r in metrics.introduced_in(conn, "7.2.6")}
    assert ids == {"CVE-2026-000006"}


def test_affecting():
    conn = build()
    ids = set(metrics.affecting(conn, "6.12.113"))
    # 000001 fixed at 6.12.113 -> not affecting; 000002 fixed at 6.12.50 -> not;
    # 000003 is a 6.1-branch bug -> 6.12 unaffected; 000006 is a 7.2-branch bug -> no
    assert ids == set()
    ids = set(metrics.affecting(conn, "6.12.112"))
    assert "CVE-2024-000001" in ids and "CVE-2024-000002" not in ids
    ids = set(metrics.affecting(conn, "6.12.49"))
    assert "CVE-2024-000002" in ids
    ids = set(metrics.affecting(conn, "6.6.99"))
    assert "CVE-2024-000002" in ids  # introduced 2.6.27 via mainline fast path, no fix yet
    # 6.1.60: the 6.1-branch bug, plus both CVEs whose fixes were never
    # backported to 6.1 (they only carry 6.6/6.12/7.3 lines) - exactly the
    # "never-backported accumulation" the affecting metric is meant to surface
    ids = set(metrics.affecting(conn, "6.1.60"))
    assert ids == {"CVE-2024-000001", "CVE-2024-000002", "CVE-2025-000003"}
    # latest 7.3 carries no CNA CVEs (fixes all released); 7.2.6-introduced bug
    # is a 7.2-branch statement and does not extend to mainline 7.3
    assert "CVE-2026-000006" not in set(metrics.affecting(conn, "7.3"))
    # all-years brings in the backfill record for old versions
    ids = set(metrics.affecting(conn, "5.10.0", all_years=True))
    assert "CVE-2022-000004" in ids


def test_headline_and_era():
    conn = build()
    head = metrics.headline(conn)
    # published + CNA era: excludes the rejected 000005 and the 2022 backfill id
    assert head["published_total"] == 4
    assert head["rejected_total"] == 1
    assert head["scored_total"] == 1
    # by_year deliberately mirrors the CNA's own summary format (all id-years)
    years = {r["year"]: r["published"] for r in head["by_year"]}
    assert years == {2022: 1, 2024: 2, 2025: 1, 2026: 1}
    rejected = {r["year"]: r["rejected"] for r in head["by_year"]}
    assert rejected.get(2024) == 1
    sev = {r["severity"]: r["n"] for r in head["by_severity"]}
    assert sev.get("CRITICAL") == 1 and sev.get("UNSCORED") == 3


def test_parsed_fast_path_matches_string_path():
    conn = build()
    for version in ["6.12.49", "6.12.112", "6.1.60", "7.3", "5.10.0"]:
        slow = set(metrics.affecting(conn, version, all_years=True))
        parsed = metrics.load_parsed_ranges(conn, all_years=True)
        fast = set(metrics.affecting_parsed(version, parsed))
        assert slow == fast, version


def test_release_history():
    conn = build()
    hist = metrics.release_history(conn, "6.12")
    by_version = {r["version"]: r["fixed"] for r in hist}
    assert by_version["6.12"] == 0
    assert by_version["6.12.50"] == 1
    assert by_version["6.12.113"] == 1


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"PASS {name}")
    print("all metrics tests passed")
