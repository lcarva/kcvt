"""Trend model behind every dashboard: publish lag and severity curves.

Design notes (project-agnostic - the queries below run against the
canonical cves/cve_fixes/releases tables for any project):

* **Fix dates, not announcement dates.**  Sources publish in bulk batches,
  so announcement counts are bursty noise.  Every count here is keyed on
  the release date of the point release that carries each fix, which is
  stable the moment a release ships.
* **Provisional window.**  The fix->publication lag distribution's 95th
  percentile defines how recent a week can be and still be trusted; the
  dashboard shades that window, where counts are still growing.
* **Severity curves.**  The combined charts split the same fix events by
  severity bucket (NULL -> UNSCORED); each bucket's cumulative curve is a
  re-aggregation of the identical attribution, so filtering to
  "critical only" changes no semantics, only the tally.
"""

from __future__ import annotations

import sqlite3
import statistics
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Optional


def _to_date(value: Optional[str]) -> Optional[date]:
    if not value:
        return None
    if "T" in value:
        return datetime.fromisoformat(value).date()
    return date.fromisoformat(value)


# ---------------------------------------------------------------------- lag


def lag_distribution(
    conn: sqlite3.Connection, from_year: int = 0
) -> dict:
    """Fix-release -> publication lag stats, in days.

    Per CVE: publication date minus the earliest release date among its fixed
    versions.  Negative lags (fix release postdating first publication, i.e.
    later backports) are counted separately.
    """
    rows = conn.execute(
        """SELECT c.cve_id, c.published_at,
                  MIN(rel.released_at) AS first_fix
           FROM cves c
           JOIN cve_fixes f ON f.cve_id = c.cve_id AND f.fixed_version != '0'
           JOIN releases rel ON rel.version = f.fixed_version
           WHERE c.state='published' AND c.id_year >= ? AND c.published_at IS NOT NULL
           GROUP BY c.cve_id""",
        (from_year,),
    ).fetchall()

    lags: list[int] = []
    negatives = 0
    for r in rows:
        pub = _to_date(r["published_at"])
        fix = _to_date(r["first_fix"])
        if not pub or not fix:
            continue
        lag = (pub - fix).days
        if lag < 0:
            negatives += 1
            continue
        lags.append(lag)

    lags.sort()

    def pct(p: float) -> int:
        if not lags:
            return 0
        idx = min(len(lags) - 1, int(len(lags) * p))
        return lags[idx]

    return {
        "n": len(lags),
        "negatives": negatives,
        "median": pct(0.5),
        "p75": pct(0.75),
        "p90": pct(0.90),
        "p95": pct(0.95),
        "max": lags[-1] if lags else 0,
        "mean": round(statistics.fmean(lags), 1) if lags else 0,
        # histogram buckets: 0-7, 8-14, 15-30, 31-60, 61-90, >90
        "histogram": [
            (
                f"{lo}-{hi}" if hi < 10**9 else f">{lo}",
                sum(1 for l in lags if lo <= l <= hi),
            )
            for lo, hi in [(0, 7), (8, 14), (15, 30), (31, 60), (61, 90), (91, 10**9)]
        ],
    }


# --------------------------------------------------------- severity curves


@dataclass
class SeverityCurve:
    """Per-series release events carrying per-severity fix counts.

    One event per release that fixed at least one in-era CVE, plus the
    series' latest release as a flat terminator.
    ``events`` entries are ``(released_on, version, {severity: n})``
    in release order, holding only non-zero buckets; the dashboard folds
    them into per-severity cumulative series and per-point hover titles.
    """

    series: str
    latest_release: Optional[str] = None
    events: list[tuple[date, str, dict[str, int]]] = field(default_factory=list)

    @property
    def total(self) -> int:
        return sum(sum(deltas.values()) for _d, _v, deltas in self.events)


def severity_curves(
    conn: sqlite3.Connection, project, from_year: Optional[int] = None
) -> dict[str, SeverityCurve]:
    """Release-ordered fix events with per-severity deltas, active series only.

    The dashboard draws one cumulative trend per series and severity bucket,
    all derived from these events: a CVE counts in the bucket of its
    ``cvss_severity`` (NULL -> UNSCORED), attributed to the release that
    carries its fix.  The series' latest release always terminates the event
    list, even when it carried no era fixes (an empty-delta event) so the
    curve reaches the present.
    """
    if from_year is None:
        from_year = project.era_from_year
    version_key = project.version_key

    active = project.active_series(conn)
    curves: dict[str, SeverityCurve] = {}
    for series, info in active.items():
        rows = conn.execute(
            """SELECT rel.version, rel.released_at,
                      COALESCE(c.cvss_severity, 'UNSCORED') AS sev,
                      COUNT(DISTINCT CASE WHEN c.cve_id IS NOT NULL THEN c.cve_id END) AS n
               FROM releases rel
               LEFT JOIN cve_fixes f ON f.fixed_version = rel.version
               LEFT JOIN cves c ON c.cve_id = f.cve_id AND c.state='published'
                    AND c.id_year >= ?
               WHERE rel.series = ? AND rel.released_at IS NOT NULL
               GROUP BY rel.version, rel.released_at, sev
               ORDER BY rel.released_at""",
            (from_year, series),
        ).fetchall()
        dates: dict[str, date] = {}
        deltas: dict[str, dict[str, int]] = {}
        for r in rows:
            d = _to_date(r["released_at"])
            if d is None:
                continue
            dates.setdefault(r["version"], d)
            if r["n"]:
                bucket = deltas.setdefault(r["version"], {})
                bucket[r["sev"]] = bucket.get(r["sev"], 0) + r["n"]
        events = [
            (dates[v], v, deltas[v]) for v in dates if v in deltas
        ]
        events.sort(
            key=lambda e: (e[0].toordinal(), version_key(e[1]))
        )
        latest, latest_date = info["latest"], _to_date(info["latest_date"])
        if events and events[-1][1] == latest:
            pass  # the latest release itself carried fixes
        elif latest_date is not None:
            events.append((latest_date, latest, {}))  # flat terminator
        if events:
            curves[series] = SeverityCurve(
                series=series, latest_release=latest, events=events
            )
    return curves
