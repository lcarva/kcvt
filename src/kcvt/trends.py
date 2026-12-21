"""Trend engine: lag model, lifecycle curves, forecasts, change detection.

Design notes (from the plan):

* **Fix dates, not announcement dates.**  The CNA publishes in bulk batches,
  so announcement counts are bursty noise.  Every rate here is keyed on the
  release date of the point release that carries each fix, which is stable the
  moment a release ships.
* **Provisional window.**  The fix->publication lag distribution's 95th
  percentile defines how recent a week can be and still be trusted; younger
  weeks are shown as provisional (their counts are still growing).
* **Lifecycle curves.**  Cumulative CVEs-fixed per series, x = weeks since the
  series' first release, so a 3-month-old branch is compared with every older
  branch at the same age.  Every point also records its release (date,
  version, per-release count), so the dashboard can re-anchor the same curve
  to the calendar and show which real-world release caused each jump.
* **Severity curves.**  The dashboard's per-series charts split the same fix
  events by CVSS severity bucket (NULL -> UNSCORED); each bucket's cumulative
  curve is a re-aggregation of the identical attribution, so filtering to
  "critical only" changes no semantics, only the tally.
* **Forecast bands.**  An active series' future cumulative path is projected
  by rescaling completed (EOL) series' curves at the same age - an empirical
  conditional quantile forecast, no curve-fitting religion.
* **Heat / cool detection.**  EWMA residual z-scores on weekly fix counts per
  series, two-sided: heating up AND cooling down are both interesting signals
  (cooling may mean better quality, quieter backports, or an approaching EOL).
"""

from __future__ import annotations

import sqlite3
import statistics
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from typing import Optional


def _to_date(value: Optional[str]) -> Optional[date]:
    if not value:
        return None
    if "T" in value:
        return datetime.fromisoformat(value).date()
    return date.fromisoformat(value)


def week_start(d: date) -> date:
    """Monday of the week containing d."""
    return d - timedelta(days=d.weekday())


# ---------------------------------------------------------------------- lag


def lag_distribution(
    conn: sqlite3.Connection, cna_from_year: int = 2024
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
        (cna_from_year,),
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


# ------------------------------------------------------------- weekly counts


def weekly_fixed(
    conn: sqlite3.Connection, series: str, cna_from_year: int = 2024
) -> list[tuple[str, int]]:
    """[(monday_iso, n_cves_first_fixed_that_week)] for one series, ascending.

    A CVE is attributed to the week its earliest fix-carrying release in this
    series shipped (earliest, so re-backports don't double count).
    """
    rows = conn.execute(
        """SELECT MIN(rel.released_at) AS d, COUNT(DISTINCT c.cve_id) AS n
           FROM cve_fixes f
           JOIN releases rel ON rel.version = f.fixed_version AND rel.series = ?
           JOIN cves c ON c.cve_id = f.cve_id
           WHERE c.state='published' AND c.id_year >= ? AND rel.released_at IS NOT NULL
           GROUP BY c.cve_id""",
        (series, cna_from_year),
    ).fetchall()
    by_week: dict[str, int] = {}
    for r in rows:
        d = _to_date(r["d"])
        if d is None:
            continue
        key = week_start(d).isoformat()
        by_week[key] = by_week.get(key, 0) + r["n"]
    return sorted(by_week.items())


def weekly_published(
    conn: sqlite3.Connection, cna_from_year: int = 2024
) -> list[tuple[str, int]]:
    """Announcement counts per week - the bursty series, shown for honesty."""
    rows = conn.execute(
        """SELECT published_at FROM cves
           WHERE state='published' AND id_year >= ? AND published_at IS NOT NULL""",
        (cna_from_year,),
    ).fetchall()
    by_week: dict[str, int] = {}
    for r in rows:
        d = _to_date(r["published_at"])
        if d is None:
            continue
        key = week_start(d).isoformat()
        by_week[key] = by_week.get(key, 0) + 1
    return sorted(by_week.items())


# --------------------------------------------------------- lifecycle curves


@dataclass
class LifecycleCurve:
    series: str
    series_start: Optional[date]
    active: bool = False
    latest_release: Optional[str] = None
    points: list[tuple[float, int]] = field(default_factory=list)  # (weeks, cumulative)
    # per-point release detail, parallel to ``points``:
    # (released_on, version, cves whose fix shipped in that release)
    releases: list[tuple[date, str, int]] = field(default_factory=list)

    @property
    def total(self) -> int:
        return self.points[-1][1] if self.points else 0

    @property
    def age_weeks(self) -> float:
        return self.points[-1][0] if self.points else 0.0


def lifecycle_curves(
    conn: sqlite3.Connection, cna_from_year: int = 2024
) -> dict[str, LifecycleCurve]:
    """Cumulative CVEs-fixed vs weeks-since-series-start, one per series."""
    curves: dict[str, LifecycleCurve] = {}
    series_rows = conn.execute(
        """SELECT DISTINCT rel.series
           FROM cve_fixes f
           JOIN releases rel ON rel.version = f.fixed_version
           JOIN cves c ON c.cve_id = f.cve_id
           WHERE c.state='published' AND c.id_year >= ? AND rel.released_at IS NOT NULL""",
        (cna_from_year,),
    ).fetchall()
    active = _active_series_map(conn)

    for (series,) in series_rows:
        # releases of this series with per-release fixed counts, by date
        rel_rows = conn.execute(
            """SELECT rel.version, rel.released_at,
                      COUNT(DISTINCT CASE WHEN c.cve_id IS NOT NULL THEN f.cve_id END) AS n
               FROM releases rel
               LEFT JOIN cve_fixes f ON f.fixed_version = rel.version
               LEFT JOIN cves c ON c.cve_id = f.cve_id AND c.state='published'
                    AND c.id_year >= ?
               WHERE rel.series = ? AND rel.released_at IS NOT NULL
               GROUP BY rel.version, rel.released_at
               ORDER BY rel.released_at""",
            (cna_from_year, series),
        ).fetchall()
        if not rel_rows:
            continue
        start = _to_date(rel_rows[0]["released_at"])
        curve = LifecycleCurve(
            series=series,
            series_start=start,
            active=series in active,
            latest_release=rel_rows[-1]["version"],
        )
        running = 0
        for r in rel_rows:
            if r["n"]:
                running += r["n"]
                d = _to_date(r["released_at"])
                curve.points.append((((d - start).days) / 7.0, running))
                curve.releases.append((d, r["version"], r["n"]))
        # always terminate the curve at the latest release (flat extension)
        last_d = _to_date(rel_rows[-1]["released_at"])
        if rel_rows and (not curve.points or curve.points[-1][0] < ((last_d - start).days) / 7.0):
            curve.points.append((((last_d - start).days) / 7.0, running))
            curve.releases.append((last_d, rel_rows[-1]["version"], 0))
        curves[series] = curve
    return curves


def _active_series_map(conn: sqlite3.Connection) -> dict[str, dict]:
    from .releases import active_series

    return active_series(conn)


# --------------------------------------------------------- severity curves


@dataclass
class SeverityCurve:
    """Per-series release events carrying per-severity fix counts.

    One event per release that fixed at least one CNA-era CVE, plus the
    series' latest release as a flat terminator (matching the lifecycle
    curves).  ``events`` entries are ``(released_on, version, {severity: n})``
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
    conn: sqlite3.Connection, cna_from_year: int = 2024
) -> dict[str, SeverityCurve]:
    """Release-ordered fix events with per-severity deltas, active series only.

    The dashboard draws one cumulative trend per series and severity bucket,
    all derived from these events: a CVE counts in the bucket of its
    ``cvss_severity`` (NULL -> UNSCORED), attributed to the release that
    carries its fix - the same attribution ``lifecycle_curves`` uses.  The
    series' latest release always terminates the event list, even when it
    carried no era fixes (an empty-delta event) so the curve reaches the
    present.
    """
    from .versions import KernelVersion

    active = _active_series_map(conn)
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
            (cna_from_year, series),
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
            key=lambda e: (e[0].toordinal(), KernelVersion.parse(e[1]).components)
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


# ------------------------------------------------------------------ forecasts


def provisional_threshold(as_of: date, lag_p95_days: int) -> date:
    """Weeks starting on/after this date may still be growing their counts."""
    return as_of - timedelta(days=lag_p95_days)


def forecast_cumulative(
    curves: dict[str, LifecycleCurve],
    series: str,
    conn: sqlite3.Connection,
    as_of: date,
    provisional_days: int = 50,
    horizon_weeks: int = 52,
    cna_from_year: int = 2024,
    min_cohort_at_age: int = 20,
    quantiles: tuple[float, ...] = (0.1, 0.25, 0.5, 0.75, 0.9),
) -> Optional[dict]:
    """Forecast an active series' cumulative CVE-fix count.

    Two methods, best available first:

    * **cohort**: every completed series contributes the path it took after
      the active series' current age, rescaled by ``C_now / C_c(age_now)``;
      quantiles across the cohort form the fan.  Unavailable while the CNA
      era is younger than the series (e.g. no completed series has a curve at
      6.12's current age yet, because CNA-era curves only start Feb 2024).
    * **rate**: linear extrapolation of the trusted weekly fix rate, with the
      fan from the weekly-count distribution of recent trusted weeks.
    """
    target = curves.get(series)
    if target is None or not target.active or not target.points:
        return None

    age_now = round(target.age_weeks, 1)
    c_now = target.total
    horizon = age_now + horizon_weeks

    # ---- try the cohort method
    cohort: list[LifecycleCurve] = []
    for s, curve in curves.items():
        if s == series or curve.active or not curve.points:
            continue
        c_at_age = _value_at(curve.points, age_now)
        if c_at_age is None or c_at_age < min_cohort_at_age:
            continue
        if curve.age_weeks <= age_now + 4:
            continue
        cohort.append(curve)

    if cohort:
        max_age = min(horizon, max(c.age_weeks for c in cohort))
        if max_age > age_now + 1:
            weeks: list[float] = []
            w = age_now
            while w <= max_age:
                weeks.append(round(w, 1))
                w += 1.0
            fan: dict[str, list[float]] = {str(q): [] for q in quantiles}
            for t in weeks:
                values = []
                for c in cohort:
                    c_at_age = _value_at(c.points, age_now)
                    future = _value_at(c.points, t)
                    if future is None or c_at_age is None:
                        continue
                    values.append(c_now * (future / c_at_age))
                if not values:
                    continue
                values.sort()
                for q in quantiles:
                    fan[str(q)].append(_quantile(values, q))
            if fan[str(quantiles[len(quantiles) // 2])]:
                return {
                    "series": series,
                    "method": "cohort",
                    "age_weeks": round(age_now, 1),
                    "current_total": c_now,
                    "cohort": [c.series for c in cohort],
                    "weeks": weeks,
                    "fan": fan,
                }

    # ---- rate-extrapolation fallback
    trusted_before = provisional_threshold(as_of, provisional_days)
    weekly = weekly_fixed(conn, series, cna_from_year)
    trusted_counts = [
        n for w, n in weekly if date.fromisoformat(w) < trusted_before
    ]
    # recent trusted weeks only (last ~26)
    trusted_counts = trusted_counts[-26:]
    if len(trusted_counts) < 8:
        return None
    counts_sorted = sorted(float(c) for c in trusted_counts)
    rates = {q: _quantile(counts_sorted, q) for q in quantiles}
    weeks = []
    w = age_now
    while w <= horizon:
        weeks.append(round(w, 1))
        w += 1.0
    fan = {
        str(q): [c_now + rates[q] * (t - age_now) for t in weeks] for q in quantiles
    }
    return {
        "series": series,
        "method": "rate",
        "age_weeks": age_now,
        "current_total": c_now,
        "cohort": [],
        "weekly_rate_median": rates[0.5],
        "weeks": weeks,
        "fan": fan,
    }


def _value_at(points: list[tuple[float, int]], week: float) -> Optional[int]:
    """Step-function value of a cumulative curve at a given week."""
    if not points or week < points[0][0]:
        return None
    val = None
    for w, c in points:
        if w > week:
            break
        val = c
    return val


def _quantile(sorted_values: list[float], q: float) -> float:
    if not sorted_values:
        return 0
    idx = q * (len(sorted_values) - 1)
    lo = int(idx)
    hi = min(lo + 1, len(sorted_values) - 1)
    frac = idx - lo
    return sorted_values[lo] * (1 - frac) + sorted_values[hi] * frac


def forecast_next_release(
    conn: sqlite3.Connection,
    series: str,
    as_of: date,
    provisional_days: int = 50,
    cna_from_year: int = 2024,
    window: int = 16,
) -> Optional[dict]:
    """Expected CVE-fix count of the series' next point release.

    Uses the distribution of per-release counts over recent *trusted*
    releases; releases younger than the provisional window are excluded
    because their CVEs have not all been published yet.
    """
    rows = conn.execute(
        """SELECT rel.version, rel.released_at,
                  COUNT(DISTINCT CASE WHEN c.cve_id IS NOT NULL THEN f.cve_id END) AS n
           FROM releases rel
           LEFT JOIN cve_fixes f ON f.fixed_version = rel.version
           LEFT JOIN cves c ON c.cve_id = f.cve_id AND c.state='published' AND c.id_year >= ?
           WHERE rel.series = ? AND rel.released_at IS NOT NULL
           GROUP BY rel.version
           ORDER BY rel.released_at DESC""",
        (cna_from_year, series),
    ).fetchall()
    trusted_before = provisional_threshold(as_of, provisional_days)
    counts = [
        r["n"]
        for r in rows
        if r["n"] is not None and _to_date(r["released_at"]) < trusted_before
    ][:window]
    if len(counts) < 4:
        return None
    counts_sorted = sorted(float(c) for c in counts)
    return {
        "series": series,
        "window_releases": len(counts),
        "median": _quantile(counts_sorted, 0.5),
        "p25": _quantile(counts_sorted, 0.25),
        "p75": _quantile(counts_sorted, 0.75),
        "last": counts[0],
        "recent_mean": round(statistics.fmean(counts), 1),
    }


# -------------------------------------------------------------- heat / cool


def heat_cool_signals(
    conn: sqlite3.Connection,
    series: str,
    as_of: date,
    provisional_days: int = 50,
    cna_from_year: int = 2024,
    trend_threshold: float = 0.20,
    ewma_span: int = 8,
    z_threshold: float = 3.0,
) -> Optional[dict]:
    """Two-sided change detection on weekly fix counts for one series.

    * ``trend`` - mean of the last 4 trusted weeks vs the 8 before that;
      beyond +/-``trend_threshold`` is labelled heating up / cooling down.
      This is the primary acceleration/deceleration signal.
    * ``notable_week`` - a single trusted week deviating from the EWMA
      baseline by more than ``z_threshold`` robust sigmas (mass-backport
      events, quiet weeks around release cadence).  Reported as an
      annotation, not a headline.
    * ``provisional`` - which recent weeks are still growing their counts
      (inside the publication-lag window); UI renders them differently.
    """
    weekly = weekly_fixed(conn, series, cna_from_year)
    if len(weekly) < 12:
        return None

    values = [n for _w, n in weekly]
    weeks = [date.fromisoformat(w) for w, _n in weekly]
    trusted_before = provisional_threshold(as_of, provisional_days)
    provisional = [w >= trusted_before for w in weeks]

    alpha = 2.0 / (ewma_span + 1.0)
    ewma: list[float] = []
    last = float(values[0])
    for v in values:
        last = alpha * v + (1 - alpha) * last
        ewma.append(last)

    # robust sigma of residuals over the trusted history
    residuals = [v - e for v, e in zip(values, ewma)]
    trusted = [r for r, p in zip(residuals, provisional) if not p]
    if not trusted:
        trusted = residuals
    med = statistics.median(trusted)
    mad = statistics.median([abs(r - med) for r in trusted]) or 1.0
    sigma = 1.4826 * mad

    notable = None
    for i in range(len(values) - 1, -1, -1):
        if not provisional[i]:
            z = residuals[i] / sigma
            if abs(z) >= z_threshold:
                notable = {
                    "week": weekly[i][0],
                    "count": values[i],
                    "ewma": round(ewma[i], 1),
                    "z": round(z, 1),
                    "direction": "heating up" if z > 0 else "cooling down",
                }
            break

    full = [(w, n) for (w, n), p in zip(weekly, provisional) if not p]
    trend = None
    if len(full) >= 12:
        recent = statistics.fmean([n for _w, n in full[-4:]])
        prior = statistics.fmean([n for _w, n in full[-12:-4]])
        if prior > 0:
            change = (recent - prior) / prior
            if abs(change) >= trend_threshold:
                trend = {
                    "recent_4wk": round(recent, 1),
                    "prior_8wk": round(prior, 1),
                    "change_pct": round(change * 100, 1),
                    "direction": "heating up" if change > 0 else "cooling down",
                }

    return {
        "series": series,
        "weekly": weekly,
        "ewma": [round(e, 2) for e in ewma],
        "provisional": provisional,
        "notable_week": notable,
        "trend": trend,
        "sigma": round(sigma, 2),
    }
