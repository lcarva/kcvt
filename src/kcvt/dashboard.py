"""The dashboard: a single self-contained HTML file with inline SVG charts.

Sections (tabs):

* **Overview**  - freshness header, heat/cool signal table with forecasts,
  recent per-release fixed counts and severity splits
* **Lifecycle** - cumulative CVEs-fixed per series, told twice: vs
  weeks-since-series-start (maturity, active series highlighted against the
  historical cohort band) and on the shared calendar (events - every point
  hovers its date, release and jump; the largest single-release jumps get
  their own table)
* **Rates**     - weekly fix counts per active series with EWMA baselines,
  provisional weeks shaded gray
* **Forecasts** - fan charts per active series (cohort-rescaled quantiles or
  rate extrapolation, method labelled)
* **Publication** - announcement burstiness, the fix->publication lag model,
  and record revision activity

Everything is recomputed from the database at render time, keyed on release
dates and history-derived publication dates, so a stale dashboard never
misleads: the header states what the data is "as of" and how old that is.
"""

from __future__ import annotations

import html
import os
from datetime import date, datetime, timedelta

from . import db, metrics, trends
from .releases import active_series
from .svgchart import Chart, PALETTE, Raw, table

TAB_JS = """
<script>
function tab(id, btn) {
  document.querySelectorAll('.tabpane').forEach(function(p){p.classList.remove('active')});
  document.querySelectorAll('.tabbtn').forEach(function(b){b.classList.remove('active')});
  document.getElementById(id).classList.add('active');
  btn.classList.add('active');
}
</script>
"""

CSS = """
:root { --bg:#f8fafc; --card:#fff; --ink:#111827; --muted:#6b7280; --line:#e5e7eb; }
* { box-sizing: border-box; }
body { font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
       margin: 0; background: var(--bg); color: var(--ink); }
.wrap { max-width: 1060px; margin: 0 auto; padding: 20px 16px 60px; }
header h1 { font-size: 22px; margin: 8px 0 2px; }
.sub { color: var(--muted); font-size: 13px; margin-bottom: 14px; }
.badge { display:inline-block; padding:2px 10px; border-radius:999px; font-size:12px; font-weight:600; }
.badge.ok { background:#dcfce7; color:#166534; }
.badge.stale { background:#fef3c7; color:#92400e; }
.badge.heat { background:#fee2e2; color:#991b1b; }
.badge.cool { background:#dbeafe; color:#1e40af; }
.badge.flat { background:#f1f5f9; color:#475569; }
.cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:10px; margin:14px 0; }
.card { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:10px 14px; }
.card .n { font-size:22px; font-weight:700; }
.card .l { font-size:12px; color:var(--muted); }
.tabs { display:flex; gap:6px; margin:18px 0 12px; flex-wrap:wrap; }
.tabbtn { border:1px solid var(--line); background:var(--card); padding:7px 14px; border-radius:8px;
          font-size:13px; cursor:pointer; color:var(--muted); }
.tabbtn.active { background:#111827; color:#fff; border-color:#111827; }
.tabpane { display:none; }
.tabpane.active { display:block; }
.panel { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:14px 16px; margin:12px 0; }
.panel h2 { font-size:15px; margin:2px 0 10px; }
.note { font-size:12px; color:var(--muted); margin-top:8px; line-height:1.5; }
table { border-collapse: collapse; width: 100%; font-size: 13px; }
th { text-align:left; font-weight:600; color:var(--muted); border-bottom:2px solid var(--line); padding:6px 8px; }
td { border-bottom:1px solid var(--line); padding:5px 8px; }
td.prov, tr.prov td { color:#9ca3af; }
td.done { color:#9ca3af; }
.num { text-align:right; font-variant-numeric: tabular-nums; }
.grid2 { display:grid; grid-template-columns:1fr; gap:12px; }
@media (min-width: 900px) { .grid2 { grid-template-columns:1fr 1fr; } }
footer { color:var(--muted); font-size:12px; margin-top:26px; line-height:1.6; }
"""


def _d(value: str) -> date:
    return datetime.fromisoformat(value).date()


def _weeks_before(d: date, as_of: date) -> float:
    return (d - as_of).days / 7.0


def render_dashboard(
    data_dir: str,
    out_path: str = "dashboard.html",
    cna_from_year: int = 2024,
    open_after: bool = False,
) -> str:
    conn = db.connect(data_dir)
    try:
        return _render(conn, data_dir, out_path, cna_from_year, open_after)
    finally:
        conn.close()


def _render(conn, data_dir: str, out_path: str, cna_from_year: int, open_after: bool) -> str:
    snap = db.last_snapshot(conn)
    as_of = _d(snap["taken_at"]) if snap else date.today()
    age_days = (date.today() - as_of).days

    lag = trends.lag_distribution(conn, cna_from_year)
    prov_days = lag["p95"]
    trusted_before = as_of - timedelta(days=prov_days)

    head = metrics.headline(conn, cna_from_year)
    active = active_series(conn)
    active_names = sorted(active.keys(), key=lambda s: (-metrics_release_total(conn, s, cna_from_year)) if False else s)
    # order: newest mainline first for readability
    active_names = sorted(active.keys(), key=lambda s: s, reverse=True)

    curves = trends.lifecycle_curves(conn, cna_from_year)
    signals = {
        s: trends.heat_cool_signals(conn, s, as_of, prov_days, cna_from_year)
        for s in active_names
    }
    forecasts = {
        s: trends.forecast_cumulative(
            curves, s, conn, as_of, prov_days, cna_from_year=cna_from_year
        )
        for s in active_names
    }
    next_rel = {
        s: trends.forecast_next_release(conn, s, as_of, prov_days, cna_from_year)
        for s in active_names
    }

    # affecting counts for each series' latest release (shared parsed ranges)
    parsed_ranges = metrics.load_parsed_ranges(conn, cna_from_year)
    affecting_latest = {}
    for s in active_names:
        latest = active[s]["latest"]
        affecting_latest[s] = len(metrics.affecting_parsed(latest, parsed_ranges))

    color_of = {s: PALETTE[i % len(PALETTE)] for i, s in enumerate(active_names)}

    # ------------------------------------------------------------- overview
    freshness = (
        f'<span class="badge {"ok" if age_days <= 3 else "stale"}">'
        f"data as of {as_of.isoformat()}"
        + (f" ({age_days}d old - run kcvt update)" if age_days > 3 else "")
        + "</span>"
    )
    cards = (
        f'<div class="cards">'
        f'<div class="card"><div class="n">{head["published_total"]:,}</div>'
        f'<div class="l">published CVEs (CNA era)</div></div>'
        f'<div class="card"><div class="n">{head["scored_total"]:,}</div>'
        f'<div class="l">with CVSS scores</div></div>'
        f'<div class="card"><div class="n">{head["rejected_total"]:,}</div>'
        f'<div class="l">rejected</div></div>'
        f'<div class="card"><div class="n">{lag["median"]}d</div>'
        f'<div class="l">median publish lag (p95 {lag["p95"]}d)</div></div>'
        f"</div>"
    )

    sig_rows = []
    for s in active_names:
        sig = signals[s]
        t = (sig or {}).get("trend")
        f = forecasts[s]
        nr = next_rel[s]
        if t:
            badge = Raw(
                f'<span class="badge heat">{html.escape(t["direction"])} +{t["change_pct"]}%</span>'
                if t["direction"] == "heating up"
                else f'<span class="badge cool">{html.escape(t["direction"])} {t["change_pct"]}%</span>'
            )
        else:
            badge = Raw('<span class="badge flat">steady</span>')
        cum = "n/a"
        if f:
            mid = f["fan"].get("0.5") or []
            horizon = f["weeks"][-1] if f["weeks"] else 0
            if mid:
                cum = f"~{mid[-1]:,.0f} by +{round(horizon - f['age_weeks'])}wk ({f['method']})"
        nxt = (
            f"{nr['median']:.0f} [{nr['p25']:.0f}-{nr['p75']:.0f}]" if nr else "provisional"
        )
        sig_rows.append(
            [
                s,
                active[s]["latest"],
                affecting_latest[s],
                badge,
                nxt,
                cum,
            ]
        )
    sig_table = table(
        [
            "series",
            "latest release",
            "CVEs affecting latest",
            "trend (4wk vs prior 8wk)",
            "next release forecast",
            "cumulative forecast",
        ],
        sig_rows,
        cls="sig",
    )

    # recent releases table
    rel_rows = []
    for s in active_names:
        hist = metrics.release_history(conn, s, cna_from_year, limit=8)
        for r in hist:
            prov = _d(r["released_at"]) >= trusted_before if r["released_at"] else False
            sev = _severity_split(conn, r["version"], cna_from_year)
            cells = [
                r["version"],
                r["released_at"] or "?",
                s,
                (f"{r['fixed']}", "num" + (" prov" if prov else "")),
            ]
            for k in ("CRITICAL", "HIGH", "MEDIUM", "UNSCORED"):
                v = sev.get(k, 0)
                cells.append((f"{v}" if v else "-", "num" + (" prov" if prov else "")))
            rel_rows.append(cells)
    rel_table = table(
        ["release", "date", "series", "fixed-in", "crit", "high", "med", "unscored"],
        rel_rows,
    )

    overview = (
        cards
        + '<div class="panel"><h2>Signals - heating up / cooling down</h2>'
        + sig_table
        + '<p class="note">Trend compares the mean weekly fix count of the last 4 '
        "trusted weeks against the prior 8, per series (fix dates, not announcement "
        f"dates; weeks younger than the {prov_days}d publication-lag window are "
        "provisional and excluded). Next-release forecasts use only trusted "
        "releases. &quot;CVEs affecting latest&quot; follows strak semantics.</p></div>"
        + '<div class="panel"><h2>Recent releases</h2>'
        + rel_table
        + '<p class="note">Gray = provisional (release younger than the publish-lag '
        "window; its CVE count is still growing).</p></div>"
    )

    # ------------------------------------------------------------ lifecycle
    era_start = date(cna_from_year, 1, 1)
    life_chart = _lifecycle_chart(curves, active_names, color_of)
    cal_chart = _lifecycle_calendar_chart(
        curves, active_names, color_of, trusted_before, era_start
    )
    jump_table = table(
        ["date", "series", "release", "CVEs fixed in release", "cumulative after"],
        _jump_rows(curves),
    )
    lifecycle = (
        '<div class="panel"><h2>Cumulative CVEs fixed, per series</h2>'
        + life_chart
        + '<p class="note">x = weeks since the series first shipped; every series '
        "starts its curve when the kernel.org CNA began (Feb 2024), which is why "
        "long-lived branches enter the chart mid-life. Shaded band: 10th-90th "
        "percentile of completed series at the same age. Hover a point for its "
        "calendar date, the release that caused it and its jump size.</p></div>"
        + '<div class="panel"><h2>The same curves, on the calendar</h2>'
        + cal_chart
        + '<p class="note">x = calendar months from the start of the CNA era, '
        "shared by every series, so a backport batch that hit several branches "
        "in the same week shows as a simultaneous jump. A curve that stops "
        "short of the right edge is a series that reached EOL; one that starts "
        "above zero had fixes backfilled to before the era. Hover any point "
        "for its date and release. Yellow = inside the publish-lag window: "
        "those releases' counts are still growing.</p></div>"
        + '<div class="panel"><h2>Largest single-release jumps (CNA era)</h2>'
        + jump_table
        + '<p class="note">Every step of a cumulative curve is a point release. '
        "The biggest steps are either a new mainline's first release - which "
        "inherits every fix merged during its development that has since been "
        "assigned a CVE - or a bulk backport batch into a stable branch. Dates "
        "are when the release shipped, not when its CVEs were announced. Gray "
        "series are completed (no longer receiving fixes).</p></div>"
    )

    # ---------------------------------------------------------------- rates
    rate_panels = []
    for s in active_names:
        sig = signals[s]
        if not sig:
            continue
        rate_panels.append(
            f'<div class="panel"><h2>{html.escape(s)} - weekly CVEs fixed</h2>'
            + _rate_chart(sig, as_of, trusted_before, s)
            + _notable_note(sig)
            + "</div>"
        )
    rates = "".join(rate_panels)

    # ------------------------------------------------------------ forecasts
    fc_panels = []
    for s in active_names:
        f = forecasts[s]
        if not f:
            continue
        fc_panels.append(
            f'<div class="panel"><h2>{html.escape(s)} - 52-week fan '
            f"({f['method']} method, now: {f['current_total']:,})</h2>"
            + _forecast_chart(curves.get(s), f, color_of.get(s, PALETTE[0]))
            + (
                f'<p class="note">Cohort: {", ".join(f["cohort"])} - each completed '
                "series is rescaled to match this series' current position; the fan "
                "is the rescaled cohort quantiles.</p>"
                if f["method"] == "cohort"
                else '<p class="note">No completed series has CNA-era history at '
                "this age yet, so this is a rate extrapolation of trusted recent "
                "weeks with quantile bands from the weekly-count distribution.</p>"
            )
            + "</div>"
        )
    forecast_html = "".join(fc_panels) or '<div class="panel"><p class="note">No active series.</p></div>'

    # ----------------------------------------------------------- publication
    burst_chart = _burst_chart(conn, as_of, cna_from_year)
    lag_chart = _lag_chart(lag)
    revisions_chart = _revisions_chart(conn, as_of)

    publication = (
        '<div class="grid2">'
        + f'<div class="panel"><h2>CVEs announced per week (last 60)</h2>{burst_chart}'
        + '<p class="note">The kernel CNA publishes in bulk batches; announcement '
        "counts are bursty by nature. All trend analysis in this dashboard keys on "
        "fix release dates instead.</p></div>"
        + f'<div class="panel"><h2>Fix to publication lag</h2>{lag_chart}'
        + f'<p class="note">n={lag["n"]:,} CVEs: median {lag["median"]}d, mean '
        f'{lag["mean"]}d, p95 {lag["p95"]}d. {lag["negatives"]} records have fixes '
        "backported into releases newer than their first publication.</p></div>"
        + "</div>"
        + f'<div class="panel"><h2>Record revisions per week</h2>{revisions_chart}'
        + '<p class="note">Existing CVE records get re-published as fixes are '
        "backported to additional branches; a rejection shows as a drop from the "
        "published count.</p></div>"
    )

    # ------------------------------------------------------------------ page
    by_year = " · ".join(
        f"{r['year']}: {r['published']:,}" for r in head["by_year"] if r["published"]
    )
    page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Linux kernel CVE tracker</title>
<style>{CSS}</style>{TAB_JS}
</head><body><div class="wrap">
<header>
  <h1>Linux kernel CVEs per release</h1>
  <div class="sub">{freshness} · source: kernel.org CNA vulns.git @ {(snap['head'] or '')[:12]} · published per id-year: {by_year}</div>
</header>
<div class="tabs">
  <button class="tabbtn active" onclick="tab('t-overview', this)">Overview</button>
  <button class="tabbtn" onclick="tab('t-lifecycle', this)">Lifecycle</button>
  <button class="tabbtn" onclick="tab('t-rates', this)">Rates</button>
  <button class="tabbtn" onclick="tab('t-forecast', this)">Forecasts</button>
  <button class="tabbtn" onclick="tab('t-publication', this)">Publication</button>
</div>
<div id="t-overview" class="tabpane active">{overview}</div>
<div id="t-lifecycle" class="tabpane">{lifecycle}</div>
<div id="t-rates" class="tabpane">{rates}</div>
<div id="t-forecast" class="tabpane">{forecast_html}</div>
<div id="t-publication" class="tabpane">{publication}</div>
<footer>
  kcvt - kernel CVE tracker. Data: git.kernel.org/pub/scm/linux/security/vulns.git
  (CVE-ToU) and kernel.org release metadata. Metrics follow the CNA's own
  dyad semantics: a CVE is &quot;fixed in&quot; the first release carrying its
  fix, and a release is &quot;affected by&quot; a CVE when the bug's introduction
  is an ancestor and no fix is (strak semantics). CNA era = CVE id-year >=
  {cna_from_year}; older GSD-backfilled ids are excluded from trends by
  default (query them with --all-years).
</footer>
</div></body></html>"""

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(page)
    return out_path


def metrics_release_total(conn, series: str, cna_from_year: int) -> int:
    row = conn.execute(
        """SELECT COUNT(DISTINCT f.cve_id) n
           FROM cve_fixes f JOIN releases r ON r.version=f.fixed_version
           JOIN cves c ON c.cve_id=f.cve_id
           WHERE r.series=? AND c.state='published' AND c.id_year>=?""",
        (series, cna_from_year),
    ).fetchone()
    return row["n"] if row else 0


def _severity_split(conn, version: str, cna_from_year: int) -> dict:
    rows = conn.execute(
        """SELECT COALESCE(c.cvss_severity,'UNSCORED') sev, COUNT(DISTINCT f.cve_id) n
           FROM cve_fixes f JOIN cves c ON c.cve_id=f.cve_id
           WHERE f.fixed_version=? AND c.state='published' AND c.id_year>=?
           GROUP BY sev""",
        (version, cna_from_year),
    ).fetchall()
    return {r["sev"]: r["n"] for r in rows}


# ------------------------------------------------------------------ charts


def _lifecycle_chart(curves, active_names, color_of) -> str:
    completed = [c for c in curves.values() if not c.active and len(c.points) > 3]
    max_age = max((c.age_weeks for c in curves.values() if c.points), default=1)

    # cohort band across completed curves
    grid = list(range(0, int(max_age) + 1))
    band_lo, band_hi = [], []
    band_xs = []
    for w in grid:
        vals = [trends._value_at(c.points, w) for c in completed]
        vals = [v for v in vals if v is not None and v >= 5]
        if len(vals) >= 2:
            vals.sort()
            band_xs.append(w)
            band_lo.append(vals[max(0, int(len(vals) * 0.1) - 1)])
            band_hi.append(vals[min(len(vals) - 1, int(len(vals) * 0.9))])

    chart = Chart(x_label="weeks since series start", y_label="CVEs fixed (cumulative)")
    chart.set_domains(
        [0, max_age],
        [0, max((c.total for c in curves.values()), default=1)],
        y_zero=True,
    )
    if band_xs:
        chart.band(band_xs, band_hi, band_lo, "#93c5fd", "completed-series range (p10-p90)")
    for c in completed:
        chart.line(c.points, "#d1d5db", width=1.0)
    for s in active_names:
        c = curves.get(s)
        if c and c.points:
            chart.line(
                c.points, color_of[s], s, width=2.2, title_texts=_point_titles(c)
            )
    return chart.render("Lifecycle curves - cumulative CVEs fixed per series")


def _point_title(d, version: str, delta: int, cum: int) -> str:
    """Hover text for one curve point: calendar date, release, jump, total."""
    return f"{d.isoformat()} · {version} · +{delta:,} → {cum:,} cumulative"


def _point_titles(curve) -> list[str]:
    """``_point_title`` for every point of the curve, in order."""
    return [
        _point_title(d, version, delta, cum)
        for (_w, cum), (d, version, delta) in zip(curve.points, curve.releases)
    ]


def _calendar_points(curve, since: date) -> tuple[list, list]:
    """The curve's points re-anchored to the shared calendar axis.

    Returns ``(points, titles)``: x values are day ordinals, hover titles in
    lockstep.  Only releases from ``since`` (the CNA era) are kept - the few
    CNA-era ids whose fixes shipped years earlier would otherwise stretch
    the axis with a decade of empty space.
    """
    pts: list[tuple[float, int]] = []
    titles: list[str] = []
    for (_w, cum), (d, version, delta) in zip(curve.points, curve.releases):
        if d >= since:
            pts.append((d.toordinal(), cum))
            titles.append(_point_title(d, version, delta, cum))
    return pts, titles


def _lifecycle_calendar_chart(
    curves, active_names, color_of, trusted_before: date, since: date
) -> str:
    """The same cumulative curves on the shared calendar axis."""
    per_series = {
        s: _calendar_points(c, since) for s, c in curves.items() if c.points
    }
    all_pts = [pt for pts, _titles in per_series.values() for pt in pts]
    if not all_pts:
        return ""
    chart = Chart(y_label="CVEs fixed (cumulative)", x_is_date=True)
    chart.set_domains(
        [x for x, _y in all_pts],
        [0, max((c.total for c in curves.values()), default=1)],
        y_zero=True,
    )
    # releases inside the publish-lag window are still gaining CVEs
    chart.vspan(trusted_before.toordinal(), "#fef9c3")
    # completed series as gray background, then active series on top
    for s in sorted(per_series):
        if curves[s].active:
            continue
        pts, titles = per_series[s]
        chart.line(pts, "#d1d5db", width=1.0, title_texts=titles)
    for s in active_names:
        if s not in per_series:
            continue
        pts, titles = per_series[s]
        chart.line(pts, color_of[s], s, width=2.2, title_texts=titles)
    return chart.render(
        "Lifecycle by calendar date - when each series' fixes landed"
    )


def _jump_rows(curves, limit: int = 12) -> list[list]:
    """The largest single-release jumps across all series, biggest first."""
    rows = []
    for c in curves.values():
        for (d, version, delta), (_w, cum) in zip(c.releases, c.points):
            if delta > 0:
                rows.append((delta, d, c.series, version, cum, c.active))
    rows.sort(key=lambda r: (-r[0], r[1], r[2]))
    return [
        [
            d.isoformat(),
            series if active else (series, "done"),
            version,
            (f"+{delta:,}", "num"),
            (f"{cum:,}", "num"),
        ]
        for delta, d, series, version, cum, active in rows[:limit]
    ]


def _rate_chart(sig, as_of: date, trusted_before: date, series: str) -> str:
    weekly = sig["weekly"]
    xs = [_weeks_before(date.fromisoformat(w), as_of) for w, _n in weekly]
    ys = [n for _w, n in weekly]
    if not xs:
        return ""
    lo = min(xs)
    chart = Chart(
        height=260,
        x_label="weeks before data as-of (0 = latest)",
        y_label="CVEs fixed / week",
    )
    chart.set_domains([lo, 0], [0, max(ys) * 1.15 if ys else 1], y_zero=True)
    first_prov = next(
        (x for x, p in zip(xs, sig["provisional"]) if p), None
    )
    if first_prov is not None:
        chart.vspan(first_prov, "#fef9c3")
    chart.bars(xs, ys, "#94a3b8", "weekly fixes", provisional=sig["provisional"])
    chart.line(
        list(zip(xs, sig["ewma"])),
        "#dc2626",
        "EWMA baseline",
        titles=True,
    )
    return chart.render()


def _notable_note(sig) -> str:
    parts = []
    if sig.get("notable_week"):
        nw = sig["notable_week"]
        parts.append(
            f"Notable week {nw['week']} ({nw['count']} fixes vs EWMA {nw['ewma']}, "
            f"{nw['z']} sigma: {nw['direction']})."
        )
    n_prov = sum(sig["provisional"])
    parts.append(f"{n_prov} provisional week(s) shaded yellow (inside the publish-lag window).")
    return f'<p class="note">{" ".join(parts)}</p>'


def _forecast_chart(curve, f, color) -> str:
    if not f:
        return ""
    hist = curve.points if curve else []
    chart = Chart(x_label="weeks since series start", y_label="CVEs fixed (cumulative)")
    all_x = [w for w, _ in hist] + f["weeks"]
    all_y = [c for _w, c in hist] + [v for v in f["fan"]["0.9"]]
    chart.set_domains(all_x or [0, 1], [0, max(all_y) if all_y else 1], y_zero=True)

    fw = f["weeks"]
    q10, q25, q50, q75, q90 = (
        f["fan"]["0.1"],
        f["fan"]["0.25"],
        f["fan"]["0.5"],
        f["fan"]["0.75"],
        f["fan"]["0.9"],
    )
    chart.band(fw, q90, q10, "#dbeafe", "p10-p90")
    chart.band(fw, q75, q25, "#93c5fd", "p25-p75")
    # connect history to the fan median
    joined = hist + list(zip(fw, q50))
    chart.line(joined, color, f["series"], titles=False, width=2.2)
    chart.line(list(zip(fw, q50)), "#1e40af", "median forecast", dash=True, titles=True)
    chart.hline(f["current_total"])
    x_now = f["age_weeks"]
    chart.parts.append(
        f'<line x1="{chart._sx(x_now):.1f}" x2="{chart._sx(x_now):.1f}" '
        f'y1="{chart.m_top}" y2="{chart.h - chart.m_bottom}" stroke="#9ca3af" '
        f'stroke-dasharray="3,3"/>'
    )
    return chart.render()


def _burst_chart(conn, as_of: date, cna_from_year: int) -> str:
    weekly = trends.weekly_published(conn, cna_from_year)[-60:]
    if not weekly:
        return ""
    xs = [_weeks_before(date.fromisoformat(w), as_of) for w, _n in weekly]
    ys = [n for _w, n in weekly]
    chart = Chart(height=240, x_label="weeks before data as-of")
    chart.set_domains([min(xs), 0], [0, max(ys)], y_zero=True)
    chart.bars(xs, ys, "#64748b", "announced")
    return chart.render()


def _lag_chart(lag) -> str:
    hist = lag["histogram"]
    if not hist:
        return ""
    xs = list(range(len(hist)))
    ys = [n for _l, n in hist]
    chart = Chart(height=240, x_label="days between fix release and CVE publication")
    chart.set_domains([-0.5, len(hist) - 0.5], [0, max(ys)], y_zero=True)
    for i, (label, _n) in enumerate(hist):
        chart.x_tick_labels[i] = label
    chart.bars(xs, ys, "#0891b2", "CVEs")
    return chart.render()


def _revisions_chart(conn, as_of: date) -> str:
    rows = conn.execute(
        """SELECT changed_at, change, COUNT(*) n FROM record_changes
           GROUP BY changed_at, change ORDER BY changed_at"""
    ).fetchall()
    weekly: dict[str, dict[str, int]] = {}
    for r in rows:
        d = datetime.fromisoformat(r["changed_at"]).date()
        wk = trends.week_start(d).isoformat()
        bucket = weekly.setdefault(wk, {})
        bucket[r["change"]] = bucket.get(r["change"], 0) + r["n"]
    items = sorted(weekly.items())[-40:]
    if not items:
        return ""
    xs = [_weeks_before(date.fromisoformat(w), as_of) for w, _ in items]
    ys = [m.get("updated", 0) for _w, m in items]
    rej = [m.get("rejected", 0) for _w, m in items]
    chart = Chart(height=240, x_label="weeks before data as-of")
    chart.set_domains([min(xs), 0], [0, max(ys)], y_zero=True)
    chart.bars(xs, ys, "#7c3aed", "record updates")
    chart.line(list(zip(xs, rej)), "#dc2626", "rejections", titles=True)
    return chart.render()
