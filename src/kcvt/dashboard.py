"""The dashboard: a single self-contained HTML file with inline SVG charts.

One panel per active kernel series: the cumulative count of CVEs fixed by
that series' point releases over calendar time.  Every point on a curve is
one release and hovers its date, version and jump; the notable releases
(the biggest single-release jumps, plus the latest) are printed right on the
chart.

A severity filter - All / Critical / High / Medium / Low / UNSCORED - switches
every panel to a pre-rendered per-bucket variant of the same curve.  The
variants are server-rendered SVGs toggled by a few lines of vanilla JS, so
the file stays dependency-free and works offline.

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
from .svgchart import Chart, PALETTE
from .versions import KernelVersion

SEVERITIES = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNSCORED"]

SEV_JS = """
<script>
function sev(cls, btn) {
  document.querySelectorAll('.sevbtn').forEach(function(b){b.classList.remove('active')});
  btn.classList.add('active');
  document.querySelectorAll('.sevview').forEach(function(v){v.classList.remove('show')});
  document.querySelectorAll('.sevview.' + cls).forEach(function(v){v.classList.add('show')});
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
.sevbar { display:flex; gap:6px; margin:6px 0 6px; flex-wrap:wrap; align-items:center; }
.sevbar .sevlabel { font-size:13px; color:var(--muted); margin-right:4px; }
.sevbtn { border:1px solid var(--line); background:var(--card); padding:7px 14px; border-radius:8px;
          font-size:13px; cursor:pointer; color:var(--muted); }
.sevbtn.active { background:#111827; color:#fff; border-color:#111827; }
.sevview { display:none; }
.sevview.show { display:block; }
.panel { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:14px 16px; margin:12px 0; }
.panel h2 { font-size:15px; margin:2px 0 10px; }
.note { font-size:12px; color:var(--muted); margin-top:8px; line-height:1.5; }
footer { color:var(--muted); font-size:12px; margin-top:26px; line-height:1.6; }
"""


def _d(value: str) -> date:
    return datetime.fromisoformat(value).date()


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


def _render(conn, data_dir, out_path, cna_from_year, open_after) -> str:
    snap = db.last_snapshot(conn)
    as_of = _d(snap["taken_at"]) if snap else date.today()
    age_days = (date.today() - as_of).days

    lag = trends.lag_distribution(conn, cna_from_year)
    prov_days = lag["p95"]
    trusted_before = as_of - timedelta(days=prov_days)
    era_start = date(cna_from_year, 1, 1)

    active = active_series(conn)
    # Version-aware ordering, highest series first: 6.18 above 6.12 above
    # 6.6 (a plain string sort would put "6.6" above "6.18").
    active_names = sorted(active.keys(), key=KernelVersion.parse, reverse=True)
    curves = trends.severity_curves(conn, cna_from_year)
    head = metrics.headline(conn, cna_from_year)
    color_of = {s: PALETTE[i % len(PALETTE)] for i, s in enumerate(active_names)}

    freshness = (
        f'<span class="badge {"ok" if age_days <= 3 else "stale"}">'
        f"data as of {as_of.isoformat()}"
        + (f" ({age_days}d old - run kcvt update)" if age_days > 3 else "")
        + "</span>"
    )
    source = (
        f" · source: kernel.org CNA vulns.git @ {(snap['head'] or '')[:12]}"
        if snap and snap["head"]
        else ""
    )

    panels = "".join(
        _series_panel(
            s, curves.get(s), active[s], color_of[s], trusted_before, as_of, era_start
        )
        for s in active_names
    )

    unscored = next(
        (r["n"] for r in head["by_severity"] if r["severity"] == "UNSCORED"), 0
    )
    note = (
        "Each point is a point release; hover any for its date, version and "
        "jump. Printed labels mark the biggest single-release jumps and the "
        f"latest release. Yellow shading = the last {prov_days}d publish-lag "
        "window, where counts are still growing. Severity buckets are CVSS "
        "base severity; UNSCORED = published without a CVSS score "
        f"({unscored:,} of {head['published_total']:,} CNA-era CVEs; "
        f"{head['scored_total']:,} scored)."
    )

    page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Linux kernel CVE tracker</title>
<style>{CSS}</style>{SEV_JS}
</head><body><div class="wrap">
<header>
  <h1>Linux kernel CVEs per release</h1>
  <div class="sub">{freshness}{source}</div>
</header>
<div class="sevbar">
  <span class="sevlabel">severity:</span>
  {_severity_buttons()}
</div>
{panels}
<p class="note">{html.escape(note)}</p>
<footer>
  kcvt - kernel CVE tracker. Data: git.kernel.org/pub/scm/linux/security/vulns.git
  (CVE-ToU) and kernel.org release metadata. Metrics follow the CNA's own
  dyad semantics: a CVE is &quot;fixed in&quot; the release carrying its
  fix. CNA era = CVE id-year >= {cna_from_year}; older GSD-backfilled ids
  are excluded by default (query them with --all-years).
</footer>
</div></body></html>"""

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(page)
    return out_path


# ------------------------------------------------------------------ controls


def _sev_label(sev: str) -> str:
    return "All" if sev == "ALL" else sev.capitalize()


def _severity_buttons() -> str:
    """The global single-select severity control, All active by default."""
    return "".join(
        f'<button class="sevbtn{" active" if i == 0 else ""}" '
        f"onclick=\"sev('sev-{sev}', this)\">{_sev_label(sev)}</button>"
        for i, sev in enumerate(SEVERITIES)
    )


# -------------------------------------------------------------- series panel


def _series_panel(
    series, curve, info, color, trusted_before: date, as_of: date, era_start: date
) -> str:
    """One series' panel: all six severity variants, All shown by default."""
    if curve is None or curve.total == 0:
        return (
            f'<div class="panel"><h2>{html.escape(series)}</h2>'
            "<p class=\"note\">No CNA-era CVE fixes recorded for this series "
            f"yet (latest release {html.escape(info['latest'])}).</p></div>"
        )
    # pre-era backfill noise stays off the axis (its deltas still count)
    visible = [e for e in curve.events if e[0] >= era_start]
    if not visible:
        return (
            f'<div class="panel"><h2>{html.escape(series)}</h2>'
            "<p class=\"note\">All of this series' CNA-era fixes predate "
            f"{era_start.isoformat()}.</p></div>"
        )
    xs = [d.toordinal() for d, _v, _deltas in visible]
    totals = [sum(deltas.values()) for _d, _v, deltas in visible]
    notable = _notable_indices(xs, totals)
    views = "".join(
        f'<div class="sevview sev-{sev}{" show" if sev == "ALL" else ""}">'
        + _series_chart(
            series, curve, sev, visible, notable, color,
            trusted_before, as_of, era_start,
        )
        + "</div>"
        for sev in SEVERITIES
    )
    return (
        f'<div class="panel"><h2>{html.escape(series)} · latest '
        f"{html.escape(info['latest'])}</h2>{views}</div>"
    )


def _series_chart(
    series, curve, sev, visible, notable, color,
    trusted_before: date, as_of: date, era_start: date,
) -> str:
    """One severity variant of one series' cumulative curve, as SVG."""
    points, titles = _variant_points(curve, sev, visible, era_start)
    chart = Chart(x_is_date=True, y_label="CVEs fixed (cumulative)")
    x_lo = points[0][0]
    x_hi = max(as_of.toordinal(), points[-1][0])
    if x_hi <= x_lo:
        x_hi = x_lo + 1
    chart.set_domains([x_lo, x_hi], [0, max(y for _x, y in points)], y_zero=True)
    # releases inside the publish-lag window are still gaining CVEs
    chart.vspan(trusted_before.toordinal(), "#fef9c3")
    chart.line(points, color, width=2.2, title_texts=titles)
    for k, i in enumerate(notable):
        x, y = points[i]
        chart.label_point(x, y, visible[i][1], color, above=(k % 2 == 0))
    return chart.render(f"{series} — CVEs fixed (cumulative) · {_sev_label(sev)}")


def _variant_points(curve, sev: str, visible, era_start: date):
    """(points, titles) for one severity bucket over the visible events.

    Cumulative totals include deltas of events dropped off the left edge
    (pre-era backfills), so a series entering the chart mid-count starts at
    its true running total.  Points are day ordinals on the calendar axis;
    titles hover date, release, per-bucket delta and cumulative.
    """
    running = sum(
        _sev_delta(sev, deltas)
        for d, _v, deltas in curve.events
        if d < era_start
    )
    points, titles = [], []
    for d, version, deltas in visible:
        delta = _sev_delta(sev, deltas)
        running += delta
        points.append((d.toordinal(), running))
        titles.append(_point_title(d, version, delta, running))
    return points, titles


def _sev_delta(sev: str, deltas: dict) -> int:
    return sum(deltas.values()) if sev == "ALL" else deltas.get(sev, 0)


def _point_title(d, version: str, delta: int, cum: int) -> str:
    """Hover text for one curve point: calendar date, release, jump, total."""
    return f"{d.isoformat()} · {version} · +{delta:,} → {cum:,} cumulative"


def _notable_indices(xs, totals, limit: int = 3) -> list[int]:
    """Which visible events get printed labels.

    The ``limit`` biggest single-release jumps that are spread at least 6 %
    of the x span apart (so labels never pile up), plus always the latest
    release.  Indices are into the visible event list, shared by every
    severity variant - a labeled point may sit on a flat step in a filtered
    view, where its hover still explains it.
    """
    n = len(xs)
    if n == 0:
        return []
    last = n - 1
    min_gap = ((xs[-1] - xs[0]) or 1) * 0.06
    chosen = [last]
    for i in sorted(range(n), key=lambda i: -totals[i]):
        if len(chosen) > limit or totals[i] == 0:
            break
        if i == last:
            continue
        if all(abs(xs[i] - xs[j]) >= min_gap for j in chosen):
            chosen.append(i)
    return sorted(chosen)
