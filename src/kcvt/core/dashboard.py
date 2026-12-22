"""The dashboards: one single-file HTML page per project.

Two combined charts overlay every active series over shared calendar
time, one color per the legend.  The first stacks up each series'
cumulative count of CVEs fixed by its point releases; the second replots
every release as its own additional fix count, so a single release that
carried an outsized fix batch stands apart from the climb.  Because every
curve rides the same calendar axis, a calendar event that lands across
the fleet - a coordinated fix batch shipping in several series' releases
on the same day - shows up as simultaneous steps (and spikes) in the
curves.  Every point on a curve is one release and hovers its date,
version and jump; the biggest single-release jumps across all series are
printed right on both charts.

A severity filter (the project's buckets, e.g. All / Critical / High /
Medium / Low / Unscored) swaps the charts to pre-rendered per-bucket
variants of the same overlay.  The variants are server-rendered SVGs
toggled by a few lines of vanilla JS, so the file stays dependency-free
and works offline.

Everything is recomputed from the database at render time, keyed on
release dates and source publication dates, so a stale dashboard never
misleads: the header states what the data is "as of" and how old that is.
All project-specific wording (title, era note, severity note, footer,
severity buckets, version ordering) comes from the project adapter.
"""

from __future__ import annotations

import html
import os
from dataclasses import dataclass
from datetime import date, datetime, timedelta

from . import db, trends
from .svgchart import Chart, PALETTE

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
.note { font-size:12px; color:var(--muted); margin-top:8px; line-height:1.5; }
footer { color: var(--muted); font-size:12px; margin-top:26px; line-height:1.6; }
"""

CHART_NOTE = (
    "Each curve is one active series, colored per the legend; each point "
    "is a point release - hover any for its date, version and jump.  "
    "The upper chart runs each series' cumulative total; the lower one "
    "shows the same releases as their own additional fix counts.  "
    "Several curves stepping on the same date mark one calendar event "
    "hitting every affected series at once.  Printed labels mark the "
    "biggest single-release jumps across all series.  Yellow shading = "
    "the last {prov_days}d publish-lag window, where counts are still "
    "growing.  "
)


def _d(value: str) -> date:
    return datetime.fromisoformat(value).date()


def _headline(conn, from_year: int = 0) -> dict:
    """Headline counts for the dashboard note (in-era, published only)."""
    era = " AND c.id_year >= ?"
    params = [from_year]
    out: dict = {}
    out["published_total"] = conn.execute(
        f"SELECT COUNT(*) FROM cves c WHERE c.state='published'{era}", params
    ).fetchone()[0]
    out["scored_total"] = conn.execute(
        f"SELECT COUNT(*) FROM cves c"
        f" WHERE c.cvss_score IS NOT NULL AND c.state='published'{era}",
        params,
    ).fetchone()[0]
    out["by_severity"] = [
        dict(r)
        for r in conn.execute(
            f"""SELECT COALESCE(cvss_severity, 'UNSCORED') AS severity, COUNT(*) AS n
                FROM cves c WHERE c.state='published'{era}
                GROUP BY COALESCE(cvss_severity, 'UNSCORED')
                ORDER BY n DESC""",
            params,
        )
    ]
    return out


def render_dashboard(project, project_dir: str, out_path: str = "", open_after: bool = False) -> str:
    conn = db.connect(project_dir)
    try:
        if not out_path:
            out_path = os.path.join(project_dir, "dashboard.html")
        return _render(conn, project, out_path, open_after)
    finally:
        conn.close()


def _render(conn, project, out_path, open_after) -> str:
    snap = db.last_snapshot(conn)
    as_of = _d(snap["taken_at"]) if snap else date.today()
    age_days = (date.today() - as_of).days
    severities = project.severities

    lag = trends.lag_distribution(conn, project.era_from_year)
    prov_days = lag["p95"]
    trusted_before = as_of - timedelta(days=prov_days)
    era_start = project.era_start

    series, skipped = _series_entries(
        project,
        project.active_series(conn),
        trends.severity_curves(conn, project),
        era_start,
    )
    notable = _notable_events(series)
    head = _headline(conn, project.era_from_year)

    freshness = (
        f'<span class="badge {"ok" if age_days <= 3 else "stale"}">'
        f"data as of {as_of.isoformat()}"
        + (f" ({age_days}d old - run kcvt update)" if age_days > 3 else "")
        + "</span>"
    )
    source = (
        f" · source: {html.escape(project.source_label)} @ {(snap['head'] or '')[:12]}"
        if snap and snap["head"]
        else ""
    )

    panels = _chart_panels(project, series, notable, skipped, trusted_before, as_of)

    note = CHART_NOTE.format(prov_days=prov_days) + project.severity_note(head)

    page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>{html.escape(project.page_title)}</title>
<style>{CSS}</style>{SEV_JS}
</head><body><div class="wrap">
<header>
  <h1>{html.escape(project.heading)}</h1>
  <div class="sub">{freshness}{source}</div>
</header>
<div class="sevbar">
  <span class="sevlabel">severity:</span>
  {_severity_buttons(severities)}
</div>
{panels}
<p class="note">{html.escape(note)}</p>
<footer>
  {project.footer}
</footer>
</div></body></html>"""

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(page)
    return out_path


# ------------------------------------------------------------------ controls


def _sev_label(sev: str) -> str:
    return "All" if sev == "ALL" else sev.capitalize()


def _severity_buttons(severities: list[str]) -> str:
    """The global single-select severity control, All active by default."""
    return "".join(
        f'<button class="sevbtn{" active" if i == 0 else ""}" '
        f"onclick=\"sev('sev-{sev}', this)\">{_sev_label(sev)}</button>"
        for i, sev in enumerate(severities)
    )


# -------------------------------------------------------------- series fold


@dataclass
class _SeriesCurves:
    """One active series pre-folded for the combined charts.

    ``visible`` is the series' era-visible release events (pre-era backfill
    stays off the axis while its deltas still count); ``variants`` maps each
    severity bucket to the ``(points, titles)`` pair from
    ``_variant_points``, so every severity variant of the chart hovers the
    same releases with per-bucket numbers.  ``per_release`` carries the
    matching pairs from ``_delta_points`` - the same releases, each plotted
    at its own additional fix count instead of the running total.
    """

    name: str
    color: str
    visible: list
    variants: dict
    per_release: dict


def _series_entries(project, active, curves, era_start: date):
    """Fold the active series into chart entries, highest series first.

    Series without in-era fixes - or with none left once pre-era backfill
    is kept off the axis - stay off the charts and come back as note
    fragments, so the panels can say why below them instead of drawing
    empty axes.  Colors run the palette in version-aware order (6.18 above
    6.12 above 6.6; a plain string sort would put "6.6" above "6.18").
    """
    severities = project.severities
    entries, skipped = [], []
    for i, name in enumerate(sorted(active, key=project.version_key, reverse=True)):
        curve = curves.get(name)
        if curve is None or curve.total == 0:
            skipped.append(
                f"{html.escape(name)} — no {project.era_adjective}CVE fixes "
                f"recorded yet (latest release "
                f"{html.escape(active[name]['latest'])})"
            )
            continue
        # pre-era backfill noise stays off the axis (its deltas still count)
        visible = [e for e in curve.events if e[0] >= era_start]
        if not visible:
            skipped.append(
                f"{html.escape(name)} — all of its "
                f"{project.era_adjective}fixes predate "
                f"{era_start.isoformat()}"
            )
            continue
        entries.append(
            _SeriesCurves(
                name=name,
                color=PALETTE[i % len(PALETTE)],
                visible=visible,
                variants={
                    sev: _variant_points(curve, sev, visible, era_start)
                    for sev in severities
                },
                per_release={
                    sev: _delta_points(sev, visible) for sev in severities
                },
            )
        )
    return entries, skipped


# ------------------------------------------------------------------ charts


def _chart_panels(project, series, notable, skipped, trusted_before: date, as_of: date) -> str:
    """The dashboard's two chart panels: cumulative trend, per-release deltas.

    Both charts overlay the same series on the same calendar axis with the
    same colors and printed labels; each panel holds one sevview per
    severity variant, and the global severity bar toggles the pair
    together, so the filter always applies to both charts as one view.
    """
    severities = project.severities
    if not series:
        return (
            '<div class="panel"><p class="note">No '
            f"{project.era_adjective}CVE fixes recorded "
            "for any active series yet.</p></div>"
        )
    skipped_note = (
        f'<p class="note">Not shown: {"; ".join(skipped)}.</p>' if skipped else ""
    )
    subject = getattr(project, "chart_subject", "All active series")
    cumulative = _sev_views(
        _combined_chart, series, notable, trusted_before, as_of, severities, subject
    )
    per_release = _sev_views(
        _per_release_chart, series, notable, trusted_before, as_of, severities, subject
    )
    return (
        f'<div class="panel">{cumulative}</div>'
        f'<div class="panel">{per_release}{skipped_note}</div>'
    )


def _sev_views(build, series, notable, trusted_before: date, as_of: date, severities, subject: str) -> str:
    """One sevview div per severity variant of one chart builder."""
    return "".join(
        f'<div class="sevview sev-{sev}{" show" if sev == "ALL" else ""}">'
        + build(sev, series, notable, trusted_before, as_of, subject)
        + "</div>"
        for sev in severities
    )


def _combined_chart(sev, series, notable, trusted_before: date, as_of: date, subject: str = "All active series") -> str:
    """One severity variant of the all-series overlay, as SVG."""
    all_points = [p for s in series for p in s.variants[sev][0]]
    chart = Chart(x_is_date=True, y_label="CVEs fixed (cumulative)")
    x_lo = min(p[0] for p in all_points)
    x_hi = max(as_of.toordinal(), max(p[0] for p in all_points))
    if x_hi <= x_lo:
        x_hi = x_lo + 1
    chart.set_domains([x_lo, x_hi], [0, max(p[1] for p in all_points)], y_zero=True)
    # releases inside the publish-lag window are still gaining CVEs
    chart.vspan(trusted_before.toordinal(), "#fef9c3")
    for s in series:
        points, titles = s.variants[sev]
        chart.line(points, s.color, label=s.name, width=2.2, title_texts=titles)
    for k, (si, ei) in enumerate(notable):
        s = series[si]
        x, y = s.variants[sev][0][ei]
        chart.label_point(x, y, s.visible[ei][1], s.color, above=(k % 2 == 0))
    return chart.render(
        f"{subject} — CVEs fixed (cumulative) · {_sev_label(sev)}"
    )


def _per_release_chart(sev, series, notable, trusted_before: date, as_of: date, subject: str = "All active series") -> str:
    """One severity variant of the per-release overlay, as SVG.

    The cumulative chart's mirror - same axis, colors, hovers and printed
    labels - except every release plots its own additional fix count, so a
    release that carried an outsized fix batch stands apart from the
    steady climb of the trend above it.
    """
    all_points = [p for s in series for p in s.per_release[sev][0]]
    chart = Chart(x_is_date=True, y_label="CVEs fixed per release")
    x_lo = min(p[0] for p in all_points)
    x_hi = max(as_of.toordinal(), max(p[0] for p in all_points))
    if x_hi <= x_lo:
        x_hi = x_lo + 1
    chart.set_domains([x_lo, x_hi], [0, max(p[1] for p in all_points)], y_zero=True)
    # releases inside the publish-lag window are still gaining CVEs
    chart.vspan(trusted_before.toordinal(), "#fef9c3")
    for s in series:
        points, titles = s.per_release[sev]
        chart.line(points, s.color, label=s.name, width=2.2, title_texts=titles)
    for k, (si, ei) in enumerate(notable):
        s = series[si]
        x, y = s.per_release[sev][0][ei]
        chart.label_point(x, y, s.visible[ei][1], s.color, above=(k % 2 == 0))
    return chart.render(
        f"{subject} — CVEs fixed per release · {_sev_label(sev)}"
    )


def _notable_events(series, limit: int = 6, min_gap_frac: float = 0.06) -> list:
    """Which release events across all series get printed labels.

    With every series sharing one calendar axis, one label should mark one
    calendar event: the ``limit`` biggest single-release jumps anywhere in
    the fleet, kept at least ``min_gap_frac`` of the x span apart, so
    coordinated releases hitting several series on the same day share one
    label (the biggest of their jumps) instead of piling one label per
    series onto the same spot.  Jumps are ranked on the all-severity curve
    and the chosen events are labeled on both charts, in every severity
    variant - a label may sit on a flat step in a filtered view, where its
    hover still explains it.  Returns ``(series index, event index)`` pairs
    in calendar order.
    """
    entries = []
    xs = []
    for si, s in enumerate(series):
        points = s.variants["ALL"][0]
        xs.extend(x for x, _y in points)
        for ei, (_day, _version, deltas) in enumerate(s.visible):
            delta = sum(deltas.values())
            if delta:
                entries.append((points[ei][0], delta, si, ei))
    if not entries:
        return []
    min_gap = ((max(xs) - min(xs)) or 1) * min_gap_frac
    chosen = []
    for x, delta, si, ei in sorted(entries, key=lambda e: -e[1]):
        if len(chosen) >= limit:
            break
        if all(abs(x - c[0]) >= min_gap for c in chosen):
            chosen.append((x, delta, si, ei))
    return [(si, ei) for _x, _delta, si, ei in sorted(chosen)]


# ------------------------------------------------------------------- points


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


def _delta_points(sev: str, visible):
    """(points, titles) for one severity bucket: per-release deltas only.

    The cumulative chart's running total is dropped: every release plots
    its own fix count, so no pre-era backfill is needed here - those
    events are off the axis in both charts.  Titles hover the calendar
    date, release and its jump.
    """
    points, titles = [], []
    for d, version, deltas in visible:
        delta = _sev_delta(sev, deltas)
        points.append((d.toordinal(), delta))
        titles.append(_point_title(d, version, delta))
    return points, titles


def _sev_delta(sev: str, deltas: dict) -> int:
    return sum(deltas.values()) if sev == "ALL" else deltas.get(sev, 0)


def _point_title(d, version: str, delta: int, cum: int | None = None) -> str:
    """Hover text for one curve point: calendar date, release and jump -
    plus the running total on cumulative charts."""
    tail = f" → {cum:,} cumulative" if cum is not None else ""
    return f"{d.isoformat()} · {version} · +{delta:,}{tail}"
