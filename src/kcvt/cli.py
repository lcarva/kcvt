"""kcvt command-line interface.

Runs on the standard library alone (``python3 -m kcvt`` or ``./kcvt``).
The default data dir is ``./data`` relative to the working directory; override
with ``--data-dir`` or ``KCVT_DATA``.

Commands:

  init            clone vulns.git and backfill everything (first run)
  update          on-demand refresh: fetch, ingest what changed, snapshot,
                  re-render the dashboard (this is the only refresh trigger;
                  no scheduler ships with the tool)
  status          freshness, last run's deltas, data-as-of
  summary         headline counts per year / severity / series
  fixed-in VER    CVEs whose fix shipped in release VER (strak --fixed VER)
  affects VER     CVEs version VER is vulnerable to (strak vVER)
  introduced-in VER   CVEs whose bug first appeared in VER
  list            recently published CVEs
  trends          acceleration / deceleration signals and forecasts, as text
  forecast SERIES detailed forecast for one series
  dashboard       render the HTML dashboard only
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from datetime import date, datetime

from . import db, metrics, trends
from .releases import active_series
from .versions import KernelVersion

DEFAULT_CNA_YEAR = 2024


def data_dir_from(args) -> str:
    env = os.environ.get("KCVT_DATA")
    if env:
        return env
    return args.data_dir


def _open_db(args) -> sqlite3.Connection:
    d = data_dir_from(args)
    path = db.db_path(d)
    if not os.path.exists(path):
        print(
            f"no database at {path} - run 'kcvt init' (or 'kcvt update') first",
            file=sys.stderr,
        )
        raise SystemExit(2)
    return db.connect(d)


def _era(args) -> tuple[int, bool]:
    return DEFAULT_CNA_YEAR, args.all_years


def _fmt_table(headers: list[str], rows: list[list]) -> str:
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(str(cell)))
    out = ["  ".join(h.ljust(widths[i]) for i, h in enumerate(headers)).rstrip()]
    out.append("  ".join("-" * w for w in widths))
    for row in rows:
        out.append("  ".join(str(c).ljust(widths[i]) for i, c in enumerate(row)).rstrip())
    return "\n".join(out)


def _as_of(conn) -> date:
    snap = db.last_snapshot(conn)
    return datetime.fromisoformat(snap["taken_at"]).date() if snap else date.today()


def _provisional_days(conn, cna_from_year: int) -> int:
    return trends.lag_distribution(conn, cna_from_year)["p95"]


# ------------------------------------------------------------------ commands


def cmd_init(args) -> int:
    d = data_dir_from(args)
    from .update import run_update

    print("cloning vulns.git (full history) and backfilling ...")
    result = run_update(d, render=not args.no_render, verbose=True)
    _print_update(result, d)
    return 0


def cmd_update(args) -> int:
    d = data_dir_from(args)
    from .update import run_update

    result = run_update(d, render=not args.no_render)
    _print_update(result, d)
    return 0


def _print_update(result: dict, data_dir: str) -> None:
    if result.get("up_to_date"):
        print("already at the latest vulns.git commit - nothing new upstream.")
    else:
        print(
            f"processed {result['walk']['commits']} commits "
            f"({result['walk']['events']} file events): "
            f"{result['new_cves']} new CVEs, {result['updated_cves']} updated, "
            f"{result['rejected_cves']} rejected"
        )
    cal = result.get("calendar", {})
    if cal.get("listings_fetched"):
        print(f"release calendar: refreshed majors {cal['listings_fetched']}")
    print(f"snapshot #{result['snapshot_id']} taken; head {result['head'][:12]}")
    if result.get("dashboard"):
        print(f"dashboard: {result['dashboard']}")


def cmd_status(args) -> int:
    conn = _open_db(args)
    snap = db.last_snapshot(conn)
    if snap is None:
        print("no snapshots yet - run 'kcvt update' first")
        return 2
    as_of = datetime.fromisoformat(snap["taken_at"])
    age = (datetime.now(as_of.tzinfo) - as_of).days
    payload = json.loads(snap["payload"])

    prev = conn.execute(
        "SELECT * FROM snapshots WHERE id < ? ORDER BY id DESC LIMIT 1", (snap["id"],)
    ).fetchone()

    print(f"data as of:   {as_of.isoformat()}  ({age} day(s) ago)")
    print(f"vulns HEAD:   {snap['head'][:12] if snap['head'] else '?'}")
    print(f"last run:     +{snap['new_cves']} new, {snap['updated_cves']} updated, {snap['rejected_cves']} rejected")
    if prev:
        ppayload = json.loads(prev["payload"])
        d = payload["cna_published"] - ppayload["cna_published"]
        print(
            f"vs previous snapshot (#{prev['id']}): {d:+d} published CVEs, "
            f"{payload['cna_rejected'] - ppayload['cna_rejected']:+d} rejected"
        )
    print(f"CNA-era published: {payload['cna_published']:,} "
          f"(scored: {payload['cna_scored']:,}, rejected: {payload['cna_rejected']})")
    cna_year, all_years = _era(args)
    lag = trends.lag_distribution(conn, cna_year)
    print(f"publish lag:  median {lag['median']}d, p95 {lag['p95']}d "
          f"(provisional window: last {lag['p95']} days of fix data)")
    if age > 7:
        print("note: data is more than a week old - run 'kcvt update' to refresh.")
    return 0


def cmd_summary(args) -> int:
    conn = _open_db(args)
    cna_year, all_years = _era(args)
    head = metrics.headline(conn, cna_year, all_years)

    print(f"published CVEs (state=published): {head['published_total']:,}")
    print(f"  with CVSS scores: {head['scored_total']:,}   rejected: {head['rejected_total']:,}")
    print()
    print(_fmt_table(["year", "published", "rejected"],
                     [[r["year"], f"{r['published']:,}", f"{r['rejected']:,}"] for r in head["by_year"]]))
    print()
    print(_fmt_table(["severity", "CVEs"],
                     [[r["severity"], f"{r['n']:,}"] for r in head["by_severity"]]))
    print()

    as_of = _as_of(conn)
    active = active_series(conn)
    parsed = metrics.load_parsed_ranges(conn, cna_year, all_years)
    rows = []
    for s in sorted(active.keys(), key=KernelVersion.parse, reverse=True):
        latest = active[s]["latest"]
        aff = len(metrics.affecting_parsed(latest, parsed))
        rows.append([s, active[s]["moniker"], latest, aff])
    print(_fmt_table(["active series", "moniker", "latest release", "CVEs affecting latest"], rows))
    print(f"\n(data as of {as_of.isoformat()})")
    return 0


def _query_command(title, fetch_rows) -> int:
    def run(args) -> int:
        conn = _open_db(args)
        cna_year, all_years = _era(args)
        rows = fetch_rows(conn, args.version, cna_year, all_years)
        sev = metrics.severity_breakdown(rows)
        if args.json:
            print(json.dumps({"count": len(rows), "severity": sev, "cves": rows}, default=str))
            return 0
        print(f"{title} {args.version}: {len(rows)} CVEs "
              + "  ".join(f"{k}={v}" for k, v in sev.items()))
        shown = rows[: args.limit] if args.limit else rows
        tbl = _fmt_table(
            ["CVE", "severity", "published", "title"],
            [
                [
                    r["cve_id"],
                    r["cvss_severity"] or "-",
                    (r["published_at"] or "")[:10],
                    (r["title"] or "")[:70],
                ]
                for r in shown
            ],
        )
        print(tbl)
        if args.limit and len(rows) > args.limit:
            print(f"... and {len(rows) - args.limit} more (use --limit)")
        return 0

    return run


def cmd_list(args) -> int:
    conn = _open_db(args)
    cna_year, all_years = _era(args)
    era = "" if all_years else f" AND id_year >= {cna_year}"
    q = f"""SELECT cve_id, cvss_severity, published_at, title FROM cves
            WHERE state='published'{era}"""
    params: list = []
    if args.series:
        q = f"""SELECT c.cve_id, c.cvss_severity, c.published_at, c.title FROM cves c
                JOIN cve_fixes f ON f.cve_id=c.cve_id
                JOIN releases r ON r.version=f.fixed_version
                WHERE c.state='published' AND r.series=?{era}
                GROUP BY c.cve_id"""
        params = [args.series]
    q += " ORDER BY published_at DESC"
    if args.limit:
        q += f" LIMIT {int(args.limit)}"
    rows = [dict(r) for r in conn.execute(q, params)]
    if args.json:
        print(json.dumps(rows, default=str))
        return 0
    print(_fmt_table(
        ["CVE", "severity", "published", "title"],
        [[r["cve_id"], r["cvss_severity"] or "-", (r["published_at"] or "")[:10],
          (r["title"] or "")[:70]] for r in rows],
    ))
    return 0


def cmd_trends(args) -> int:
    conn = _open_db(args)
    cna_year, all_years = _era(args)
    as_of = _as_of(conn)
    prov_days = _provisional_days(conn, cna_year)

    lag = trends.lag_distribution(conn, cna_year)
    print(f"publish-lag model: median {lag['median']}d, p90 {lag['p90']}d, "
          f"p95 {lag['p95']}d (n={lag['n']:,}); provisional window {prov_days}d")
    print()

    active = active_series(conn)
    curves = trends.lifecycle_curves(conn, cna_year)
    rows = []
    for s in sorted(active.keys(), key=KernelVersion.parse, reverse=True):
        sig = trends.heat_cool_signals(conn, s, as_of, prov_days, cna_year)
        f = trends.forecast_cumulative(curves, s, conn, as_of, prov_days, cna_from_year=cna_year)
        nr = trends.forecast_next_release(conn, s, as_of, prov_days, cna_year)
        t = (sig or {}).get("trend")
        direction = t["direction"] if t else "steady"
        change = f"{t['change_pct']:+.0f}%" if t else "-"
        nxt = f"{nr['median']:.0f} [{nr['p25']:.0f}-{nr['p75']:.0f}]" if nr else "n/a"
        if f and f["fan"]["0.5"]:
            horizon = f["weeks"][-1]
            cum = f"{f['fan']['0.5'][-1]:,.0f} @+{round(horizon - f['age_weeks'])}wk ({f['method']})"
        else:
            cum = "n/a"
        rows.append([s, active[s]["latest"], direction, change, nxt, cum])

    print(_fmt_table(
        ["series", "latest", "trend", "4wk vs 8wk", "next release", "cumulative forecast"],
        rows,
    ))
    print()
    print(f"trend = mean weekly fixes, last 4 trusted weeks vs prior 8; weeks inside "
          f"the {prov_days}d publish-lag window are provisional and excluded")
    print(f"data as of {as_of.isoformat()}")
    return 0


def cmd_forecast(args) -> int:
    conn = _open_db(args)
    cna_year, all_years = _era(args)
    as_of = _as_of(conn)
    prov_days = _provisional_days(conn, cna_year)
    curves = trends.lifecycle_curves(conn, cna_year)

    s = args.series
    curve = curves.get(s)
    if curve is None:
        print(f"unknown or CVE-less series {s!r}", file=sys.stderr)
        return 2

    f = trends.forecast_cumulative(curves, s, conn, as_of, prov_days, cna_from_year=cna_year)
    nr = trends.forecast_next_release(conn, s, as_of, prov_days, cna_year)

    print(f"series {s}: now at {curve.total:,} CVEs fixed, age {curve.age_weeks:.1f} weeks")
    if nr:
        print(f"next point release: median {nr['median']:.0f} fixes "
              f"[p25-p75: {nr['p25']:.0f}-{nr['p75']:.0f}] "
              f"(from {nr['window_releases']} trusted releases)")
    else:
        print("next point release: no trusted history yet (provisional window)")
    if not f:
        print("cumulative forecast: not enough data")
        return 0
    print(f"cumulative forecast ({f['method']} method"
          + (f", cohort: {', '.join(f['cohort'])}" if f["cohort"] else "") + "):")
    fan = f["fan"]
    rows = []
    for t in (1, 4, 13, 26, 52):
        # nearest forecast grid point at ~t weeks ahead
        idx = min(
            range(len(f["weeks"])),
            key=lambda i: abs(f["weeks"][i] - (f["age_weeks"] + t)),
        )
        if idx >= len(fan["0.5"]):
            continue
        if abs(f["weeks"][idx] - (f["age_weeks"] + t)) > 1.5:
            continue  # horizon beyond available data
        rows.append([
            f"+{round(f['weeks'][idx] - f['age_weeks'])}wk",
            f"{fan['0.1'][idx]:,.0f}",
            f"{fan['0.25'][idx]:,.0f}",
            f"{fan['0.5'][idx]:,.0f}",
            f"{fan['0.75'][idx]:,.0f}",
            f"{fan['0.9'][idx]:,.0f}",
        ])
    print(_fmt_table(["horizon", "p10", "p25", "median", "p75", "p90"], rows))
    print(f"\ndata as of {as_of.isoformat()}; provisional window {prov_days}d")
    return 0


def cmd_dashboard(args) -> int:
    conn = _open_db(args)
    conn.close()
    d = data_dir_from(args)
    cna_year, all_years = _era(args)
    from .dashboard import render_dashboard

    out = args.out or os.path.join(d, "dashboard.html")
    render_dashboard(d, out_path=out, cna_from_year=cna_year)
    print(f"dashboard written to {out}")
    if args.open:
        import webbrowser

        webbrowser.open(f"file://{os.path.abspath(out)}")
    return 0


# ----------------------------------------------------------------- argparse


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kcvt",
        description="Linux kernel CVE tracker (kernel.org CNA vulns.git)",
    )
    parser.add_argument(
        "--data-dir",
        default="data",
        help="data directory holding kcvt.db and the vulns/ clone (default: ./data; env KCVT_DATA)",
    )
    parser.add_argument(
        "--all-years",
        action="store_true",
        help="include GSD-backfilled 2019-2023 CVE ids (default: CNA era 2024+)",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init", help="clone vulns.git and backfill (first run)")
    p.add_argument("--no-render", action="store_true", help="skip dashboard render")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("update", help="on-demand data refresh")
    p.add_argument("--no-render", action="store_true", help="skip dashboard render")
    p.set_defaults(func=cmd_update)

    sub.add_parser("status", help="freshness and last-run deltas").set_defaults(func=cmd_status)
    sub.add_parser("summary", help="headline counts").set_defaults(func=cmd_summary)

    for name, help_, fetch in [
        ("fixed-in", "CVEs fixed in a release", metrics.fixed_in),
        ("introduced-in", "CVEs introduced in a release", metrics.introduced_in),
    ]:
        p = sub.add_parser(name, help=help_)
        p.add_argument("version", help="kernel version, e.g. 6.12.123")
        p.add_argument("--limit", type=int, default=20, help="rows to show (0=all)")
        p.add_argument("--json", action="store_true")
        p.set_defaults(func=_query_command(name, fetch))

    p = sub.add_parser("affects", help="CVEs a version is vulnerable to")
    p.add_argument("version", help="kernel version, e.g. 6.12.123 or 7.4")
    p.add_argument("--limit", type=int, default=20)
    p.add_argument("--json", action="store_true")

    def _affects(args, conn=None):
        c = _open_db(args)
        cna_year, all_years = _era(args)
        parsed = metrics.load_parsed_ranges(c, cna_year, all_years)
        ids = metrics.affecting_parsed(args.version, parsed)
        rows = [
            dict(r)
            for r in c.execute(
                f"""SELECT cve_id, cvss_severity, published_at, title FROM cves
                    WHERE state='published' AND cve_id IN (
                        {','.join('?' * len(ids))})"""
                + ("" if len(ids) else ""),
                ids,
            ).fetchall()
        ] if ids else []
        order = {cid: i for i, cid in enumerate(ids)}
        rows.sort(key=lambda r: order[r["cve_id"]])
        return rows

    def run_affects(args) -> int:
        rows = _affects(args)
        sev = metrics.severity_breakdown(rows)
        if args.json:
            print(json.dumps({"count": len(rows), "severity": sev, "cves": rows}, default=str))
            return 0
        print(f"affects {args.version}: {len(rows)} CVEs  "
              + "  ".join(f"{k}={v}" for k, v in sev.items()))
        shown = rows[: args.limit] if args.limit else rows
        print(_fmt_table(
            ["CVE", "severity", "published", "title"],
            [[r["cve_id"], r["cvss_severity"] or "-", (r["published_at"] or "")[:10],
              (r["title"] or "")[:70]] for r in shown],
        ))
        if args.limit and len(rows) > args.limit:
            print(f"... and {len(rows) - args.limit} more")
        return 0

    p.set_defaults(func=run_affects)

    p = sub.add_parser("list", help="recently published CVEs")
    p.add_argument("--series", help="filter by series (e.g. 6.12)")
    p.add_argument("--limit", type=int, default=25)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_list)

    sub.add_parser("trends", help="accel/decel signals and forecasts").set_defaults(func=cmd_trends)

    p = sub.add_parser("forecast", help="detailed forecast for one series")
    p.add_argument("series", help="series, e.g. 6.12 or 7.4")
    p.set_defaults(func=cmd_forecast)

    p = sub.add_parser("dashboard", help="render the HTML dashboard")
    p.add_argument("--out", help="output path (default <data-dir>/dashboard.html)")
    p.add_argument("--open", action="store_true", help="open in a browser")
    p.set_defaults(func=cmd_dashboard)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
