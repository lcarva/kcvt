"""kcvt command-line interface.

Runs on the standard library alone (``python3 -m kcvt`` or ``./kcvt``).
The default data dir is ``./data`` relative to the working directory; override
with ``--data-dir`` or ``KCVT_DATA``.

Commands:

  init            clone vulns.git and backfill everything (first run)
  update          on-demand refresh: fetch, ingest what changed, snapshot,
                  re-render the dashboard (this is the only refresh trigger;
                  no scheduler ships with the tool)
  dashboard       render the HTML dashboard only
"""

from __future__ import annotations

import argparse
import os
import sys


def data_dir_from(args) -> str:
    env = os.environ.get("KCVT_DATA")
    if env:
        return env
    return args.data_dir


def _open_db(args):
    from . import db

    d = data_dir_from(args)
    path = db.db_path(d)
    if not os.path.exists(path):
        print(
            f"no database at {path} - run 'kcvt init' (or 'kcvt update') first",
            file=sys.stderr,
        )
        raise SystemExit(2)
    return db.connect(d)


# ------------------------------------------------------------------ commands


def cmd_init(args) -> int:
    d = data_dir_from(args)
    from .update import run_update

    print("cloning vulns.git (full history) and backfilling ...")
    result = run_update(d, render=not args.no_render)
    _print_update(result)
    return 0


def cmd_update(args) -> int:
    d = data_dir_from(args)
    from .update import run_update

    result = run_update(d, render=not args.no_render)
    _print_update(result)
    return 0


def _print_update(result: dict) -> None:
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


def cmd_dashboard(args) -> int:
    conn = _open_db(args)
    conn.close()
    d = data_dir_from(args)
    from .dashboard import render_dashboard

    out = args.out or os.path.join(d, "dashboard.html")
    render_dashboard(d, out_path=out)
    print(f"dashboard written to {out}")
    if args.open:
        import webbrowser

        webbrowser.open(f"file://{os.path.abspath(out)}")
    return 0


# ----------------------------------------------------------------- argparse


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kcvt",
        description="Linux kernel CVE dashboard (kernel.org CNA vulns.git)",
    )
    parser.add_argument(
        "--data-dir",
        default="data",
        help="data directory holding kcvt.db and the vulns/ clone (default: ./data; env KCVT_DATA)",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init", help="clone vulns.git and backfill (first run)")
    p.add_argument("--no-render", action="store_true", help="skip dashboard render")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("update", help="on-demand data refresh")
    p.add_argument("--no-render", action="store_true", help="skip dashboard render")
    p.set_defaults(func=cmd_update)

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
