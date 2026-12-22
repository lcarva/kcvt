"""kcvt command-line interface.

Runs on the standard library alone (``python3 -m kcvt`` or ``./kcvt``).
Data lives under ``--data-dir`` (default ``./data``, env ``KCVT_DATA``),
one directory per project — each holds its own ``kcvt.db``,
``dashboard.html`` and source cache/clone:

    <data-dir>/kernel/       vulns.git clone + release calendar
    <data-dir>/kubernetes/   official CVE feed cache + GitHub calendar
    <data-dir>/curl/         curl.se vuln.json cache + GitHub calendar

Commands:

  init            backfill every (--project all) or one project
  update          on-demand refresh: fetch, ingest what changed, snapshot,
                  re-render the dashboard (the only refresh trigger; no
                  scheduler ships with the tool)
  dashboard       re-render the HTML dashboard(s) from existing databases
  projects        list registered projects with freshness

Global flags: ``--project kernel|kubernetes|curl|all`` (default all),
``--data-dir DIR`` (env ``KCVT_DATA``).
"""

from __future__ import annotations

import argparse
import os
import sys

from .projects import PROJECTS, REGISTRY


def data_dir_from(args) -> str:
    env = os.environ.get("KCVT_DATA")
    if env:
        return env
    return args.data_dir


def project_dir(data_dir: str, project) -> str:
    return os.path.join(data_dir, project.id)


# ------------------------------------------------- legacy layout migration

_LEGACY_ENTRIES = ("vulns", "kcvt.db", "kcvt.db-wal", "kcvt.db-shm", "dashboard.html")


def migrate_layout(data_dir: str) -> None:
    """One-time move from the pre-multi-project layout.

    kcvt used to keep the kernel's clone and database directly under
    ``<data-dir>``; they belong in ``<data-dir>/kernel/`` now.  Existing
    destinations are never overwritten, so this is safe to re-run.
    """
    legacy = [
        name
        for name in _LEGACY_ENTRIES
        if os.path.exists(os.path.join(data_dir, name))
    ]
    if not legacy:
        return
    kernel_dir = os.path.join(data_dir, "kernel")
    os.makedirs(kernel_dir, exist_ok=True)
    for name in legacy:
        src = os.path.join(data_dir, name)
        dst = os.path.join(kernel_dir, name)
        if os.path.exists(dst):
            continue
        os.rename(src, dst)
        print(f"migrated {src} -> {dst}")


def selected_projects(args) -> list:
    if args.project == "all":
        return list(PROJECTS)
    return [REGISTRY[args.project]]


# ------------------------------------------------------------------ commands


def _print_update(pid: str, result: dict) -> None:
    for line in result.get("detail") or []:
        print(f"{pid}: {line}")
    cal = result.get("calendar") or {}
    if cal.get("summary"):
        print(f"{pid}: calendar: {cal['summary']}")
    if not result.get("up_to_date"):
        print(
            f"{pid}: {result['new_cves']} new CVEs, "
            f"{result['updated_cves']} updated, "
            f"{result['rejected_cves']} rejected"
        )
    print(
        f"{pid}: snapshot #{result['snapshot_id']} "
        f"(source @ {(result.get('head') or '')[:12]})"
    )
    if result.get("dashboard"):
        print(f"{pid}: dashboard: {result['dashboard']}")


def cmd_update(args) -> int:
    data_dir = data_dir_from(args)
    migrate_layout(data_dir)
    from .core.update import run_update

    ran = []
    for project in selected_projects(args):
        result = run_update(project, project_dir(data_dir, project), render=not args.no_render)
        _print_update(project.id, result)
        ran.append(project)

    if ran and not args.no_render:
        from .core.index import render_index

        out = render_index(data_dir, PROJECTS)
        print(f"index: {out}")
    return 0


def cmd_dashboard(args) -> int:
    data_dir = data_dir_from(args)
    migrate_layout(data_dir)
    projects = selected_projects(args)
    if args.out and len(projects) > 1:
        print("--out needs a single --project", file=sys.stderr)
        return 2

    from .core import db
    from .core.dashboard import render_dashboard
    from .core.index import render_index

    opened = False
    rendered = []
    for project in projects:
        pd = project_dir(data_dir, project)
        path = db.db_path(pd)
        if not os.path.exists(path):
            print(
                f"{project.id}: no database at {path} - run "
                f"'kcvt update --project {project.id}' first",
                file=sys.stderr,
            )
            continue
        out = args.out or os.path.join(pd, "dashboard.html")
        render_dashboard(project, pd, out_path=out)
        print(f"{project.id}: dashboard written to {out}")
        rendered.append(project)
        if args.open and len(projects) == 1:
            import webbrowser

            webbrowser.open(f"file://{os.path.abspath(out)}")
            opened = True

    out = render_index(data_dir, PROJECTS)
    print(f"index: {out}")
    if args.open and not opened:
        import webbrowser

        webbrowser.open(f"file://{os.path.abspath(out)}")
    return 0


def cmd_projects(args) -> int:
    data_dir = data_dir_from(args)
    migrate_layout(data_dir)
    from datetime import date, datetime

    from .core.index import project_status

    for p in PROJECTS:
        status = project_status(project_dir(data_dir, p))
        if status is None:
            print(f"{p.id:12s} no database yet - run 'kcvt update --project {p.id}'")
            continue
        try:
            as_of = datetime.fromisoformat(status["as_of"]).date()
        except ValueError:
            as_of = date.today()
        age = (date.today() - as_of).days
        print(
            f"{p.id:12s} data as of {status['as_of']} ({age}d old) · "
            f"{status['published']:,} published CVEs · source @ {status['head']}"
        )
    return 0


# ----------------------------------------------------------------- argparse


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kcvt",
        description=(
            "Multi-project CVE dashboards: per-series CVE fix trends from "
            "each project's own source (Linux kernel vulns.git, the official "
            "Kubernetes CVE feed, curl's vulnerability database)"
        ),
    )
    parser.add_argument(
        "--data-dir",
        default="data",
        help="data directory, one subdirectory per project (default: ./data; env KCVT_DATA)",
    )
    parser.add_argument(
        "--project",
        default="all",
        choices=[*REGISTRY, "all"],
        help="which project to act on (default: all)",
    )

    def _project_flag(p):
        # also accept --project after the subcommand (last one wins);
        # SUPPRESS keeps the global value when the subcommand omits it
        p.add_argument(
            "--project",
            default=argparse.SUPPRESS,
            choices=[*REGISTRY, "all"],
            help=argparse.SUPPRESS,
        )

    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser(
        "init", help="backfill: clone/fetch sources and ingest (first run)"
    )
    p.add_argument("--no-render", action="store_true", help="skip dashboard render")
    _project_flag(p)
    p.set_defaults(func=cmd_update)

    p = sub.add_parser("update", help="on-demand data refresh")
    p.add_argument("--no-render", action="store_true", help="skip dashboard render")
    _project_flag(p)
    p.set_defaults(func=cmd_update)

    p = sub.add_parser("dashboard", help="render the HTML dashboard(s)")
    p.add_argument("--out", help="output path (single --project only; default <data-dir>/<project>/dashboard.html)")
    p.add_argument("--open", action="store_true", help="open in a browser")
    _project_flag(p)
    p.set_defaults(func=cmd_dashboard)

    p = sub.add_parser("projects", help="list registered projects with freshness")
    _project_flag(p)
    p.set_defaults(func=cmd_projects)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
