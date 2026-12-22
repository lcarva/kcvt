"""The ``kcvt update`` orchestration: one project, one on-demand run.

Flow (idempotent, gap-agnostic) for any project adapter:

1. ``project.fetch`` - bring the cves/cve_fixes tables up to date with the
   project's source (git history walk, or a full-snapshot feed diff)
2. ``project.refresh_calendar`` - bring the releases table up to date
3. append a snapshot row (run metadata) and remember the new source head
4. re-render the project dashboard

Because every trend series is keyed on release dates and source-derived
publication dates - never on "when kcvt happened to run" - it does not
matter whether this runs hourly or twice a year; the first run backfills
everything, later runs cost proportionally to what changed upstream.
"""

from __future__ import annotations

import os


def run_update(project, project_dir: str, render: bool = True) -> dict:
    """Execute one update run; returns a stats dict for reporting."""
    from . import db

    result: dict = {}
    conn = db.connect(project_dir)
    try:
        result = project.fetch(project_dir, conn)
        result["calendar"] = project.refresh_calendar(conn)

        # ---- snapshot + bookkeeping
        snap_id = db.take_snapshot(
            conn,
            result.get("head"),
            result.get("new_cves", 0),
            result.get("updated_cves", 0),
            result.get("rejected_cves", 0),
        )
        db.set_meta(conn, "last_head", result.get("head") or "")
        db.set_meta(conn, "last_update", db.utcnow_iso())
        result["snapshot_id"] = snap_id
    finally:
        conn.close()

    if render:
        from .dashboard import render_dashboard

        out = os.path.join(project_dir, "dashboard.html")
        render_dashboard(project, project_dir, out)
        result["dashboard"] = out

    return result
