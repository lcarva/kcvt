"""The ``kcvt update`` orchestration: one on-demand refresh run.

Flow (idempotent, gap-agnostic):

1. ensure the vulns.git clone exists (full clone), ``git fetch`` + fast-forward
2. walk the git history for commits not yet processed (``last_head..HEAD``);
   on the very first run this is the full-history backfill
3. aggregate the file events into per-CVE timelines (published / updated /
   rejected, with dates taken from the commit history)
4. re-parse every affected CVE's current file set from the working tree and
   upsert it
5. refresh the release calendar
6. append a snapshot row (run metadata + aggregate payload) and remember the
   new HEAD

Because every trend series is keyed on release dates and history-derived
publication dates - never on "when kcvt happened to run" - it does not matter
whether this runs hourly or twice a year; the first run backfills everything,
later runs cost proportionally to what changed upstream.
"""

from __future__ import annotations

import os
import sqlite3
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional

from . import db, gitrepo, records as recs, releases as rel
from .records import parse_record


@dataclass
class Timeline:
    published_at: Optional[str] = None
    rejected_at: Optional[str] = None
    last_changed_at: Optional[str] = None
    changes: list[tuple[str, str]] = field(default_factory=list)  # (date, change)
    ever_published: bool = False
    ever_rejected: bool = False


def aggregate_events(events) -> tuple[dict[str, Timeline], dict[str, int]]:
    """Fold chronological file events into per-CVE timelines.

    Events are grouped by commit first so that a published->rejected move
    (D + A in the same commit) is processed atomically.
    """
    timelines: dict[str, Timeline] = {}
    stats = {"commits": 0, "events": 0}

    # ---- group by commit, preserving order
    by_commit: list[tuple[str, str, list]] = []
    current: Optional[tuple[str, str, list]] = None
    for ev in events:
        if current is None or current[0] != ev.commit:
            current = (ev.commit, ev.date, [])
            by_commit.append(current)
        current[2].append(ev)
        stats["events"] += 1

    for commit, date, evs in by_commit:
        stats["commits"] += 1
        per_cve: dict[str, list] = defaultdict(list)
        for ev in evs:
            per_cve[ev.cve_id].append(ev)

        for cve_id, cve_events in per_cve.items():
            tl = timelines.setdefault(cve_id, Timeline())

            pub = [e for e in cve_events if e.state == "published" and e.action in ("A", "M", "R")]
            rej = [e for e in cve_events if e.state == "rejected" and e.action in ("A", "M", "R")]

            if pub and not tl.ever_published:
                tl.ever_published = True
                tl.published_at = date
                tl.changes.append((date, "published"))
            elif pub and tl.ever_published and tl.published_at != date:
                tl.changes.append((date, "updated"))

            if rej and not tl.ever_rejected:
                tl.ever_rejected = True
                tl.rejected_at = date
                tl.changes.append((date, "rejected"))
            elif rej and tl.ever_rejected and tl.rejected_at != date:
                tl.changes.append((date, "rejected-updated"))

            tl.last_changed_at = date

    return timelines, stats


def _parse_many(vulns_root: str, cve_ids) -> list:
    parsed = []
    for cve_id in sorted(cve_ids):
        rec = parse_record(vulns_root, cve_id)
        if rec is not None:
            parsed.append(rec)
    return parsed


def run_update(
    data_dir: str,
    render: bool = True,
    verbose: bool = False,
    cna_from_year: int = 2024,
) -> dict:
    """Execute one update run; returns a stats dict for reporting."""
    result: dict = {}
    conn = db.connect(data_dir)
    vulns_root = gitrepo.clone(data_dir)

    old_head = db.get_meta(conn, "last_head")
    new_count = gitrepo.fetch(vulns_root)
    head_now = gitrepo.head(vulns_root)
    result["new_commits"] = new_count
    result["head"] = head_now

    rebuild = False
    if old_head and old_head != head_now and not gitrepo.is_ancestor(vulns_root, old_head, head_now):
        # History was rewritten upstream: start over.
        rebuild = True

    if rebuild:
        conn.executescript(
            "DELETE FROM cves; DELETE FROM cve_fixes; DELETE FROM record_changes;"
            " DELETE FROM snapshots; DELETE FROM meta WHERE key='last_head';"
        )
        old_head = None

    if old_head == head_now and old_head is not None:
        # No new commits; still refresh the calendar + heartbeat snapshot.
        timeline_map = {}
        walk_stats = {"commits": 0, "events": 0}
        result["up_to_date"] = True
    else:
        events = gitrepo.walk_events(vulns_root, since=old_head)
        timeline_map, walk_stats = aggregate_events(events)
        result["up_to_date"] = False

    result["walk"] = walk_stats

    # ---- (re)parse affected records
    if old_head is None:
        # Backfill: everything in the tree.
        ids = recs.iter_cve_ids(vulns_root, "published") | recs.iter_cve_ids(vulns_root, "rejected")
    else:
        ids = set(timeline_map.keys())

    parsed = _parse_many(vulns_root, ids)

    # Pre-load state so "new / updated / rejected" count what *this run*
    # actually changed rather than what the record's whole history says.
    pre_state = {
        row["cve_id"]: row["state"]
        for row in conn.execute("SELECT cve_id, state FROM cves")
    }

    load_stats = db.load_records(conn, parsed)
    result["load"] = load_stats

    # ---- apply timelines + record change log
    new_cves = updated_cves = rejected_cves = 0
    change_rows = []
    for cve_id, tl in timeline_map.items():
        db.set_timeline(
            conn,
            cve_id,
            published_at=tl.published_at,
            rejected_at=tl.rejected_at,
            last_changed_at=tl.last_changed_at,
        )
        for date, change in tl.changes:
            change_rows.append((cve_id, date, change))
        existed = cve_id in pre_state
        if tl.ever_published and not existed:
            new_cves += 1
        if any(ch == "updated" for _d, ch in tl.changes) and existed:
            updated_cves += 1
        if tl.ever_rejected and existed and pre_state[cve_id] != "rejected":
            rejected_cves += 1
    if change_rows:
        conn.executemany(
            "INSERT OR IGNORE INTO record_changes(cve_id, changed_at, change) VALUES(?,?,?)",
            change_rows,
        )
    conn.commit()
    result["new_cves"] = new_cves
    result["updated_cves"] = updated_cves
    result["rejected_cves"] = rejected_cves

    # ---- release calendar
    current = rel.fetch_current_releases()
    needed = rel.majors_needed(_fixed_versions(conn), current)
    active_majors = {
        int(r["version"].split(".")[0]) for r in current if not r["eol"]
    }
    cal_stats = rel.refresh_calendar(
        conn,
        current_releases=current,
        needed_majors=needed,
        refetch_majors=active_majors,
    )
    result["calendar"] = cal_stats

    # ---- snapshot + bookkeeping
    payload = db.snapshot_payload(conn, cna_from_year)
    snap_id = db.take_snapshot(conn, head_now, new_cves, updated_cves, rejected_cves, payload)
    db.set_meta(conn, "last_head", head_now)
    db.set_meta(conn, "last_update", db.utcnow_iso())
    result["snapshot_id"] = snap_id

    conn.close()

    if render:
        from .dashboard import render_dashboard

        out = os.path.join(data_dir, "dashboard.html")
        render_dashboard(data_dir, out_path=out, cna_from_year=cna_from_year)
        result["dashboard"] = out

    return result


def _fixed_versions(conn: sqlite3.Connection) -> set[str]:
    return {
        row[0]
        for row in conn.execute(
            "SELECT DISTINCT fixed_version FROM cve_fixes WHERE fixed_version != '0'"
        )
    }
