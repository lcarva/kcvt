"""Fold vulns.git file events into per-CVE timelines.

The kernel is the one project whose source carries no dates inside its
records, so the git history *is* the publication record; this module turns
``gitrepo.walk_events`` output into per-CVE published/updated/rejected
timelines.  ``core.db.set_timeline`` then writes them to the cves rows.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional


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
