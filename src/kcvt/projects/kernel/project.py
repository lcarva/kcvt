"""The Linux kernel project adapter.

Since February 2024 the kernel is its own CVE Numbering Authority; every
CVE it assigns is recorded in ``vulns.git`` and attributed to the point
release that carries the fix via its dyads.  All counts are CNA-era
(CVE id-year >= 2024): pre-2024 coverage was "important issues only"
(GSD-backfilled ids are excluded).  Rejected CVEs are always excluded.

The git history of vulns.git is the publication record (records carry no
dates), so ``fetch`` walks commits since the last stored HEAD - full
backfill on first run, incremental afterwards, gap-agnostic either way.
"""

from __future__ import annotations

import sqlite3
from datetime import date

from ...core import db
from ...core.project import Project
from . import gitrepo, records as recs, releases as rel
from .timeline import Timeline, aggregate_events
from .records import parse_record
from .versions import KernelVersion, series_of


def _parse_many(vulns_root: str, cve_ids) -> list:
    parsed = []
    for cve_id in sorted(cve_ids):
        rec = parse_record(vulns_root, cve_id)
        if rec is not None:
            parsed.append(rec)
    return parsed


class KernelProject(Project):
    id = "kernel"
    label = "Linux kernel"
    page_title = "Linux kernel CVE tracker"
    heading = "Linux kernel CVEs per release"
    source_label = "kernel.org CNA vulns.git"
    era_from_year = 2024
    era_start = date(2024, 1, 1)
    era_adjective = "CNA-era "
    severities = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNSCORED"]
    version_key = staticmethod(KernelVersion.parse)
    series_of = staticmethod(series_of)
    active_within_days = None  # kernel.org EOL flags instead (releases.py)

    footer = (
        "kcvt — kernel CVE tracker. Data: "
        "git.kernel.org/pub/scm/linux/security/vulns.git (CVE-ToU) and"
        " kernel.org release metadata. Metrics follow the CNA's own dyad"
        " semantics: a CVE is &quot;fixed in&quot; the release carrying"
        " its fix. Active series = kernel.org's supported set (moniker +"
        " not EOL). CNA era = CVE id-year &gt;= 2024; older"
        " GSD-backfilled ids are excluded."
    )

    # ------------------------------------------------------------------ data

    def fetch(self, project_dir: str, conn: sqlite3.Connection) -> dict:
        """Clone/fetch vulns.git and process the commits not yet seen."""
        result: dict = {}
        vulns_root = gitrepo.clone(project_dir)

        old_head = db.get_meta(conn, "last_head")
        new_count = gitrepo.fetch(vulns_root)
        head_now = gitrepo.head(vulns_root)
        result["new_commits"] = new_count
        result["head"] = head_now

        rebuild = False
        if old_head and old_head != head_now and not gitrepo.is_ancestor(
            vulns_root, old_head, head_now
        ):
            # History was rewritten upstream: start over.
            rebuild = True

        if rebuild:
            conn.executescript(
                "DELETE FROM cves; DELETE FROM cve_fixes; DELETE FROM snapshots;"
                " DELETE FROM meta WHERE key='last_head';"
            )
            old_head = None

        if old_head == head_now and old_head is not None:
            # No new commits; nothing to walk.
            timeline_map: dict[str, Timeline] = {}
            walk_stats = {"commits": 0, "events": 0}
            result["up_to_date"] = True
            detail = ["already at the latest vulns.git commit - nothing new upstream."]
        else:
            events = gitrepo.walk_events(vulns_root, since=old_head)
            timeline_map, walk_stats = aggregate_events(events)
            result["up_to_date"] = False
            detail = [
                f"processed {walk_stats['commits']} commits "
                f"({walk_stats['events']} file events)"
            ]

        # ---- (re)parse affected records
        if old_head is None:
            # Backfill: everything in the tree.
            ids = (
                recs.iter_cve_ids(vulns_root, "published")
                | recs.iter_cve_ids(vulns_root, "rejected")
            )
        else:
            ids = set(timeline_map.keys())

        parsed = _parse_many(vulns_root, ids)

        # Pre-load state so "new / updated / rejected" count what *this run*
        # actually changed rather than what the record's whole history says.
        pre_state = {
            row["cve_id"]: row["state"]
            for row in conn.execute("SELECT cve_id, state FROM cves")
        }

        db.load_records(conn, parsed)

        # ---- apply timelines
        new_cves = updated_cves = rejected_cves = 0
        for cve_id, tl in timeline_map.items():
            db.set_timeline(
                conn,
                cve_id,
                published_at=tl.published_at,
                rejected_at=tl.rejected_at,
                last_changed_at=tl.last_changed_at,
            )
            existed = cve_id in pre_state
            if tl.ever_published and not existed:
                new_cves += 1
            if any(ch == "updated" for _d, ch in tl.changes) and existed:
                updated_cves += 1
            if tl.ever_rejected and existed and pre_state[cve_id] != "rejected":
                rejected_cves += 1
        conn.commit()
        result["new_cves"] = new_cves
        result["updated_cves"] = updated_cves
        result["rejected_cves"] = rejected_cves
        result["detail"] = detail
        return result

    def refresh_calendar(self, conn: sqlite3.Connection) -> dict:
        current = rel.fetch_current_releases()
        needed = rel.majors_needed(rel.fixed_versions(conn), current)
        active_majors = {
            int(r["version"].split(".")[0]) for r in current if not r["eol"]
        }
        stats = rel.refresh_calendar(
            conn,
            current_releases=current,
            needed_majors=needed,
            refetch_majors=active_majors,
        )
        parts = [f"{stats['releases_json']} supported releases from releases.json"]
        if stats["listings_fetched"]:
            parts.append(f"listings fetched for majors {stats['listings_fetched']}")
        else:
            parts.append("all listings cached")
        if stats.get("errors"):
            parts.append(f"errors: {'; '.join(stats['errors'])}")
        stats["summary"] = ", ".join(parts)
        return stats

    def active_series(self, conn: sqlite3.Connection) -> dict:
        return rel.active_series(conn)

    # ---------------------------------------------------------- presentation

    def severity_note(self, head: dict) -> str:
        unscored = next(
            (r["n"] for r in head["by_severity"] if r["severity"] == "UNSCORED"), 0
        )
        return (
            "Severity buckets are CVSS base severity; UNSCORED = published "
            "without a CVSS score "
            f"({unscored:,} of {head['published_total']:,} CNA-era CVEs; "
            f"{head['scored_total']:,} scored)."
        )
