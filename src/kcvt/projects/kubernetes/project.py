"""The Kubernetes project adapter.

The Security Response Committee's official CVE feed is the announcement
record for the whole Kubernetes ecosystem; this adapter scopes the
dashboard to *core* kubernetes/kubernetes - items naming sub-projects
(ingress-nginx, Cluster API providers, CSI drivers, language clients,
...) are skipped, and fix attribution comes from each advisory's "Fixed
Versions" section (``fixes.py``).  ~10% of core advisories state no GA fix
("There is no fix for this issue at this time") or predate the section
convention; those count in headline totals without a calendar point.

Charts cover the entire feed history (2017+): the data quality is uniform
and every core fix version since v1.5.5 has a GitHub release date.
Active series are derived from the release dates themselves (a release
within twelve months of the newest one on record) because GitHub, unlike
kernel.org, publishes no EOL flags.
"""

from __future__ import annotations

import hashlib
import sqlite3
from datetime import date

from ...core import db
from ...core.project import Project
from ...core.semver import SemVersion, series_of
from . import feed, releases


class KubernetesProject(Project):
    id = "kubernetes"
    label = "Kubernetes"
    page_title = "Kubernetes CVE tracker"
    heading = "Kubernetes CVEs per release"
    source_label = "kubernetes.io official CVE feed"
    era_from_year = 2017  # the feed's whole history; no CNA-era cut
    era_start = date(2017, 1, 1)
    era_adjective = ""
    severities = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNSCORED"]
    version_key = staticmethod(SemVersion.parse)
    series_of = staticmethod(series_of)
    active_within_days = 365  # ~12 months

    footer = (
        "kcvt — Kubernetes CVE tracker. Data: the official Kubernetes CVE"
        " feed at kubernetes.io (maintained by the Security Response"
        " Committee; CVE-ToU) and GitHub release metadata. Scope: core"
        " kubernetes/kubernetes only — sub-project advisories announced"
        " through the same feed are skipped. A CVE is &quot;fixed"
        " in&quot; each release named in its advisory's Fixed Versions"
        " section. Active series = release lines with a release in the"
        " last twelve months (GitHub publishes no EOL flags). Charts"
        " cover the whole feed history (2017+)."
    )

    # ------------------------------------------------------------------ data

    def fetch(self, project_dir: str, conn: sqlite3.Connection) -> dict:
        raw = feed.fetch_raw(project_dir)
        digest = hashlib.sha256(raw).hexdigest()[:12]
        result: dict = {"head": digest}

        old_head = db.get_meta(conn, "last_head")
        if old_head and old_head == digest:
            result.update(
                up_to_date=True,
                new_cves=0,
                updated_cves=0,
                rejected_cves=0,
                detail=[f"feed unchanged since the last run (digest {digest})"],
            )
            return result

        items, stats, warnings = feed.parse_feed(raw)

        # Count what this run actually changes.  The feed states no
        # modified timestamp, so "updated" falls back to a moved
        # publication date (rare; content edits are invisible to it).
        pre = {
            row["cve_id"]: row["published_at"]
            for row in conn.execute("SELECT cve_id, published_at FROM cves")
        }
        new = sum(1 for it in items if it.record.cve_id not in pre)
        updated = sum(
            1
            for it in items
            if it.record.cve_id in pre and pre[it.record.cve_id] != it.published_at
        )

        db.load_records(conn, [it.record for it in items])
        for it in items:
            db.set_timeline(
                conn,
                it.record.cve_id,
                published_at=it.published_at,
                last_changed_at=it.modified_at,
            )
        conn.commit()

        detail = [f"feed: {stats.summary} (@ {digest})"]
        detail.extend(f"warning: {w}" for w in warnings[:5])
        result.update(
            up_to_date=False,
            new_cves=new,
            updated_cves=updated,
            rejected_cves=0,  # the feed withdraws nothing
            detail=detail,
        )
        return result

    def refresh_calendar(self, conn: sqlite3.Connection) -> dict:
        return releases.refresh_calendar(conn)

    # ---------------------------------------------------------- presentation

    def severity_note(self, head: dict) -> str:
        unscored = next(
            (r["n"] for r in head["by_severity"] if r["severity"] == "UNSCORED"), 0
        )
        return (
            "Severity buckets are the CVSS base severity stated in each"
            " advisory; UNSCORED = advisory without a CVSS rating "
            f"({unscored:,} of {head['published_total']:,} core CVEs; "
            f"{head['scored_total']:,} scored)."
        )
