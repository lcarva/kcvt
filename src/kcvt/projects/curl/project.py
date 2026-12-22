"""The curl project adapter.

curl has been a CNA since January 2024, but its own vulnerability database
(curl.se/docs/vuln.json) is complete, dated and machine-readable back to
CVE-2000-0973, so the dashboard charts *all* of it - no era filter.  The
fix model matches the kernel's dyads one-for-one: one CVE carries several
introduced/fixed SEMVER pairs, one per maintained branch - a fix lands in
the newest public release (8.24.0) and, as branch backports, in versions
like 8.14.4 that have no public release row at all.  A series is a minor
train; a release is a public point of it.

Release dates come from curl.se's official release table, which covers the
project's entire history (0.1, Nov 1996 -> 8.24.0, Dec 2026), so charts
span all of curl's published CVEs.  Active series are derived from the
release dates themselves (a release within six months of the newest one
on record) because curl publishes no EOL flags.
"""

from __future__ import annotations

import hashlib
import sqlite3
from datetime import date

from ...core import db
from ...core.project import Project
from ...core.semver import SemVersion, series_of
from . import feed, releases


class CurlProject(Project):
    id = "curl"
    label = "curl"
    page_title = "curl CVE tracker"
    heading = "curl CVEs per release"
    source_label = "curl.se/docs/vuln.json"
    era_from_year = 0
    era_start = date(2000, 1, 1)
    era_adjective = ""
    severities = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNSCORED"]
    version_key = staticmethod(SemVersion.parse)
    series_of = staticmethod(series_of)
    active_within_days = 182  # ~6 months

    footer = (
        "kcvt — curl CVE tracker. Data: curl.se/docs/vuln.json (curl's own"
        " OSV-format vulnerability database, CVE-ToU) and curl.se's official"
        " release table. A CVE is &quot;fixed in&quot; every release its"
        " SEMVER ranges name; some fixed versions are backports to"
        " maintained branches without a public release (8.14.4-style), so"
        " they count in the ranges but never gain a calendar point. Active"
        " series = release lines with a release in the last six months."
        " Charts cover all of curl's published CVEs, and the release"
        " calendar covers the project's whole history (0.1, Nov 1996)."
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

        items, warnings = feed.parse_feed(raw)

        # Count what this run actually changes: new ids, and ids whose
        # `modified` moved (curl revises records after publication).
        pre_changed = {
            row["cve_id"]: row["last_changed_at"]
            for row in conn.execute("SELECT cve_id, last_changed_at FROM cves")
        }
        new = sum(1 for it in items if it.record.cve_id not in pre_changed)
        updated = sum(
            1
            for it in items
            if it.record.cve_id in pre_changed
            and pre_changed[it.record.cve_id] != it.modified_at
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

        detail = [f"feed: {len(items)} vulnerabilities from curl.se (@ {digest})"]
        detail.extend(f"warning: {w}" for w in warnings[:5])
        result.update(
            up_to_date=False,
            new_cves=new,
            updated_cves=updated,
            rejected_cves=0,  # curl withdraws nothing from the feed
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
            "Severity buckets are curl's own severity rating for each flaw;"
            " UNSCORED = published without a rating "
            f"({unscored:,} of {head['published_total']:,} CVEs)."
        )
