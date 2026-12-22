"""The curl project adapter.

curl has been a CNA since January 2024, but its own vulnerability database
(curl.se/docs/vuln.json) is complete, dated and machine-readable back to
CVE-2000-0973, so the dashboard charts *all* of it - no era filter.

Unlike the kernel and Kubernetes, curl maintains **one linear release
stream**: each minor ships, occasionally gets a quick .1 follow-up within
days, and is superseded - never a parallel branch (zero interleaved
releases in the 8.x era; the longest a series ever lived was 429 days, in
2008; the security backports to older trains, 8.14.4-style, are
commercial-only with no public release).  So every version maps to one
series (``STREAM``) and the dashboard draws a single curve over the
stream: 89 fix-carrying releases as points, spanning 2000 -> today.

Release dates come from curl.se's official release table, which covers
the project's entire history (0.1, Nov 1996 -> 8.24.0, Dec 2026).
"""

from __future__ import annotations

import hashlib
import sqlite3
from datetime import date

from ...core import db
from ...core.project import Project
from ...core.semver import SemVersion
from . import feed, releases
from .releases import STREAM


class CurlProject(Project):
    id = "curl"
    label = "curl"
    page_title = "curl CVE tracker"
    heading = "curl CVEs per release"
    source_label = "curl.se/docs/vuln.json"
    chart_subject = "curl release stream"
    era_from_year = 0
    era_start = date(2000, 1, 1)
    era_adjective = ""
    severities = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNSCORED"]
    version_key = staticmethod(SemVersion.parse)
    # one linear stream: every version belongs to the single STREAM series,
    # so the charts draw one curve whose points are the releases themselves
    series_of = staticmethod(lambda _version: STREAM)
    # inert for the single series (its latest release *is* the newest one on
    # record, so the window always includes it); kept for the shared rule
    active_within_days = 182

    footer = (
        "kcvt — curl CVE tracker. Data: curl.se/docs/vuln.json (curl's own"
        " OSV-format vulnerability database, CVE-ToU) and curl.se's official"
        " release table. curl maintains a single linear release stream —"
        " each minor ships, sometimes gets a quick .1 follow-up, and is"
        " superseded — so the curve is that stream, one point per release"
        " that fixed CVEs, spanning the whole published history (release"
        " dates exist for all 278 public releases back to 0.1, Nov 1996)."
        " Some fixed versions in the database are commercial branch"
        " backports without a public release (8.14.4-style); they count in"
        " the ranges but never gain a calendar point. A point's jump"
        " counts the advisories whose OSV 'fixed' version names that"
        " release — the CVE batch it shipped. curl.se's release table"
        " (this dashboard's calendar source) prints the complementary"
        " metric: its Vulns column counts the published vulnerabilities"
        " affecting each version, so the two differ row by row —"
        " 8.24.0 reads +19 here but 0 there, because nothing published"
        " affects the newest release; those 19 sit against 8.23.0. Both"
        " views derive from the same vuln.json ranges."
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
