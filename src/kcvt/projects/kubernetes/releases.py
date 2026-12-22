"""Kubernetes release calendar from the GitHub Releases API.

Release dates power the time axis (a CVE fix "landed" in the wild on the
date the patch release containing it was published).  kubernetes/kubernetes
creates a GitHub release for every GA tag from v1.0.0 (2015) to v1.38.0
(today), so one paginated walk covers the whole calendar.  GA tags are
``vX.Y.Z`` exactly - the pre-release tags (``v1.5.0-beta.3``, ...), which
outnumber the GA ones early on, never match.
"""

from __future__ import annotations

import re
import sqlite3

from ...core import github
from ...core.semver import series_of

REPO = "kubernetes/kubernetes"
_GA_TAG = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")


def tag_to_version(tag: str) -> str | None:
    """GA tag -> bare version ("v1.30.3" -> "1.30.3"); else None."""
    if _GA_TAG.match(tag or ""):
        return tag[1:]
    return None


def refresh_calendar(conn: sqlite3.Connection) -> dict:
    known = {
        "v" + version: released_at
        for version, released_at in conn.execute(
            "SELECT version, released_at FROM releases"
        )
    }
    items = github.fetch_releases(REPO, known=known, ignore=_not_ga_tag)
    rows = []
    seen: set[str] = set()
    for it in items:
        tag = it.get("tag_name") or ""
        if tag in seen:
            continue
        seen.add(tag)
        if it.get("prerelease"):
            continue
        version = tag_to_version(tag)
        if not version:
            continue
        released = (it.get("published_at") or "")[:10]
        if not released:
            continue
        rows.append((version, series_of(version), released))
    github.upsert_releases(conn, rows)
    total = conn.execute("SELECT COUNT(*) FROM releases").fetchone()[0]
    stats = {
        "releases": len(rows),
        "summary": (
            f"{len(rows)} releases refreshed from {REPO} GitHub API"
            f" ({total} total on record)"
        ),
    }
    return stats


def _not_ga_tag(tag: str) -> bool:
    """Tags the calendar filters out anyway (pre-releases, v0.x, ...)."""
    return tag_to_version(tag) is None
