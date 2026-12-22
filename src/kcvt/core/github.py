"""GitHub Releases API client + window-based active-series rule.

The GitHub projects (Kubernetes, curl) take their release *dates* from the
Releases API - every GA tag carries one, back to v0.4 (2014) for
Kubernetes and 7.43.0 (2015) for curl.  Kernel.org publishes EOL flags;
GitHub has none, so those projects derive "active" from the release dates
themselves: series with a release within a window of the newest release
on record.  The window anchors to the newest *release date* (a data
timestamp), never to "when kcvt ran", so stale data stays consistent.

Requests are unauthenticated by default (60/hour covers a full backfill);
``GITHUB_TOKEN`` lifts the limit.  Pages arrive newest-first and the walk
stops early at the first page whose releases are all already known with
unchanged dates, so a routine refresh costs one request per project.
"""

from __future__ import annotations

import json
import os
import sqlite3
import urllib.error
import urllib.request
from datetime import date, timedelta
from typing import Optional

from .semver import SemVersion

API_BASE = "https://api.github.com"
UA = "kcvt/0.2 (+multi-project cve tracker)"


def fetch_releases(
    repo: str,
    known: Optional[dict[str, str]] = None,
    max_pages: int = 50,
    timeout: int = 60,
    ignore=None,
) -> list[dict]:
    """All releases of ``repo`` (newest first), as raw API items.

    ``known`` maps tag -> released ISO date for everything already stored;
    ``ignore`` (a tag -> bool callable) marks tags the adapter filters out
    anyway (pre-releases), so a page holding only those still counts as
    up-to-date.  Pagination stops early at the first page that is entirely
    known-or-ignored with unchanged dates.  Items are
    ``{tag_name, name, published_at, prerelease}`` dicts - the caller maps
    tags to its own version strings.
    """
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    headers = {"Accept": "application/vnd.github+json", "User-Agent": UA}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    def _settled(item) -> bool:
        if known is None:
            return False
        tag = item.get("tag_name") or ""
        if known.get(tag) == (item.get("published_at") or "")[:10]:
            return True
        return bool(ignore and ignore(tag))

    out: list[dict] = []
    page = 1
    while page <= max_pages:
        req = urllib.request.Request(
            f"{API_BASE}/repos/{repo}/releases?per_page=100&page={page}",
            headers=headers,
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                batch = json.load(resp)
        except urllib.error.HTTPError as exc:
            if exc.code in (403, 429) and not token:
                raise RuntimeError(
                    f"GitHub API rate limit hit for {repo} - set GITHUB_TOKEN"
                    " to lift it, then re-run (the run is incremental)"
                ) from exc
            raise
        if not batch:
            break
        out.extend(batch)
        if batch and all(_settled(r) for r in batch):
            break  # everything on this page is already stored or filtered
        if len(batch) < 100:
            break
        page += 1
    return out


def upsert_releases(conn: sqlite3.Connection, rows: list[tuple]) -> None:
    """Upsert ``(version, series, released_at)`` rows; dates and series.

    The series column updates too, so a stored database self-heals if an
    adapter's series rule ever changes.
    """
    conn.executemany(
        "INSERT INTO releases(version, series, released_at, moniker, eol)"
        " VALUES(?,?,?,NULL,0)"
        " ON CONFLICT(version) DO UPDATE SET"
        "   released_at=excluded.released_at, series=excluded.series",
        rows,
    )
    conn.commit()


def _to_date(value: Optional[str]) -> Optional[date]:
    if not value:
        return None
    try:
        return date.fromisoformat(value[:10])
    except ValueError:
        return None


def window_active_series(conn: sqlite3.Connection, within_days: int) -> dict:
    """Active-series map for GitHub-calendar projects.

    A series is active when its newest release is within ``within_days``
    of the newest release on record for the whole project.  Returns the
    same shape as the kernel's releases.active_series:
    ``{series: {latest, latest_date, moniker}}``.
    """
    rows = conn.execute(
        "SELECT version, series, released_at FROM releases WHERE released_at IS NOT NULL"
    ).fetchall()
    if not rows:
        return {}
    newest = None
    latest: dict[str, tuple[str, date]] = {}
    for r in rows:
        d = _to_date(r["released_at"])
        if d is None:
            continue
        if newest is None or d > newest:
            newest = d
        cur = latest.get(r["series"])
        if cur is None or SemVersion.parse(r["version"]) > SemVersion.parse(cur[0]):
            latest[r["series"]] = (r["version"], d)
    cutoff = newest - timedelta(days=within_days)
    return {
        series: {
            "latest": version,
            "latest_date": d.isoformat(),
            "moniker": None,
        }
        for series, (version, d) in latest.items()
        if d >= cutoff
    }
