"""curl release calendar from curl.se's official Release Table.

https://curl.se/docs/releases.html lists every public curl release with
its date - 278 releases from 0.1 (Nov 1996) to 8.24.0 (Dec 2026) - so one
small fetch covers the project's entire history (the GitHub Releases API
only reaches back to 7.43.0, mid-2015, and misses nothing we need on top
of this).

Release dates power the time axis (a CVE fix "landed" in the wild on the
date the release containing it was published).  Note that some "fixed"
versions in curl's vulnerability database (8.14.4, 8.16.3, 8.20.3-style
branch backports) have no public release row at all - those stay recorded
in the fix ranges but never gain a calendar point.
"""

from __future__ import annotations

import re
import sqlite3
import urllib.request
from datetime import datetime

from ...core.semver import series_of

RELEASES_TABLE_URL = "https://curl.se/docs/releases.html"

_ROW = re.compile(
    r'<tr class="\w+"><td>\d+</td><td><a href="[^"]*">([\d.]+)</a></td>'
    r"<td>([A-Za-z]{3})&nbsp;(\d{1,2})&nbsp;(\d{4})</td>"
)


def fetch_release_table(timeout: int = 60, html: str | None = None) -> dict[str, str]:
    """Parse the release table into {version: ISO date}.

    ``html`` overrides the fetch (used by tests).
    """
    if html is None:
        req = urllib.request.Request(
            RELEASES_TABLE_URL,
            headers={"User-Agent": "kcvt/0.2 (+curl cve tracker)"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            html = resp.read().decode("utf-8", errors="replace")
    releases: dict[str, str] = {}
    for version, mon, day, year in _ROW.findall(html):
        try:
            dt = datetime.strptime(f"{mon} {day} {year}", "%b %d %Y")
        except ValueError:
            continue
        releases[version] = dt.date().isoformat()
    return releases


def refresh_calendar(conn: sqlite3.Connection) -> dict:
    """Bring the releases table up to date from curl.se; returns stats."""
    table = fetch_release_table()
    rows = [
        (version, series_of(version), released)
        for version, released in table.items()
    ]
    conn.executemany(
        "INSERT INTO releases(version, series, released_at, moniker, eol)"
        " VALUES(?,?,?,NULL,0)"
        " ON CONFLICT(version) DO UPDATE SET released_at=excluded.released_at",
        rows,
    )
    conn.commit()
    stats = {
        "releases": len(rows),
        "summary": f"{len(rows)} releases from curl.se's release table"
        f" (0.1, Nov 1996 ->)",
    }
    return stats
