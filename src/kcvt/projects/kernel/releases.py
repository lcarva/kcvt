"""Linux kernel release calendar.

Provides a ``releases`` table with the release *date* of every kernel version
the CVE data can reference.  Two sources, both official kernel.org endpoints:

* ``https://www.kernel.org/releases.json`` - the currently supported releases
  with authoritative timestamps and EOL flags (tiny, fetched every update).
* ``https://cdn.kernel.org/pub/linux/kernel/vN.x/`` directory listings - the
  mtime of each ``ChangeLog-X.Y.Z`` file is that release's date.  One listing
  per major version covers every series and point release within it
  (4.14, 4.19, 5.4 ... 7.4).  Cached per major; majors whose series are all
  EOL are fetched once, active majors are refreshed each update.

Release dates power the time axis of every trend (a CVE fix "landed" in the
wild on the date the point release containing it was published), and the
EOL/moniker flags define which series the dashboard treats as active.
"""

from __future__ import annotations

import json
import re
import sqlite3
import urllib.request
from datetime import datetime
from typing import Optional

from .versions import series_of

RELEASES_JSON_URL = "https://www.kernel.org/releases.json"
CDN_LISTING_URL = "https://cdn.kernel.org/pub/linux/kernel/v{n}.x/"

# Majors that will ever be fetched; 2.6.x releases predate the CNA era and are
# not needed on the time axis (queries work without dates).
MIN_MAJOR = 3

_CHAGELOG_RE = re.compile(
    r'<a href="ChangeLog-([^"]+)">[^<]*</a>\s+(\d{2})-([A-Za-z]{3})-(\d{4}) \d{2}:\d{2}'
)


def _fetch(url: str, timeout: int = 60) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "kcvt/0.2 (+kernel cve tracker)"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def fetch_current_releases() -> list[dict]:
    """The current supported releases from kernel.org, as plain dicts:
    ``{version, series, released_at (ISO date), moniker, eol}``."""
    data = json.loads(_fetch(RELEASES_JSON_URL).decode("utf-8"))
    out: list[dict] = []
    for rel in data.get("releases", []):
        if rel.get("moniker") == "linux-next":
            continue
        version = rel["version"]
        released = rel.get("released", {}).get("isodate")
        out.append(
            {
                "version": version,
                "series": series_of(version),
                "released_at": released,
                "moniker": rel.get("moniker", ""),
                "eol": 1 if rel.get("iseol") else 0,
            }
        )
    return out


def fetch_major_listing(major: int) -> dict[str, str]:
    """Parse a cdn.kernel.org listing into {version: ISO date}."""
    html = _fetch(CDN_LISTING_URL.format(n=major)).decode("utf-8", errors="replace")
    releases: dict[str, str] = {}
    for match in _CHAGELOG_RE.finditer(html):
        version, day, mon, year = match.groups()
        try:
            dt = datetime.strptime(f"{day}-{mon}-{year}", "%d-%b-%Y")
        except ValueError:
            continue
        releases[version] = dt.date().isoformat()
    return releases


def majors_needed(fixed_versions: set[str], current_releases: list[dict]) -> set[int]:
    """Which major listings to fetch for the given set of versions."""
    majors: set[int] = set()
    for v in fixed_versions:
        try:
            major = int(v.split(".")[0])
        except ValueError:
            continue
        if major >= MIN_MAJOR:
            majors.add(major)
    for rel in current_releases:
        try:
            majors.add(int(rel["version"].split(".")[0]))
        except ValueError:
            pass
    return majors


def fixed_versions(conn: sqlite3.Connection) -> set[str]:
    """All non-unknown fixed versions referenced by the fix ranges."""
    return {
        row[0]
        for row in conn.execute(
            "SELECT DISTINCT fixed_version FROM cve_fixes WHERE fixed_version != '0'"
        )
    }


def refresh_calendar(
    conn,
    current_releases: Optional[list[dict]] = None,
    needed_majors: Optional[set[int]] = None,
    refetch_majors: Optional[set[int]] = None,
) -> dict:
    """Bring the releases table up to date.

    ``refetch_majors`` - majors to re-download even if already cached (those
    with active series).  Returns a stats dict for status reporting.
    """
    stats = {"releases_json": 0, "listings_fetched": [], "releases_upserted": 0}

    rows: dict[str, tuple] = {}

    if current_releases is None:
        current_releases = fetch_current_releases()
    stats["releases_json"] = len(current_releases)
    for rel in current_releases:
        rows[rel["version"]] = (
            rel["version"],
            rel["series"],
            rel["released_at"],
            rel["moniker"],
            rel["eol"],
        )

    if needed_majors is None:
        needed_majors = {int(r["version"].split(".")[0]) for r in current_releases}

    for major in sorted(needed_majors):
        if major < MIN_MAJOR:
            continue
        cached = conn.execute(
            "SELECT COUNT(*) FROM releases WHERE series LIKE ?",
            (f"{major}.%",),
        ).fetchone()[0]
        if cached and (refetch_majors is None or major not in refetch_majors):
            continue
        try:
            listing = fetch_major_listing(major)
        except Exception as exc:  # noqa: BLE001 - network robustness
            stats.setdefault("errors", []).append(f"v{major}.x listing: {exc}")
            continue
        stats["listings_fetched"].append(major)
        for version, date in listing.items():
            # releases.json is authoritative for current releases (EOL flags);
            # keep its row if we already have one.
            if version in rows:
                continue
            rows[version] = (version, series_of(version), date, None, 0)

    conn.executemany(
        "INSERT INTO releases(version, series, released_at, moniker, eol)"
        " VALUES (?, ?, ?, ?, ?)"
        " ON CONFLICT(version) DO UPDATE SET"
        "   released_at=excluded.released_at, moniker=COALESCE(excluded.moniker, releases.moniker),"
        "   eol=CASE WHEN excluded.eol=1 THEN 1 ELSE releases.eol END",
        list(rows.values()),
    )
    conn.commit()
    stats["releases_upserted"] = len(rows)
    return stats


def active_series(conn) -> dict:
    """Map of active series -> info, derived from the releases table.

    A series is active when its newest release carries a moniker and eol=0
    (mainline / stable / longterm per kernel.org)."""
    rows = conn.execute(
        "SELECT series, version, released_at, moniker, eol FROM releases WHERE moniker IS NOT NULL"
    ).fetchall()
    latest: dict[str, tuple] = {}
    for series, version, released_at, moniker, eol in rows:
        cur = latest.get(series)
        if cur is None or _version_key(version) > _version_key(cur[1]):
            latest[series] = (series, version, released_at, moniker, eol)
    out = {}
    for series, (_s, version, released_at, moniker, eol) in latest.items():
        if not eol:
            out[series] = {
                "latest": version,
                "latest_date": released_at,
                "moniker": moniker,
            }
    return out


def _version_key(version: str):
    from .versions import KernelVersion

    return KernelVersion.parse(version).components
