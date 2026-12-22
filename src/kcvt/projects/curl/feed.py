"""curl's vulnerability feed: https://curl.se/docs/vuln.json (OSV schema).

One HTTP GET returns the whole database - every vulnerability curl has
published, back to CVE-2000-0973 - as an OSV-format JSON list.  Each record
states its own dates (``published``/``modified``), its severity rating, and
- the part the dashboard runs on - SEMVER ``introduced``/``fixed`` event
pairs that read exactly like the kernel's dyads: one CVE fixes in several
maintained minor trains (8.14.4, 8.16.3, 8.20.3, 8.24.0).  GIT ranges carry
the fixing commits (the analog of the kernel's ``.sha1`` files).

Because the feed is a full snapshot with per-record dates, there is no
history to walk: fetch, parse, diff against the stored ``modified`` dates.
"""

from __future__ import annotations

import json
import os
import re
import urllib.request
from dataclasses import dataclass
from typing import Optional

from ...core.model import CveRecord, FixRange, id_year

FEED_URL = "https://curl.se/docs/vuln.json"

_FRACTION = re.compile(r"\.\d+")


@dataclass
class FeedItem:
    record: CveRecord
    published_at: Optional[str]
    modified_at: Optional[str]


def fetch_raw(project_dir: str, timeout: int = 60) -> bytes:
    """GET the feed; the raw snapshot is cached for audit/debugging."""
    req = urllib.request.Request(
        FEED_URL, headers={"User-Agent": "kcvt/0.2 (+curl cve tracker)"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
    cache_dir = os.path.join(project_dir, "cache")
    os.makedirs(cache_dir, exist_ok=True)
    with open(os.path.join(cache_dir, "vuln.json"), "wb") as fh:
        fh.write(raw)
    return raw


def _iso(value: Optional[str]) -> Optional[str]:
    """Normalize "2026-12-09T08:00:00.00Z" to "2026-12-09T08:00:00+00:00"."""
    if not value:
        return None
    v = value.strip()
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    v = _FRACTION.sub("", v, count=1)
    return v


def _semver_ranges(events: list[dict]) -> list[FixRange]:
    """introduced/fixed event pairs -> FixRanges ("0" = unknown/absent)."""
    ranges: list[FixRange] = []
    introduced: Optional[str] = None
    for ev in events:
        if "introduced" in ev:
            introduced = ev["introduced"]
        elif "fixed" in ev:
            ranges.append(FixRange(introduced or "0", "", ev["fixed"], ""))
            introduced = None
        elif "last_affected" in ev:
            # OSV semantics: the named version is the last *affected* one; the
            # fixing release is not derivable, so record it as unfixed ("0")
            # rather than misattribute a fix.
            if introduced is not None:
                ranges.append(FixRange(introduced, "", "0", ""))
                introduced = None
    if introduced is not None:
        ranges.append(FixRange(introduced, "", "0", ""))
    return ranges


def _git_fix_commits(events: list[dict]) -> list[str]:
    return [ev["fixed"] for ev in events if "fixed" in ev]


def parse_feed(raw: bytes) -> tuple[list[FeedItem], list[str]]:
    """Parse the OSV list into FeedItems; (items, warnings)."""
    records = json.loads(raw.decode("utf-8"))
    items: list[FeedItem] = []
    warnings: list[str] = []
    for r in records:
        cve_id = (r.get("aliases") or [None])[0]
        if not cve_id or not str(cve_id).startswith("CVE-"):
            warnings.append(f"{r.get('id', '?')}: no CVE alias - skipped")
            continue
        ds = r.get("database_specific") or {}
        ranges: list[FixRange] = []
        fix_commits: list[str] = []
        for affected in r.get("affected") or []:
            for rng in affected.get("ranges") or []:
                events = rng.get("events") or []
                if rng.get("type") == "SEMVER":
                    ranges.extend(_semver_ranges(events))
                elif rng.get("type") == "GIT":
                    fix_commits.extend(_git_fix_commits(events))
        severity = str(ds.get("severity") or "").strip().upper() or None
        rec = CveRecord(
            cve_id=cve_id,
            state="published",
            id_year=id_year(cve_id),
            title=r.get("summary") or "",
            description=r.get("details") or "",
            cvss_severity=severity,
            fix_commits=fix_commits,
            ranges=ranges,
        )
        items.append(
            FeedItem(
                record=rec,
                published_at=_iso(r.get("published")),
                modified_at=_iso(r.get("modified")) or _iso(r.get("published")),
            )
        )
    return items, warnings
