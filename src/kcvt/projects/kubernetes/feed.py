"""Kubernetes' official CVE feed: the SRC's announcement record.

https://kubernetes.io/docs/reference/issues-security/official-cve-feed/
index.json is a JSON Feed maintained by the Kubernetes Security Response
Committee: one item per announced CVE (2017 -> today), each with a summary,
a ``date_published`` and the full advisory text (the GitHub issue body).
It refreshes within minutes-to-hours of an announcement.

The feed carries no structured version data - fix attribution comes from
``fixes.py``'s extraction over the advisory text.  Items naming
sub-projects (ingress-nginx, Cluster API providers, CSI drivers, the
language clients, ...) are skipped wholesale per the core-only scope;
items that survive but yield no parseable fix version are kept for
headline counts, unattributed.
"""

from __future__ import annotations

import json
import os
import re
import urllib.request
from dataclasses import dataclass
from typing import Optional

from ...core.model import CveRecord, FixRange, id_year
from . import fixes

FEED_URL = (
    "https://kubernetes.io/docs/reference/issues-security/"
    "official-cve-feed/index.json"
)

_FRACTION = re.compile(r"\.\d+")


@dataclass
class FeedItem:
    record: CveRecord
    published_at: Optional[str]
    modified_at: Optional[str]


@dataclass
class FeedStats:
    items: int = 0
    core_kept: int = 0
    subproject_skipped: int = 0
    unattributed: int = 0

    @property
    def summary(self) -> str:
        return (
            f"{self.items} items — {self.core_kept} core kept, "
            f"{self.subproject_skipped} sub-project skipped, "
            f"{self.unattributed} core without a parseable fix version"
        )


def fetch_raw(project_dir: str, timeout: int = 60) -> bytes:
    """GET the feed; the raw snapshot is cached for audit/debugging."""
    req = urllib.request.Request(
        FEED_URL, headers={"User-Agent": "kcvt/0.2 (+kubernetes cve tracker)"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
    cache_dir = os.path.join(project_dir, "cache")
    os.makedirs(cache_dir, exist_ok=True)
    with open(os.path.join(cache_dir, "feed.json"), "wb") as fh:
        fh.write(raw)
    return raw


def _iso(value: Optional[str]) -> Optional[str]:
    """Normalize "2026-12-08T16:28:27Z" to "+00:00" offsets Python 3.10 can parse."""
    if not value:
        return None
    v = value.strip()
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    v = _FRACTION.sub("", v, count=1)
    return v


def parse_feed(raw: bytes) -> tuple[list[FeedItem], FeedStats, list[str]]:
    """Parse the JSON Feed into core-only FeedItems; (items, stats, warnings)."""
    data = json.loads(raw.decode("utf-8"))
    items: list[FeedItem] = []
    warnings: list[str] = []
    stats = FeedStats()

    for entry in data.get("items") or []:
        stats.items += 1
        cve_id = (entry.get("id") or "").strip()
        text = (entry.get("content_text") or "").replace("\r\n", "\n")
        published = _iso(entry.get("date_published"))
        if not cve_id.startswith("CVE-"):
            warnings.append(f"item without a CVE id: {entry.get('url', '?')}")
            continue
        if not published:
            warnings.append(f"{cve_id}: no date_published - skipped")
            continue
        if fixes.is_subproject(text):
            stats.subproject_skipped += 1
            continue
        stats.core_kept += 1

        fix_versions = fixes.extract_fixed_versions(text)
        vector, score, severity = fixes.extract_cvss(text)
        if not fix_versions:
            stats.unattributed += 1
        rec = CveRecord(
            cve_id=cve_id,
            state="published",
            id_year=id_year(cve_id),
            title=(entry.get("summary") or "").strip(),
            description=text,
            cvss_vector=vector,
            cvss_score=score,
            cvss_severity=severity,
            ranges=[FixRange("0", "", v, "") for v in fix_versions],
        )
        items.append(
            FeedItem(record=rec, published_at=published, modified_at=published)
        )
    return items, stats, warnings
