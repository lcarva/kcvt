"""Canonical CVE record model shared by every project adapter.

All ingestion pipelines - the kernel's vulns.git file sets, curl's OSV
feed, the Kubernetes official CVE feed - parse their sources into this one
shape, and ``db.load_records`` stores it unchanged.  ``FixRange`` is the
unit of fix attribution: one introduced/fixed version pair on one branch,
optionally with the identifying git commits (the kernel's dyads and curl's
GIT ranges carry them; the Kubernetes feed does not).

``published_at`` / ``rejected_at`` / ``last_changed_at`` live in the
database, not here: the kernel mines them from git history
(``set_timeline``), the feeds state them per record and their loaders call
``set_timeline`` too.  Keeping dates out of the record keeps the model the
minimum every source can produce.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class FixRange:
    """One introduced/fixed version pair (the kernel calls it a dyad)."""

    introduced_version: str
    introduced_commit: str
    fixed_version: str
    fixed_commit: str


@dataclass
class CveRecord:
    cve_id: str
    state: str  # "published" | "rejected" (current source state)
    id_year: int
    title: str = ""
    description: str = ""
    cvss_vector: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_severity: Optional[str] = None
    program_files: list[str] = field(default_factory=list)
    fix_commits: list[str] = field(default_factory=list)
    ranges: list[FixRange] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def id_year(cve_id: str) -> int:
    return int(cve_id.split("-")[1])
