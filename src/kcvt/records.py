"""Parse CVE record file-sets from a vulns.git working tree.

Each published CVE has a file set under ``cve/published/<year>/`` (rejected
ones under ``cve/rejected/<year>/``):

* ``CVE-YYYY-NNNNNN.json``  - CVE JSON 5 record (description, title, CVSS,
  program files, affected ranges)
* ``CVE-YYYY-NNNNNN.dyad``  - machine-readable per-branch
  ``introduced:commit:fixed:commit`` pairs; ``0`` means unknown/absent
* ``CVE-YYYY-NNNNNN.sha1``  - the upstream fixing commit(s), one per line
* ``CVE-YYYY-NNNNNN.cvss``  - optional CVSS v3.1 vector + reasoning
  (first line: ``<org-uuid> CVSS:3.1/...``)

The parser is deliberately defensive: missing optional files are fine,
malformed lines are skipped with a warning, and a missing ``.json`` (the only
required file) still yields a record from whatever files exist.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Optional

PUBLISHED_SUBDIR = os.path.join("cve", "published")
REJECTED_SUBDIR = os.path.join("cve", "rejected")


class ParseWarning(Exception):
    """Non-fatal parse problem; the caller may collect these."""


@dataclass
class DyadRange:
    introduced_version: str
    introduced_commit: str
    fixed_version: str
    fixed_commit: str


@dataclass
class CveRecord:
    cve_id: str
    state: str  # "published" | "rejected" (current location in the tree)
    id_year: int
    title: str = ""
    description: str = ""
    cvss_vector: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_severity: Optional[str] = None
    program_files: list[str] = field(default_factory=list)
    fix_commits: list[str] = field(default_factory=list)
    ranges: list[DyadRange] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def id_year(cve_id: str) -> int:
    return int(cve_id.split("-")[1])


def _record_dir(vulns_root: str, cve_id: str) -> Optional[tuple[str, str]]:
    """Locate the directory holding this CVE's files: (subdir, path)."""
    year = str(id_year(cve_id))
    for subdir, state in ((PUBLISHED_SUBDIR, "published"), (REJECTED_SUBDIR, "rejected")):
        path = os.path.join(vulns_root, subdir, year)
        if os.path.exists(os.path.join(path, f"{cve_id}.dyad")) or os.path.exists(
            os.path.join(path, f"{cve_id}.json")
        ):
            return state, path
    return None


def parse_dyad(text: str, cve_id: str) -> tuple[list[DyadRange], list[str]]:
    ranges: list[DyadRange] = []
    warnings: list[str] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) != 4:
            warnings.append(f"{cve_id}.dyad:{lineno}: bad line {line!r}")
            continue
        ranges.append(
            DyadRange(
                introduced_version=parts[0].strip(),
                introduced_commit=parts[1].strip(),
                fixed_version=parts[2].strip(),
                fixed_commit=parts[3].strip(),
            )
        )
    return ranges, warnings


def parse_cvss_file(text: str, cve_id: str) -> tuple[Optional[str], list[str]]:
    """Return the CVSS vector from a .cvss file (first line, second field)."""
    warnings = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) != 2 or not fields[1].startswith("CVSS:"):
            warnings.append(f"{cve_id}.cvss:{lineno}: unexpected first line {line!r}")
            return None, warnings
        return fields[1], warnings
    return None, warnings  # empty file


def parse_record(vulns_root: str, cve_id: str) -> Optional[CveRecord]:
    """Parse one CVE's complete file set from the working tree.

    Returns None if the CVE cannot be found at all.
    """
    located = _record_dir(vulns_root, cve_id)
    if located is None:
        return None
    state, path = located

    rec = CveRecord(cve_id=cve_id, state=state, id_year=id_year(cve_id))

    # ---- .json (required in practice; degrade gracefully if absent)
    json_path = os.path.join(path, f"{cve_id}.json")
    if os.path.exists(json_path):
        try:
            with open(json_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (json.JSONDecodeError, OSError) as exc:
            rec.warnings.append(f"{cve_id}.json: {exc}")
            data = None
        if data:
            cna = data.get("containers", {}).get("cna", {})
            rec.title = cna.get("title", "")
            desc = cna.get("descriptions") or []
            if desc and isinstance(desc[0].get("value"), str):
                rec.description = desc[0]["value"]
            # CVSS from the json metrics (present when the CNA scored it)
            metrics = cna.get("metrics") or []
            for m in metrics:
                cv = m.get("cvssV3_1")
                if cv:
                    rec.cvss_vector = cv.get("vectorString")
                    rec.cvss_score = cv.get("baseScore")
                    rec.cvss_severity = cv.get("baseSeverity")
                    break
            # programFiles may appear in any affected block
            for affected in cna.get("affected", []):
                files = affected.get("programFiles") or []
                if files:
                    rec.program_files = list(files)
                    break
    else:
        rec.warnings.append(f"{cve_id}: no .json file found")

    # ---- .cvss overrides/supplements the json metrics
    cvss_path = os.path.join(path, f"{cve_id}.cvss")
    if os.path.exists(cvss_path):
        try:
            with open(cvss_path, "r", encoding="utf-8") as fh:
                vector, warns = parse_cvss_file(fh.read(), cve_id)
            rec.warnings.extend(warns)
            if vector and not rec.cvss_vector:
                rec.cvss_vector = vector
        except OSError as exc:
            rec.warnings.append(f"{cve_id}.cvss: {exc}")

    # ---- .dyad
    dyad_path = os.path.join(path, f"{cve_id}.dyad")
    if os.path.exists(dyad_path):
        try:
            with open(dyad_path, "r", encoding="utf-8") as fh:
                rec.ranges, warns = parse_dyad(fh.read(), cve_id)
            rec.warnings.extend(warns)
        except OSError as exc:
            rec.warnings.append(f"{cve_id}.dyad: {exc}")
    else:
        rec.warnings.append(f"{cve_id}: no .dyad file found")

    # ---- .sha1
    sha1_path = os.path.join(path, f"{cve_id}.sha1")
    if os.path.exists(sha1_path):
        try:
            with open(sha1_path, "r", encoding="utf-8") as fh:
                rec.fix_commits = [
                    ln.strip()
                    for ln in fh.read().splitlines()
                    if ln.strip() and not ln.startswith("#")
                ]
        except OSError as exc:
            rec.warnings.append(f"{cve_id}.sha1: {exc}")

    return rec


def iter_cve_ids(vulns_root: str, state: str = "published") -> set[str]:
    """All CVE ids present in the tree for the given state directory.

    Scans both ``.dyad`` and ``.json`` files: rejected records sometimes
    carry a ``.json`` without a ``.dyad``, and placeholder-only ids (rejected
    straight from reserved, never published) have neither and are skipped.
    """
    subdir = PUBLISHED_SUBDIR if state == "published" else REJECTED_SUBDIR
    base = os.path.join(vulns_root, subdir)
    ids: set[str] = set()
    if not os.path.isdir(base):
        return ids
    for year in os.listdir(base):
        yeardir = os.path.join(base, year)
        if not os.path.isdir(yeardir):
            continue
        for name in os.listdir(yeardir):
            for suffix in (".dyad", ".json"):
                if name.endswith(suffix):
                    ids.add(name[: -len(suffix)])
    return ids
