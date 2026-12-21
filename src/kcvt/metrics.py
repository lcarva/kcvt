"""Per-release metrics: fixed-in, affecting, introduced-in.

These mirror the CNA's own ``strak`` semantics (see kcvt/versions.py):

* ``fixed_in(V)``      - CVEs whose fix shipped in release V (``strak --fixed V``)
* ``affecting(V)``     - CVEs release V is/was vulnerable to (``strak vV``)
* ``introduced_in(V)`` - CVEs whose bug first appeared in release V

All queries default to the CNA era (CVE id year >= 2024); ``--all-years``
includes the GSD-backfilled 2019-2023 ids for inspection.  Rejected CVEs are
always excluded.
"""

from __future__ import annotations

import sqlite3
from typing import Optional

from .versions import KernelVersion, cve_affects, is_ancestor


def _era_clause(cna_from_year: int, all_years: bool) -> tuple[str, list]:
    if all_years:
        return "", []
    return " AND c.id_year >= ?", [cna_from_year]


def _state_clause() -> str:
    return " AND c.state = 'published'"


def fixed_in(
    conn: sqlite3.Connection,
    version: str,
    cna_from_year: int = 2024,
    all_years: bool = False,
) -> list[dict]:
    era, params = _era_clause(cna_from_year, all_years)
    rows = conn.execute(
        f"""SELECT DISTINCT f.cve_id, c.title, c.cvss_score, c.cvss_severity,
                    c.published_at, c.program_files
            FROM cve_fixes f JOIN cves c ON c.cve_id = f.cve_id
            WHERE f.fixed_version = ?{_state_clause()}{era}
            ORDER BY c.published_at""",
        [version, *params],
    ).fetchall()
    return [dict(r) for r in rows]


def introduced_in(
    conn: sqlite3.Connection,
    version: str,
    cna_from_year: int = 2024,
    all_years: bool = False,
) -> list[dict]:
    era, params = _era_clause(cna_from_year, all_years)
    rows = conn.execute(
        f"""SELECT DISTINCT f.cve_id, c.title, c.cvss_score, c.cvss_severity,
                    c.published_at, c.program_files
            FROM cve_fixes f JOIN cves c ON c.cve_id = f.cve_id
            WHERE f.introduced_version = ?{_state_clause()}{era}
            ORDER BY c.published_at""",
        [version, *params],
    ).fetchall()
    return [dict(r) for r in rows]


def _load_ranges(
    conn: sqlite3.Connection, cna_from_year: int, all_years: bool
) -> dict[str, list[tuple[str, str]]]:
    era, params = _era_clause(cna_from_year, all_years)
    rows = conn.execute(
        f"""SELECT f.cve_id, f.introduced_version, f.fixed_version
            FROM cve_fixes f JOIN cves c ON c.cve_id = f.cve_id
            WHERE 1=1{_state_clause()}{era}""",
        params,
    ).fetchall()
    ranges: dict[str, list[tuple[str, str]]] = {}
    for r in rows:
        ranges.setdefault(r["cve_id"], []).append(
            (r["introduced_version"], r["fixed_version"])
        )
    return ranges


def load_parsed_ranges(
    conn: sqlite3.Connection, cna_from_year: int = 2024, all_years: bool = False
) -> dict[str, list[tuple[KernelVersion, KernelVersion]]]:
    """Ranges with versions pre-parsed, for evaluating many test versions."""
    raw = _load_ranges(conn, cna_from_year, all_years)
    cache: dict[str, KernelVersion] = {}

    def kv(s: str) -> KernelVersion:
        v = cache.get(s)
        if v is None:
            v = KernelVersion.parse(s)
            cache[s] = v
        return v

    out: dict[str, list[tuple[KernelVersion, KernelVersion]]] = {}
    for cid, rs in raw.items():
        out[cid] = [(kv(i), kv(f)) for i, f in rs]
    return out


def affecting_parsed(
    version: str, parsed: dict[str, list[tuple[KernelVersion, KernelVersion]]]
) -> list[str]:
    """Fast multi-version variant of ``affecting`` using pre-parsed ranges."""
    test = KernelVersion.parse(version)
    hits = []
    for cid, rs in parsed.items():
        must_look = False
        for iv, fv in rs:
            if is_ancestor(iv, test):
                must_look = True
                if fv.is_empty():
                    continue
                if is_ancestor(fv, test):
                    must_look = False
                    break
        if must_look:
            hits.append(cid)
    return sorted(hits)


def affecting(
    conn: sqlite3.Connection,
    version: str,
    cna_from_year: int = 2024,
    all_years: bool = False,
    extra: Optional[dict[str, list[tuple[str, str]]]] = None,
) -> list[str]:
    """CVE ids that version V is vulnerable to (strak ``v<V>`` semantics).

    ``extra`` allows reusing precomputed ranges across multiple versions.
    """
    ranges = extra if extra is not None else _load_ranges(conn, cna_from_year, all_years)
    return sorted(cid for cid, rs in ranges.items() if cve_affects(version, rs))


def severity_breakdown(rows: list[dict]) -> dict[str, int]:
    out: dict[str, int] = {}
    for r in rows:
        key = r.get("cvss_severity") or "UNSCORED"
        out[key] = out.get(key, 0) + 1
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNSCORED"]
    return {k: out[k] for k in order if k in out} or out


def headline(
    conn: sqlite3.Connection, cna_from_year: int = 2024, all_years: bool = False
) -> dict:
    """Top-level counts for the summary command and dashboard header."""
    era, params = _era_clause(cna_from_year, all_years)
    out: dict = {}

    out["published_total"] = conn.execute(
        f"SELECT COUNT(*) FROM cves c WHERE 1=1{_state_clause()}{era}", params
    ).fetchone()[0]
    out["rejected_total"] = conn.execute(
        "SELECT COUNT(*) FROM cves WHERE state='rejected'"
        + ("" if all_years else " AND id_year >= ?"),
        ([] if all_years else [cna_from_year]),
    ).fetchone()[0]
    out["scored_total"] = conn.execute(
        f"SELECT COUNT(*) FROM cves c WHERE c.cvss_score IS NOT NULL{_state_clause()}{era}",
        params,
    ).fetchone()[0]

    out["by_year"] = [
        dict(r)
        for r in conn.execute(
            """SELECT id_year AS year,
                      SUM(state='published') AS published,
                      SUM(state='rejected') AS rejected
               FROM cves GROUP BY id_year ORDER BY id_year"""
        )
    ]

    out["by_severity"] = [
        dict(r)
        for r in conn.execute(
            f"""SELECT COALESCE(cvss_severity, 'UNSCORED') AS severity, COUNT(*) AS n
                FROM cves c WHERE 1=1{_state_clause()}{era}
                GROUP BY COALESCE(cvss_severity, 'UNSCORED')
                ORDER BY n DESC""",
            params,
        )
    ]

    # fixed-count per series (CVEs whose fix landed somewhere in the series)
    out["series_fixed"] = [
        dict(r)
        for r in conn.execute(
            f"""SELECT r.series AS series, COUNT(DISTINCT f.cve_id) AS n
                FROM cve_fixes f
                JOIN releases r ON r.version = f.fixed_version
                JOIN cves c ON c.cve_id = f.cve_id
                WHERE f.fixed_version != '0'{_state_clause()}{era}
                GROUP BY r.series
                ORDER BY n DESC""",
            params,
        )
    ]
    return out


def release_history(
    conn: sqlite3.Connection,
    series: str,
    cna_from_year: int = 2024,
    all_years: bool = False,
    limit: Optional[int] = None,
) -> list[dict]:
    """Per-point-release fixed counts for one series, oldest first."""
    # NB: the era placeholder appears (in SQL order) before the series
    # placeholder, hence the parameter order here.
    era_join, params = (
        ("", [series])
        if all_years
        else (" AND c.id_year >= ?", [cna_from_year, series])
    )
    rows = [
        dict(r)
        for r in conn.execute(
            f"""SELECT r.version AS version, r.released_at AS released_at,
                       COUNT(DISTINCT CASE WHEN c.cve_id IS NOT NULL THEN f.cve_id END) AS fixed
                FROM releases r
                LEFT JOIN cve_fixes f ON f.fixed_version = r.version
                LEFT JOIN cves c
                       ON c.cve_id = f.cve_id AND c.state='published'{era_join}
                WHERE r.series = ?
                GROUP BY r.version
                ORDER BY r.released_at""",
            params,
        ).fetchall()
    ]
    return rows[-limit:] if limit else rows
