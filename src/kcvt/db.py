"""SQLite storage: schema, loaders, snapshots.

The database is the tool's single state.  It holds:

* ``cves``          - one row per CVE (current parsed state + timeline dates
                      derived from the vulns.git history)
* ``cve_fixes``     - one row per dyad range (introduced/fixed per branch)
* ``releases``      - the kernel release calendar (see releases.py)
* ``record_changes``- per-CVE state/re revision events (published / updated /
                      rejected), used for revision tracking and status deltas
* ``snapshots``     - one row per update run: run metadata + a JSON aggregate
                      payload for freshness and what-knew-when comparison
* ``meta``          - key/value state (last vulns.git HEAD, schema version...)

Time series for trends are always recomputed from cve_fixes + releases +
cves.published_at; snapshots are audit points, not the trend x-axis, so
irregular update cadences are harmless by design.
"""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from typing import Iterable, Optional

from .records import CveRecord

SCHEMA_VERSION = "1"

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS meta(
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cves(
  cve_id TEXT PRIMARY KEY,
  id_year INTEGER NOT NULL,
  state TEXT NOT NULL DEFAULT 'published',
  title TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  cvss_vector TEXT,
  cvss_score REAL,
  cvss_severity TEXT,
  program_files TEXT NOT NULL DEFAULT '[]',
  fix_commits TEXT NOT NULL DEFAULT '[]',
  published_at TEXT,
  rejected_at TEXT,
  last_changed_at TEXT,
  n_ranges INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_cves_year ON cves(id_year);
CREATE INDEX IF NOT EXISTS idx_cves_state ON cves(state);

CREATE TABLE IF NOT EXISTS cve_fixes(
  cve_id TEXT NOT NULL,
  introduced_version TEXT NOT NULL,
  introduced_commit TEXT NOT NULL,
  fixed_version TEXT NOT NULL,
  fixed_commit TEXT NOT NULL,
  PRIMARY KEY(cve_id, introduced_version, introduced_commit, fixed_version, fixed_commit)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_fixes_fixed ON cve_fixes(fixed_version);
CREATE INDEX IF NOT EXISTS idx_fixes_introduced ON cve_fixes(introduced_version);

CREATE TABLE IF NOT EXISTS releases(
  version TEXT PRIMARY KEY,
  series TEXT NOT NULL,
  released_at TEXT,
  moniker TEXT,
  eol INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_releases_series ON releases(series);

CREATE TABLE IF NOT EXISTS record_changes(
  cve_id TEXT NOT NULL,
  changed_at TEXT NOT NULL,
  change TEXT NOT NULL,
  PRIMARY KEY(cve_id, changed_at, change)
);

CREATE TABLE IF NOT EXISTS snapshots(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  taken_at TEXT NOT NULL,
  head TEXT,
  new_cves INTEGER,
  updated_cves INTEGER,
  rejected_cves INTEGER,
  payload TEXT NOT NULL
);
"""


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def connect(data_dir: str) -> sqlite3.Connection:
    os.makedirs(data_dir, exist_ok=True)
    conn = sqlite3.connect(os.path.join(data_dir, "kcvt.db"))
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    set_meta(conn, "schema_version", SCHEMA_VERSION)
    return conn


def db_path(data_dir: str) -> str:
    return os.path.join(data_dir, "kcvt.db")


def get_meta(conn: sqlite3.Connection, key: str, default: Optional[str] = None) -> Optional[str]:
    row = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def set_meta(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO meta(key, value) VALUES(?, ?)"
        " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, value),
    )
    conn.commit()


def load_records(
    conn: sqlite3.Connection, records: Iterable[CveRecord]
) -> dict:
    """Upsert parsed records (and their dyad ranges) into the database."""
    stats = {"loaded": 0, "ranges": 0, "warnings": 0}
    cve_rows = []
    fix_rows = []
    for rec in records:
        stats["loaded"] += 1
        stats["ranges"] += len(rec.ranges)
        if rec.warnings:
            stats["warnings"] += len(rec.warnings)
        cve_rows.append(
            (
                rec.cve_id,
                rec.id_year,
                rec.state,
                rec.title,
                rec.description,
                rec.cvss_vector,
                rec.cvss_score,
                rec.cvss_severity,
                json.dumps(rec.program_files),
                json.dumps(rec.fix_commits),
                # published_at/rejected_at/last_changed_at filled by timeline
                None,
                None,
                None,
                len(rec.ranges),
            )
        )
        for r in rec.ranges:
            fix_rows.append(
                (
                    rec.cve_id,
                    r.introduced_version,
                    r.introduced_commit,
                    r.fixed_version,
                    r.fixed_commit,
                )
            )

    conn.executemany(
        """INSERT INTO cves(cve_id, id_year, state, title, description,
             cvss_vector, cvss_score, cvss_severity, program_files, fix_commits,
             published_at, rejected_at, last_changed_at, n_ranges)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(cve_id) DO UPDATE SET
             id_year=excluded.id_year, state=excluded.state, title=excluded.title,
             description=excluded.description, cvss_vector=excluded.cvss_vector,
             cvss_score=excluded.cvss_score, cvss_severity=excluded.cvss_severity,
             program_files=excluded.program_files, fix_commits=excluded.fix_commits,
             n_ranges=excluded.n_ranges""",
        cve_rows,
    )
    if fix_rows:
        cve_ids = {r[0] for r in fix_rows}
        conn.executemany(
            "DELETE FROM cve_fixes WHERE cve_id=?", [(c,) for c in cve_ids]
        )
        conn.executemany(
            "INSERT OR REPLACE INTO cve_fixes"
            "(cve_id, introduced_version, introduced_commit, fixed_version, fixed_commit)"
            " VALUES(?,?,?,?,?)",
            fix_rows,
        )
    conn.commit()
    return stats


def record_change(conn: sqlite3.Connection, cve_id: str, changed_at: str, change: str) -> None:
    conn.execute(
        "INSERT OR IGNORE INTO record_changes(cve_id, changed_at, change) VALUES(?,?,?)",
        (cve_id, changed_at, change),
    )


def set_timeline(
    conn: sqlite3.Connection,
    cve_id: str,
    published_at: Optional[str] = None,
    rejected_at: Optional[str] = None,
    last_changed_at: Optional[str] = None,
) -> None:
    """Update the timeline columns of a CVE row (None means 'leave as-is').

    Callers pass dates derived from the walk range they just processed, so
    unconditional assignment is correct for both backfill (full range) and
    incremental (new commits only) runs.
    """
    assignments, params = [], []
    if published_at is not None:
        assignments.append("published_at=?")
        params.append(published_at)
    if rejected_at is not None:
        assignments.append("rejected_at=?")
        params.append(rejected_at)
    if last_changed_at is not None:
        assignments.append("last_changed_at=?")
        params.append(last_changed_at)
    if not assignments:
        return
    conn.execute(
        f"UPDATE cves SET {', '.join(assignments)} WHERE cve_id=?",
        (*params, cve_id),
    )


def snapshot_payload(conn: sqlite3.Connection, cna_from_year: int) -> dict:
    """Compact aggregate payload for one snapshot row."""
    payload: dict = {"cna_from_year": cna_from_year}

    row = conn.execute(
        "SELECT COUNT(*) n FROM cves WHERE state='published' AND id_year >= ?",
        (cna_from_year,),
    ).fetchone()
    payload["cna_published"] = row["n"]

    row = conn.execute(
        "SELECT COUNT(*) n FROM cves WHERE state='rejected' AND id_year >= ?",
        (cna_from_year,),
    ).fetchone()
    payload["cna_rejected"] = row["n"]

    row = conn.execute(
        "SELECT COUNT(*) n FROM cves WHERE cvss_score IS NOT NULL AND state='published'"
        " AND id_year >= ?",
        (cna_from_year,),
    ).fetchone()
    payload["cna_scored"] = row["n"]

    payload["by_year"] = {
        str(y): n
        for y, n in conn.execute(
            "SELECT id_year, COUNT(*) FROM cves WHERE state='published'"
            " GROUP BY id_year ORDER BY id_year"
        ).fetchall()
    }

    payload["series_totals"] = {
        s: n
        for s, n in conn.execute(
            """SELECT r.series series, COUNT(DISTINCT f.cve_id) n
               FROM cve_fixes f JOIN releases r ON f.fixed_version = r.version
               JOIN cves c ON c.cve_id = f.cve_id
               WHERE c.state='published' AND c.id_year >= ?
               GROUP BY r.series ORDER BY r.series""",
            (cna_from_year,),
        ).fetchall()
    }
    return payload


def take_snapshot(
    conn: sqlite3.Connection,
    head: Optional[str],
    new_cves: int,
    updated_cves: int,
    rejected_cves: int,
    payload: dict,
) -> int:
    cur = conn.execute(
        "INSERT INTO snapshots(taken_at, head, new_cves, updated_cves, rejected_cves, payload)"
        " VALUES(?,?,?,?,?,?)",
        (
            utcnow_iso(),
            head,
            new_cves,
            updated_cves,
            rejected_cves,
            json.dumps(payload),
        ),
    )
    conn.commit()
    return cur.lastrowid


def last_snapshot(conn: sqlite3.Connection) -> Optional[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM snapshots ORDER BY id DESC LIMIT 1"
    ).fetchone()
