"""SQLite storage: schema, loaders, snapshots.

The database is the tool's single state, one per project under
``<data-dir>/<project>/``.  It holds:

* ``cves``          - one row per CVE (current parsed state + timeline dates
                      derived from the source's publication record)
* ``cve_fixes``     - one row per fix range (introduced/fixed per branch)
* ``releases``      - the project's release calendar (see each project's
                      releases module)
* ``snapshots``     - one row per update run (run metadata, for freshness and
                      what-knew-when comparison)
* ``meta``          - key/value state (last source head, schema version...)

Dashboard time series are always recomputed from cve_fixes + releases +
cves.published_at; snapshots are audit points, not the trend x-axis, so
irregular update cadences are harmless by design.
"""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from typing import Iterable, Optional

from .model import CveRecord

SCHEMA_VERSION = "2"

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

CREATE TABLE IF NOT EXISTS snapshots(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  taken_at TEXT NOT NULL,
  head TEXT,
  new_cves INTEGER,
  updated_cves INTEGER,
  rejected_cves INTEGER
);
"""


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def connect(data_dir: str) -> sqlite3.Connection:
    os.makedirs(data_dir, exist_ok=True)
    path = os.path.join(data_dir, "kcvt.db")
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    try:
        existing = conn.execute(
            "SELECT value FROM meta WHERE key='schema_version'"
        ).fetchone()
    except sqlite3.OperationalError:
        existing = None  # fresh database, no tables yet
    if existing and existing["value"] != SCHEMA_VERSION:
        conn.close()
        raise SystemExit(
            f"{path} was built by an older kcvt (schema version "
            f"{existing['value']}, this kcvt expects {SCHEMA_VERSION})."
            " Delete it and run 'kcvt update' to rebuild - everything is"
            " recomputable from the project's source."
        )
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
    """Upsert parsed records (and their fix ranges) into the database."""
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


def set_timeline(
    conn: sqlite3.Connection,
    cve_id: str,
    published_at: Optional[str] = None,
    rejected_at: Optional[str] = None,
    last_changed_at: Optional[str] = None,
) -> None:
    """Update the timeline columns of a CVE row (None means 'leave as-is').

    Callers pass dates derived from the walk or feed they just processed, so
    unconditional assignment is correct for both backfill (full range) and
    incremental (new items only) runs.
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


def take_snapshot(
    conn: sqlite3.Connection,
    head: Optional[str],
    new_cves: int,
    updated_cves: int,
    rejected_cves: int,
) -> int:
    cur = conn.execute(
        "INSERT INTO snapshots(taken_at, head, new_cves, updated_cves, rejected_cves)"
        " VALUES(?,?,?,?,?)",
        (
            utcnow_iso(),
            head,
            new_cves,
            updated_cves,
            rejected_cves,
        ),
    )
    conn.commit()
    return cur.lastrowid


def last_snapshot(conn: sqlite3.Connection) -> Optional[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM snapshots ORDER BY id DESC LIMIT 1"
    ).fetchone()
