"""The per-project adapter contract.

Everything project-specific lives behind this interface; the generic
runner (``core.update``) and the dashboard/trends layers only ever see it:

* ``fetch(project_dir, conn)`` - bring ``cves``/``cve_fixes`` up to date
  from the project's source and return a result dict:
  ``head`` (source version id: a git sha or a feed digest), ``up_to_date``,
  ``new_cves`` / ``updated_cves`` / ``rejected_cves``, and ``detail`` (a
  list of human-readable status lines).  Must be idempotent and
  gap-agnostic: first run backfills, later runs cost proportionally to
  what changed upstream.
* ``refresh_calendar(conn)`` - fill the ``releases`` table; returns a
  stats dict that must carry a human ``summary`` string.
* ``active_series(conn)`` - which series the dashboard charts:
  ``{series: {latest, latest_date, moniker}}``.
* ``version_key(version)`` - an orderable key for version sorting.
* ``series_of(version)`` - the branch/series a version belongs to.

Plus the presentation attributes the dashboard needs: ``label``,
``heading``, ``page_title``, ``source_label``, ``severities`` (the
severity-filter buckets), ``era_from_year`` / ``era_start`` /
``era_adjective`` (what counts as in-era), ``chart_subject`` (the prefix of
each chart title), ``severity_note(head)``, and ``footer``.
"""

from __future__ import annotations

import sqlite3
from datetime import date
from typing import Callable


class Project:
    """Base class documenting the adapter contract (never instantiated)."""

    id: str = "?"
    label: str = "?"
    page_title: str = "CVE dashboard"
    heading: str = "CVEs per release"
    source_label: str = ""
    chart_subject: str = "All active series"
    era_from_year: int = 0
    era_start: date = date.min
    era_adjective: str = ""  # e.g. "CNA-era "; "" when all history is in
    severities: list[str] = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNSCORED"]
    footer: str = ""
    # active-series window for GitHub-calendar projects; None = flag-based
    active_within_days: int | None = None
    version_key: Callable[[str], object] = staticmethod(lambda v: v)
    series_of: Callable[[str], str] = staticmethod(lambda v: v)

    # ------------------------------------------------------------------ data

    def fetch(self, project_dir: str, conn: sqlite3.Connection) -> dict:
        raise NotImplementedError

    def refresh_calendar(self, conn: sqlite3.Connection) -> dict:
        raise NotImplementedError

    def active_series(self, conn: sqlite3.Connection) -> dict:
        if self.active_within_days is not None:
            from .github import window_active_series

            return window_active_series(conn, self.active_within_days)
        raise NotImplementedError

    # ---------------------------------------------------------- presentation

    def severity_note(self, head: dict) -> str:
        raise NotImplementedError
