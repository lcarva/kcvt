"""The index page: one landing page linking every project dashboard.

A single ``index.html`` next to the per-project directories, in the same
visual language as the dashboards: one row per registered project with its
freshness badge, in-era CVE count and a link to its
``<project>/dashboard.html``.  Cross-project overlaid charts are a
deliberate non-goal - a ~20k-CVE kernel and a ~100-CVE Kubernetes would
make one shared axis meaningless - so the index summarizes instead.
"""

from __future__ import annotations

import html
import os
import sqlite3
from datetime import date, datetime

from . import db

CSS = """
:root { --bg:#f8fafc; --card:#fff; --ink:#111827; --muted:#6b7280; --line:#e5e7eb; }
* { box-sizing: border-box; }
body { font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
       margin: 0; background: var(--bg); color: var(--ink); }
.wrap { max-width: 1060px; margin: 0 auto; padding: 20px 16px 60px; }
header h1 { font-size: 22px; margin: 8px 0 2px; }
.sub { color: var(--muted); font-size: 13px; margin-bottom: 18px; }
table { border-collapse: collapse; width: 100%; background: var(--card);
        border: 1px solid var(--line); border-radius: 12px; overflow: hidden; }
th, td { text-align: left; padding: 12px 16px; border-bottom: 1px solid var(--line);
         font-size: 14px; }
th { color: var(--muted); font-size: 12px; text-transform: uppercase;
     letter-spacing: 0.04em; background: #f1f5f9; }
tr:last-child td { border-bottom: none; }
.badge { display:inline-block; padding:2px 10px; border-radius:999px; font-size:12px; font-weight:600; }
.badge.ok { background:#dcfce7; color:#166534; }
.badge.stale { background:#fef3c7; color:#92400e; }
.badge.none { background:#f1f5f9; color:var(--muted); }
a { color: #2563eb; text-decoration: none; font-weight: 600; }
a:hover { text-decoration: underline; }
.n { font-variant-numeric: tabular-nums; }
code { font-size: 12px; background:#f1f5f9; padding:1px 6px; border-radius:6px; }
footer { color: var(--muted); font-size:12px; margin-top:26px; line-height:1.6; }
"""


def project_status(project_dir: str) -> dict | None:
    """Freshness + counts for one project's database, or None if absent."""
    path = db.db_path(project_dir)
    if not os.path.exists(path):
        return None
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    try:
        snap = None
        try:
            snap = conn.execute(
                "SELECT * FROM snapshots ORDER BY id DESC LIMIT 1"
            ).fetchone()
        except sqlite3.OperationalError:
            pass  # database exists but no tables yet
        if snap is None:
            return None
        published = conn.execute(
            "SELECT COUNT(*) FROM cves WHERE state='published'"
        ).fetchone()[0]
        return {
            "as_of": (snap["taken_at"] or "")[:10],
            "head": (snap["head"] or "")[:12],
            "published": published,
        }
    except sqlite3.OperationalError:
        return None
    finally:
        conn.close()


def render_index(data_dir: str, projects) -> str:
    """Write ``<data-dir>/index.html``; returns its path."""
    rows = []
    today = date.today()
    for p in projects:
        project_dir = os.path.join(data_dir, p.id)
        status = project_status(project_dir)
        has_dashboard = os.path.exists(os.path.join(project_dir, "dashboard.html"))
        if status is None:
            badge = '<span class="badge none">no data yet</span>'
            cells = (
                f"<td>{badge}</td><td>—</td><td>—</td>"
                f"<td>run <code>kcvt update --project {p.id}</code></td>"
            )
        else:
            try:
                as_of = datetime.fromisoformat(status["as_of"]).date()
            except ValueError:
                as_of = today
            age = (today - as_of).days
            badge = (
                f'<span class="badge {"ok" if age <= 3 else "stale"}">'
                f"data as of {status['as_of']}"
                + (f" ({age}d old)" if age > 3 else "")
                + "</span>"
            )
            link = (
                f'<a href="{p.id}/dashboard.html">open dashboard</a>'
                if has_dashboard
                else "render with kcvt dashboard"
            )
            cells = (
                f"<td>{badge}</td>"
                f'<td class="n">{status["published"]:,} CVEs</td>'
                f'<td class="n">{html.escape(status["head"])}</td>'
                f"<td>{link}</td>"
            )
        rows.append(
            f"<tr><td><strong>{html.escape(p.label)}</strong>"
            f'<br><span style="color:var(--muted);font-size:12px">'
            f"{html.escape(p.source_label)}</span></td>{cells}</tr>"
        )

    page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>kcvt — CVE dashboards</title>
<style>{CSS}</style>
</head><body><div class="wrap">
<header>
  <h1>CVE dashboards</h1>
  <div class="sub">per-series CVE fix trends, one dashboard per project</div>
</header>
<table>
<tr><th>project</th><th>freshness</th><th>in-era CVEs</th><th>source @</th><th></th></tr>
{"".join(rows)}
</table>
<footer>
  kcvt — multi-project CVE tracker. Refresh with <code>kcvt update</code>
  (all projects) or <code>kcvt update --project &lt;id&gt;</code>.
</footer>
</div></body></html>"""

    out = os.path.join(data_dir, "index.html")
    os.makedirs(data_dir, exist_ok=True)
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(page)
    return out
