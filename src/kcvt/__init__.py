"""kcvt — multi-project CVE tracker.

Per-series CVE fix trends and a self-contained HTML dashboard per
project, from each project's own authoritative source:

* **Linux kernel** — the kernel.org CNA's ``vulns.git``
* **Kubernetes** — the Security Response Committee's official CVE feed
* **curl** — curl.se's OSV-format vulnerability database

On-demand refresh (no scheduler shipped), one SQLite database per
project, zero external dependencies: Python standard library only.
"""

__version__ = "0.2.0"
