"""kcvt - Linux kernel CVE tracker.

Tracks CVEs per Linux kernel release from the kernel.org CNA's official
``vulns.git`` repository (https://git.kernel.org/pub/scm/linux/security/vulns.git),
with on-demand refresh and a single-file HTML dashboard of per-series CVE
fix trends.

Zero external dependencies: Python standard library only.
"""

__version__ = "0.1.0"
