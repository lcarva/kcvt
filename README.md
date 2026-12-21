# kcvt — Linux kernel CVE tracker

Tracks CVEs per Linux kernel release from the kernel.org CNA's official
[`vulns.git`](https://git.kernel.org/pub/scm/linux/security/vulns.git)
repository, refreshes **on demand** (no scheduler shipped — run it daily,
weekly, or whenever you hear something in the news), and detects
acceleration/deceleration plus forecast counts for upcoming releases.

**Zero dependencies**: Python ≥ 3.10 standard library only. The dashboard is a
single self-contained HTML file with hand-rolled inline SVG charts.

```
./kcvt init        # first run: clone vulns.git (~700 MB) + full backfill (~15 s)
./kcvt update      # refresh whenever you want; re-renders the dashboard
./kcvt status      # how fresh is my data, what changed last run
./kcvt trends      # heating up / cooling down, per-series forecasts
```

## What it measures

Since February 2024 the Linux kernel project is its own CVE Numbering
Authority. Every CVE it assigns is recorded in `vulns.git` as a small file set
per CVE, the most important being the **`.dyad`** file: one
`introduced_version : introduced_commit : fixed_version : fixed_commit` line
per kernel branch that was ever affected. `kcvt` parses those dyads (plus the
JSON records, CVSS scores, and the git history of the repository itself) and
derives three metrics per release, following the CNA's own `strak` tool
semantics:

| Command | Meaning |
|---|---|
| `kcvt fixed-in 6.12.123` | CVEs whose fix shipped in that release |
| `kcvt affects 6.12.123` | CVEs that release is still vulnerable to (bugs introduced at-or-before it whose fix never reached it — the never-backported accumulation) |
| `kcvt introduced-in 6.12.60` | CVEs whose bug first appeared in that release |

All three default to the **CNA era** (CVE id-year ≥ 2024); `--all-years`
includes the GSD-backfilled 2019–2023 ids. Rejected CVEs are always excluded.
The version comparison itself is a port of the CNA's `version_utils.rs`
(`6.12 < 6.12.1`, `-rc` sorts before final, `2.6.x` handled), and the ancestry
logic mirrors `strak`'s fast paths — verified against the Rust test vectors in
`tests/test_versions.py`.

## Why the design is the way it is

**Publication is bursty; fix dates are stable.** The CNA publishes in bulk
batches (a single week in November 2026 saw ~1,950 announcements). Every trend
therefore keys on the *release date of the point release that carries each
fix*, not on announcement dates. The dashboard shades the recent publish-lag
window where counts are still growing; the lag model behind it is what
`kcvt status` reports (currently median 14 days, p95 52).

**The provisional window.** Because of that lag, the most recent ~7 weeks of
fix data are incomplete. Weeks inside the window are shaded and excluded from
signal calculation and forecasting, so a quiet recent week is never mistaken
for a cooling trend.

**On-demand and gap-agnostic.** `kcvt update` is the only refresh trigger;
nothing is scheduled for you. It is incremental over the vulns.git commit
range since your last run, so an hour-old or a three-month-old database costs
the same command. All time series are derived from data timestamps (release
dates, git-history publication dates), never from "when kcvt ran", so
irregular update cadences cannot skew anything. Snapshots are audit points
("what did we know when"), not the trend x-axis. The DB and dashboard always
report their as-of date and warn when stale.

**Records are mutable.** Backports re-generate a CVE's files and ranges;
~1–2 % of CVEs are rejected after publication. The git history of `vulns.git`
is the publication record (the `.mbox` files carry a canned date, the JSON has
no `datePublished`), so `kcvt` walks `git log --name-status` once at init and
then per-update, capturing published/updated/rejected transitions with dates.

## Trend engine

* **Heat / cool signals** (`kcvt trends`): per series, the mean weekly fix
  count of the last 4 trusted weeks vs the prior 8. Beyond ±20 % the series is
  flagged *heating up* or *cooling down* — both directions are interesting
  (cooling can mean improving quality, a quiet backport pipeline, or an
  approaching EOL; the current data shows 6.1 heating +218 % from its
  end-of-life backport push and 6.18 cooling −50 %).
* **Lifecycle curves** (`kcvt trends` / `kcvt forecast`): cumulative CVEs
  fixed vs weeks-since-series-start, so every series is compared at the same
  age; completed series form the cohort that cumulative fans are rescaled
  from.
* **Combined dashboard charts**: cumulative CVEs fixed over calendar time,
  every active series overlaid on one shared calendar axis (one color per
  series), so a calendar event that lands across the fleet — a coordinated
  fix batch shipping in several series' releases on the same day — shows up
  as simultaneous steps in the curves. Below it, a second chart replots the
  same releases as their own additional fix counts, so one release carrying
  an outsized fix batch stands apart from the long climb. Every point is a
  point release and hovers its date, version and jump; the biggest
  single-release jumps across all series are printed right on both charts,
  one label per event. A severity filter (All / Critical / High / Medium /
  Low / Unscored — CVSS base severity, missing scores bucketed as UNSCORED)
  swaps both charts to that bucket's pre-rendered variants of the same
  overlay.
* **Forecasts**:
  * *Next point release*: distribution of per-release fix counts over the
    series' recent trusted releases.
  * *Cumulative fan*: cohort method — every completed series contributes the
    path it took after the active series' current age, rescaled to match its
    current position; quantiles form the fan. Where no completed series has
    CNA-era history at that age yet (true for 6.12 at 109 weeks — the CNA era
    is younger than the branch), it falls back to rate extrapolation from
    trusted recent weeks. The method is always labelled.

Known limits, by design: pre-2024 coverage was "important issues only" (hence
the era filter), no CVEs are assigned for unsupported branches, and a
mainline-version `affects` check can only see fixes that are already released
upstream — the same limitation `strak` has.

## Commands

```
kcvt init [--no-render]              clone + backfill (first run)
kcvt update [--no-render]            on-demand refresh + dashboard re-render
kcvt status                          freshness, last-run deltas, lag model
kcvt summary                         counts per year / severity / active series
kcvt fixed-in <ver> [--limit N] [--json]
kcvt affects <ver> [--limit N] [--json]
kcvt introduced-in <ver> [...]
kcvt list [--series 6.12] [--limit N]
kcvt trends                          signal + forecast table for active series
kcvt forecast <series>               detailed fan for one series
kcvt dashboard [--out FILE] [--open]
```

Global flags: `--data-dir DIR` (default `./data`, env `KCVT_DATA`),
`--all-years`. `kcvt update` regenerates `<data-dir>/dashboard.html` unless
`--no-render` is given.

## Storage

`<data-dir>/kcvt.db` (SQLite, WAL):

* `cves` — one row per CVE: parsed state + `published_at` / `rejected_at` /
  `last_changed_at` mined from the vulns.git history
* `cve_fixes` — one row per dyad range
* `releases` — kernel release calendar from kernel.org (`releases.json` for
  the current supported set with EOL flags, `cdn.kernel.org` `ChangeLog-*`
  listing mtimes for historical point-release dates)
* `record_changes` — published/updated/rejected events per CVE
* `snapshots` — one row per update run (metadata + aggregate payload)

The vulns.git clone lives at `<data-dir>/vulns`. Everything is recomputable
from scratch: delete `kcvt.db` and run `kcvt update` to rebuild.

## Layout

```
kcvt                  launcher (no install needed)
src/kcvt/
  versions.py         kernel version semantics (port of cve_utils version_utils.rs)
  records.py          parse .json/.dyad/.sha1/.cvss file sets
  gitrepo.py          clone/fetch + git-log history walking
  releases.py         release calendar (kernel.org + cdn listings)
  db.py               schema, loaders, snapshots
  update.py           the on-demand update run
  metrics.py          fixed-in / affects / introduced-in
  trends.py           lag model, lifecycle curves, forecasts, heat/cool
  svgchart.py         minimal SVG chart primitives
  dashboard.py        single-file HTML dashboard
  cli.py              argparse CLI
tests/
  test_versions.py    the Rust test vectors, ported
  test_records.py     parser tests over synthetic trees
  test_metrics.py     metric + era-filter + strak-semantics tests
  test_svgchart.py    table escaping + chart axis/hover/label behavior
  test_trends.py      lifecycle curve points <-> releases lockstep
  test_dashboard.py   combined all-series severity chart builders over synthetic curves
```

Run the tests: `python3 tests/test_versions.py && python3 tests/test_records.py
&& python3 tests/test_metrics.py && python3 tests/test_svgchart.py &&
python3 tests/test_trends.py && python3 tests/test_dashboard.py`.

## Validation performed

* Per-year published/rejected counts match the CNA's own `scripts/summary`
  output exactly (21,350 published / 355 rejected at time of validation).
* First publication dates from git history line up with the CNA's announced
  start (first CVEs dated 2024-02-20/21).
* Version semantics are the ported Rust test vectors from
  `tools/cve_utils/src/version_utils.rs` and `kernel.rs`.
* A simulated 200-commit gap (rewound `last_head`, re-run `update`) reproduces
  byte-identical aggregate state (+0 deltas), demonstrating gap-agnostic
  catch-up.

## Data license

CVE record data in `vulns.git` is under the
[CVE Terms of Use](https://www.cve.org/Legal/TermsOfUse); kcvt's own code is
yours to do with as you please.
