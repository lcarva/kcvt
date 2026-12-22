# kcvt — multi-project CVE dashboards

Per-series CVE fix trends for widely-adopted projects, straight from each
project's own authoritative source: the **Linux kernel** (kernel.org CNA's
[`vulns.git`](https://git.kernel.org/pub/scm/linux/security/vulns.git)),
**Kubernetes** (the Security Response Committee's
[official CVE feed](https://kubernetes.io/docs/reference/issues-security/official-cve-feed/)),
and **curl** ([curl.se's vulnerability database](https://curl.se/docs/vuln.json)).
Refreshes **on demand** (no scheduler shipped — run it daily, weekly, or
whenever you hear something in the news) and renders one self-contained
HTML dashboard per project plus a small index page.

**Zero dependencies**: Python ≥ 3.10 standard library only. Every
dashboard is a single self-contained HTML file with hand-rolled inline
SVG charts.

```
./kcvt init        # first run: clone/fetch all sources + full backfill
./kcvt update      # refresh everything; re-renders all dashboards + index
./kcvt dashboard   # re-render dashboard(s) from existing databases
./kcvt projects    # per-project freshness at a glance
```

## The projects

| | Linux kernel | Kubernetes | curl |
|---|---|---|---|
| Source | `vulns.git` (kernel.org CNA) | official CVE feed (JSON Feed) | `vuln.json` (OSV schema) |
| Fix attribution | per-branch dyads (`introduced:commit:fixed:commit`) | each advisory's "Fixed Versions" section | SEMVER `introduced`/`fixed` event pairs |
| Release calendar | kernel.org `releases.json` + `cdn.kernel.org` listings | GitHub Releases API (`kubernetes/kubernetes`) | curl.se's official release table |
| Publication dates | mined from git history (records carry none) | `date_published` per feed item | `published` per record |
| Era charted | CNA era (CVE id-year ≥ 2024) | whole feed history (2017 →) | whole database (CVE-2000-0973 →) |
| Series model | parallel branches (6.12, 6.6, ...), kernel.org's supported set active | parallel release lines (1.32–1.38), 12-month activity window | **one linear release stream** — a single curve |
| Scope | the kernel itself | core `kubernetes/kubernetes` only | curl/libcurl |

The kernel is the strictest about its era: pre-2024 coverage was
"important issues only" (GSD-backfilled ids are excluded), and rejected
CVEs are always excluded. curl and Kubernetes publish complete, dated
records, so their dashboards chart all of it.

## Why the design is the way it is

**Publication is bursty; fix dates are stable.** The kernel CNA publishes
in bulk batches (a single week in November 2026 saw ~1,950 announcements);
curl coordinates a dozen advisories with one release day; Kubernetes
retroactively assigns CVEs. Every trend therefore keys on the *release
date of the point release that carries each fix*, not on announcement
dates. The dashboard shades the recent publish-lag window where counts
are still growing; the lag model behind it reports a median of 14 days,
p95 52, for the kernel.

**The provisional window.** Because of that lag, the most recent ~7 weeks
of kernel fix data are incomplete. The window is shaded, so a quiet
recent week is never mistaken for a cooling trend. The same machinery
runs for curl and Kubernetes with their own (much smaller) lag
distributions.

**On-demand and gap-agnostic.** `kcvt update` is the only refresh trigger;
nothing is scheduled for you. The kernel walks the vulns.git commit range
since your last run; the feeds are full snapshots diffed against the
database — an hour-old or a three-month-old database costs the same
command. All time series are derived from data timestamps (release dates,
source publication dates), never from "when kcvt ran", so irregular
update cadences cannot skew anything. Snapshots are audit points ("what
did we know when"), not the trend x-axis. The DB and dashboard always
report their as-of date and warn when stale.

**Records are mutable.** Backports re-generate a CVE's files and ranges;
~1–2 % of kernel CVEs are rejected after publication. The git history of
`vulns.git` is the publication record (the `.mbox` files carry a canned
date, the JSON has no `datePublished`), so `kcvt` walks
`git log --name-status` once at init and then per-update, capturing
published/updated/rejected transitions with dates. curl revises records
after publication (each carries `published` and `modified`); the feeds'
full snapshots make the diff trivial. Kubernetes withdraws nothing.

**Attribution follows each project's own semantics.** The kernel counts a
fix in the point release the CNA's dyads name (a port of the CNA's
`version_utils.rs` version ordering, verified against its Rust test
vectors). curl counts a fix in every release its SEMVER ranges name —
including branch backports like 8.14.4 that have *no public release*
(they stay recorded but never gain a calendar point). curl.se's release
table — the same page the calendar is parsed from — prints the
complementary metric: its "Vulns" column counts the published
vulnerabilities *affecting* each version, so its numbers intentionally
differ from the dashboard's per-release fix jumps. The 19 advisories
coordinated with 8.24.0 are the +19 jump on the dashboard but 0 in the
table's Vulns for 8.24.0 (nothing published affects the newest release)
and 19 for 8.23.0. Kubernetes counts
a fix in each release the advisory's "Fixed Versions" section names; the
feed also carries sub-project advisories (ingress-nginx, Cluster API
providers, CSI drivers, language clients), which live in different
version spaces and are skipped wholesale — an ingress-nginx `v1.2.1`
must never be mistaken for Kubernetes 1.2.1 (2018).

**Series shape follows the project.** The kernel and Kubernetes maintain
parallel branches (6.12 alongside 6.6; 1.32 alongside 1.38), so their
dashboards overlay one curve per active series. curl maintains **one
linear release stream** — each minor ships, occasionally gets a quick
`.1` follow-up within days, and is superseded (zero interleaved releases
in the 8.x era; the longest a series ever lived was 429 days, in 2008;
its security backports to older trains are commercial-only). So the curl
dashboard collapses every release into a single stream curve: 89
fix-carrying releases as points, 2000 → today.

## The dashboards

* **Combined charts**: cumulative CVEs fixed over calendar time. The
  kernel and Kubernetes overlay every active series on one shared
  calendar axis (one color per series), so a calendar event that lands
  across the fleet — a coordinated fix batch shipping in several series'
  releases on the same day — shows up as simultaneous steps in the
  curves; curl draws its single release-stream curve instead. Below it,
  a second chart replots the same releases as their own additional fix
  counts, so one release carrying an outsized fix batch stands apart
  from the long climb. Every point is a point release and hovers its
  date, version and jump; the biggest single-release jumps across all
  series are printed right on both charts, one label per event.
* **Severity filter** (All / Critical / High / Medium / Low / Unscored)
  swaps both charts to that bucket's pre-rendered variants of the same
  overlay. Severity means CVSS base severity for the kernel and
  Kubernetes; curl's own High/Medium/Low/Critical rating otherwise.
* **Freshness header**: the data's as-of date and age, with a stale badge
  pointing back at `kcvt update`.
* **Index page** (`<data-dir>/index.html`) linking every project's
  dashboard with freshness badges. Cross-project overlaid charts are a
  deliberate non-goal: a ~22k-CVE kernel and a 60-CVE Kubernetes would
  make one shared axis meaningless.

## Commands

```
kcvt init [--no-render] [--project P|all]     clone/fetch + backfill (first run)
kcvt update [--no-render] [--project P|all]   on-demand refresh + re-render
kcvt dashboard [--project P|all] [--out FILE] [--open]
kcvt projects                                 list projects + freshness
```

`--project` accepts `kernel`, `kubernetes`, `curl` or `all` (the
default), before or after the subcommand. Global flags: `--data-dir DIR`
(default `./data`, env `KCVT_DATA`).

`kcvt update` regenerates `<data-dir>/<project>/dashboard.html` unless
`--no-render` is given, then refreshes the index page.

## Storage

One directory per project under the data dir:

```
<data-dir>/
  index.html
  kernel/         kcvt.db · dashboard.html · vulns/ (the vulns.git clone)
  kubernetes/     kcvt.db · dashboard.html · cache/feed.json
  curl/           kcvt.db · dashboard.html · cache/vuln.json
```

Each `kcvt.db` (SQLite, WAL) holds:

* `cves` — one row per CVE: parsed state + `published_at` / `rejected_at` /
  `last_changed_at` from the source's publication record
* `cve_fixes` — one row per fix range (introduced/fixed per branch)
* `releases` — the project's release calendar
* `snapshots` — one row per update run (run metadata)
* `meta` — key/value state (last source head, schema version)

Everything is recomputable from scratch: delete a project's directory and
run `kcvt update --project <id>`. A pre-multi-project layout (the kernel's
clone and DB directly under `<data-dir>`) migrates itself into
`<data-dir>/kernel/` on the next run.

The GitHub API client (Kubernetes calendar) works unauthenticated (60
requests/hour covers a full backfill); set `GITHUB_TOKEN` to lift the
limit. The kernel and curl sources need no credentials.

## Layout

```
kcvt                     launcher (no install needed)
src/kcvt/
  core/                  project-agnostic pipeline
    model.py             canonical CveRecord / FixRange every source parses into
    db.py                schema, loaders, snapshots
    project.py           the per-project adapter contract
    update.py            the on-demand update runner
    trends.py            publish-lag model + severity curves
    svgchart.py          minimal SVG chart primitives
    dashboard.py         single-file HTML dashboard rendering
    index.py             the landing page
    semver.py            numeric version ordering (Kubernetes, curl)
    github.py            GitHub Releases client + window-based active series
  projects/
    kernel/              vulns.git: versions, records, gitrepo, releases, timeline
    kubernetes/          the official CVE feed: feed, fixes (markdown
                         extraction), releases
    curl/                curl.se: feed (OSV parser), releases (release table)
  cli.py                 argparse CLI (init / update / dashboard / projects)
tests/
  test_versions.py       the Rust test vectors, ported
  test_records.py        parser tests over synthetic trees
  test_semver.py         numeric ordering vectors
  test_curl.py           curl feed + release-table fixtures
  test_kubernetes.py     fix extraction, scope filter, CVSS parsing
  test_svgchart.py       chart axis/hover/label behavior & escaping
  test_trends.py         severity-curve gates & attribution
  test_dashboard.py      chart builders + headline counts + full renders
```

Run the tests: `for t in tests/test_*.py; do python3 $t; done`.

Adding a project means writing a package under `src/kcvt/projects/` with
a `Project` subclass (fetch, refresh_calendar, active_series, version
ordering, era policy, presentation strings) and registering it in
`projects/__init__.py` — the core pipeline and dashboard are untouched.

## Validation performed

* Kernel: per-year published/rejected counts match the CNA's own
  `scripts/summary` output exactly (21,898 published / 355 rejected at
  time of validation); first publication dates line up with the CNA's
  announced start (first CVEs dated 2024-02-20/21); version ordering is
  the ported Rust test vectors; a simulated 200-commit gap reproduces
  byte-identical aggregate state (+0 deltas).
* curl: parsed rows match `vuln.json` record-for-record (258/258); the
  severity histogram matches the feed exactly (2 Critical / 41 High /
  99 Medium / 116 Low); every fixed version joins a dated public release
  except the 9 documented branch backports (8.14.2–8.14.4, 8.16.1–8.16.3,
  8.20.1–8.20.3); the calendar covers all 278 public releases (0.1, Nov
  1996 → 8.24.0, Dec 2026) parsed from curl.se's release table.
  Recomputing that table's per-release "Vulns" column (published
  vulnerabilities affecting each version) from the stored ranges
  reproduces curl.se's numbers on 276/278 releases; the two exceptions
  (7.65.2, 7.65.3) are CVE-2019-5443, where the feed's SEMVER range
  (fixed 7.66.0) disagrees with its explicit affected-version list and
  `last_affected` (7.65.1 — the flaw was in curl's prebuilt Windows
  binaries, repaired by the 7.65.1_2 re-upload; the website follows the
  version list, the dashboard keys on the range). The
  single-stream model is verified against that table: 66% of series ever
  had exactly one release, none lived longer than 429 days, no 8.x-era
  release interleaves with a newer series, and no series ever carried
  more than 3 fix-carrying releases — versus the kernel's 6.12 with 124
  releases (115 fix-carrying) and Kubernetes' six parallel lines with
  5–14 releases each.
* Kubernetes: all 102 feed items classified (60 core kept / 42
  sub-project skipped / 16 core without a parseable GA fix — each of
  those says "no fix" or predates the Fixed Versions convention); every
  extracted fix version joins a real `kubernetes/kubernetes` GA release
  (zero orphans); CVE-2017-1000056 → v1.5.5 (released 2017-03-22)
  spot-checked; client-go `v0.37.4`-style module versions and
  ingress-nginx `v1.12.1`-style collisions verified excluded.

## Data license

CVE record data is under the
[CVE Terms of Use](https://www.cve.org/Legal/TermsOfUse); kcvt's own code
is yours to do with as you please.
