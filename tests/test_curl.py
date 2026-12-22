"""curl feed parser tests over fixture records.

The fixtures mirror real records from curl.se/docs/vuln.json (OSV schema):
multi-branch SEMVER introduced/fixed pairs (the dyad analog), GIT ranges,
the ``database_specific`` severity, the Z-suffixed fractional timestamps
the feed uses, and the curl.se release-table rows the calendar parses.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from kcvt.projects.curl import feed, releases


def _feed(records):
    return json.dumps(records).encode("utf-8")


def test_parse_multitrain_record():
    raw = _feed([
        {
            "schema_version": "1.5.0",
            "id": "CURL-CVE-2026-125700",
            "aliases": ["CVE-2026-125700"],
            "summary": "borrowed header list duphandle UAF",
            "modified": "2026-12-09T08:27:20.00Z",
            "published": "2026-12-09T08:00:00.00Z",
            "database_specific": {
                "package": "curl",
                "affects": "lib",
                "severity": "Low",
                "last_affected": "8.23.0",
            },
            "affected": [
                {
                    "ranges": [
                        {
                            "type": "SEMVER",
                            "events": [
                                {"introduced": "8.13.0"},
                                {"fixed": "8.14.4"},
                                {"introduced": "8.15.0"},
                                {"fixed": "8.16.3"},
                                {"introduced": "8.21.0"},
                                {"fixed": "8.24.0"},
                            ],
                        },
                        {
                            "type": "GIT",
                            "repo": "https://github.com/curl/curl.git",
                            "events": [
                                {"introduced": "74b87a8af13a155c659227f5acfa78243a8b2aa6"},
                                {"fixed": "f26b3ac90bb343fe426cab40ed775dd661248502"},
                            ],
                        },
                    ],
                    "versions": ["8.23.0", "8.22.0"],
                }
            ],
            "details": "A flaw in libcurl.",
        }
    ])
    items, warnings = feed.parse_feed(raw)
    assert warnings == []
    assert len(items) == 1
    it = items[0]
    rec = it.record
    assert rec.cve_id == "CVE-2026-125700"
    assert rec.state == "published"
    assert rec.id_year == 2026
    assert rec.cvss_severity == "LOW"
    assert rec.fix_commits == ["f26b3ac90bb343fe426cab40ed775dd661248502"]
    # one FixRange per introduced/fixed pair, dyad-style
    assert [
        (r.introduced_version, r.fixed_version, r.fixed_commit)
        for r in rec.ranges
    ] == [
        ("8.13.0", "8.14.4", ""),
        ("8.15.0", "8.16.3", ""),
        ("8.21.0", "8.24.0", ""),
    ]
    # timestamps normalized off the Z suffix and fractional seconds
    assert it.published_at == "2026-12-09T08:00:00+00:00"
    assert it.modified_at == "2026-12-09T08:27:20+00:00"


def test_parse_trailing_introduced_is_unfixed():
    # a range that ends on an "introduced" names no fix: record it as "0"
    raw = _feed([
        {
            "id": "CURL-CVE-2026-000001",
            "aliases": ["CVE-2026-000001"],
            "published": "2026-01-01T00:00:00Z",
            "affected": [
                {"ranges": [{"type": "SEMVER", "events": [{"introduced": "8.21.0"}]}]}
            ],
        }
    ])
    items, _ = feed.parse_feed(raw)
    rec = items[0].record
    assert [(r.introduced_version, r.fixed_version) for r in rec.ranges] == [
        ("8.21.0", "0")
    ]


def test_parse_skips_records_without_cve_alias():
    raw = _feed([
        {"id": "CURL-UNKNOWN", "aliases": [], "affected": []},
    ])
    items, warnings = feed.parse_feed(raw)
    assert items == []
    assert any("no CVE alias" in w for w in warnings)


def test_severity_normalization_and_missing():
    raw = _feed([
        {
            "id": "CURL-CVE-2024-000001",
            "aliases": ["CVE-2024-000001"],
            "database_specific": {"severity": "Critical"},
            "affected": [],
        },
        {
            "id": "CURL-CVE-2024-000002",
            "aliases": ["CVE-2024-000002"],
            "affected": [],
        },
    ])
    items, _ = feed.parse_feed(raw)
    assert items[0].record.cvss_severity == "CRITICAL"
    assert items[1].record.cvss_severity is None


def test_release_table_parsing():
    # rows compressed from curl.se/docs/releases.html: every release from
    # 0.1 (1996) on, one consistent <tr> shape
    html = (
        '<tr class="odd"><td>278</td><td><a href="/ch/8.24.0.html">8.24.0</a></td>'
        "<td>Dec&nbsp;9&nbsp;2026</td><td>0 days</td></tr>"
        '<tr class="even"><td>268</td><td><a href="/ch/8.14.1.html">8.14.1</a></td>'
        "<td>Jun&nbsp;4&nbsp;2025</td><td>7 days</td></tr>"
        '<tr class="odd"><td>177</td><td><a href="/ch/7.43.0.html">7.43.0</a></td>'
        "<td>Jun&nbsp;17&nbsp;2015</td><td>49 days</td></tr>"
        '<tr class="even"><td>1</td><td><a href="/ch/0.1.html">0.1</a></td>'
        "<td>Nov&nbsp;11&nbsp;1996</td><td>&nbsp;</td></tr>"
        # non-release rows never match the version+date shape
        '<tr class="odd"><td>279</td><td><a href="/ch/8.25.0.html">8.25.0-beta.1</a></td>'
        "<td>Jan&nbsp;5&nbsp;2027</td></tr>"
    )
    table = releases.fetch_release_table(html=html)
    assert table == {
        "8.24.0": "2026-12-09",
        "8.14.1": "2025-06-04",
        "7.43.0": "2015-06-17",
        "0.1": "1996-11-11",
    }


def test_single_release_stream():
    # curl maintains one linear release stream: every version belongs to
    # the same series, so the dashboard draws one curve over the stream
    # instead of one curve per (short-lived) minor
    from kcvt.projects import CURL

    assert releases.STREAM == "curl"
    assert CURL.series_of("8.24.0") == CURL.series_of("7.88.1") == releases.STREAM
    assert CURL.series_of("0.1") == releases.STREAM


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"PASS {name}")
    print("all curl tests passed")
