"""Parser tests: build a synthetic vulns.git tree and parse it.

Fixtures are synthetic (not copied from the CNA repo) but mirror the exact
file formats documented in cve/schema: .json (CVE 5 record), .dyad (per-branch
introduced:commit:fixed:commit), .sha1, .cvss (uuid + CVSS vector first line).
"""

import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from kcvt.projects.kernel.records import (
    parse_record,
    iter_cve_ids,
    parse_dyad,
    parse_cvss_file,
)


def _make_tree(root):
    pub = os.path.join(root, "cve", "published", "2026")
    rej = os.path.join(root, "cve", "rejected", "2025")
    os.makedirs(pub)
    os.makedirs(rej)

    with open(os.path.join(pub, "CVE-2026-000001.json"), "w") as fh:
        json.dump(
            {
                "containers": {
                    "cna": {
                        "title": "fake: fix a fake thing",
                        "descriptions": [
                            {"lang": "en", "value": "In the Linux kernel, the following vulnerability has been resolved:\n\nfake: fix a fake thing"}
                        ],
                        "metrics": [
                            {
                                "cvssV3_1": {
                                    "version": "3.1",
                                    "vectorString": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                                    "baseScore": 7.1,
                                    "baseSeverity": "HIGH",
                                }
                            }
                        ],
                        "affected": [
                            {
                                "defaultStatus": "unaffected",
                                "programFiles": ["drivers/fake/core.c"],
                                "versions": [],
                            }
                        ],
                    }
                },
                "cveMetadata": {"cveId": "CVE-2026-000001", "state": "PUBLISHED"},
                "dataType": "CVE_RECORD",
                "dataVersion": "5.1.1",
            },
            fh,
        )
    with open(os.path.join(pub, "CVE-2026-000001.dyad"), "w") as fh:
        fh.write(
            "# dyad version: 1.2.0\n"
            "# \tgetting vulnerable:fixed pairs for git id " + "a" * 40 + "\n"
            "2.6.27:" + "b" * 40 + ":5.10.272:" + "c" * 40 + "\n"
            "2.6.27:" + "b" * 40 + ":6.12.113:" + "d" * 40 + "\n"
            "2.6.27:" + "b" * 40 + ":7.3:" + "a" * 40 + "\n"
            "7.2.6:" + "e" * 40 + ":0:0\n"
            "this is a malformed line\n"
        )
    with open(os.path.join(pub, "CVE-2026-000001.sha1"), "w") as fh:
        fh.write("a" * 40 + "\n")
    with open(os.path.join(pub, "CVE-2026-000001.cvss"), "w") as fh:
        fh.write(
            "f4215fc3-5b6b-47ff-a258-f7189bd81038 CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H\n\n"
            "AV:L - fake reasoning\n"
        )

    # json-only rejected record (no dyad), and a placeholder-only id
    with open(os.path.join(rej, "CVE-2025-000009.json"), "w") as fh:
        json.dump({"containers": {"cna": {}}, "cveMetadata": {"cveId": "CVE-2025-000009", "state": "REJECTED"}}, fh)
    with open(os.path.join(rej, "CVE-2025-000008"), "w") as fh:
        fh.write("never published, rejected from reserved\n")
    # testing fixtures must be ignored by the scanners
    testing = os.path.join(root, "cve", "testing", "published", "2026")
    os.makedirs(testing)
    with open(os.path.join(testing, "CVE-2026-999999.dyad"), "w") as fh:
        fh.write("6.1.1:" + "f" * 40 + ":6.1.2:" + "0" * 40 + "\n")
    return root


def test_parse_full_record():
    with tempfile.TemporaryDirectory() as tmp:
        root = _make_tree(tmp)
        rec = parse_record(root, "CVE-2026-000001")
        assert rec is not None
        assert rec.state == "published"
        assert rec.id_year == 2026
        assert rec.title == "fake: fix a fake thing"
        assert rec.cvss_vector.startswith("CVSS:3.1/")
        assert rec.cvss_score == 7.1
        assert rec.cvss_severity == "HIGH"
        assert rec.program_files == ["drivers/fake/core.c"]
        assert rec.fix_commits == ["a" * 40]
        assert [(r.introduced_version, r.fixed_version) for r in rec.ranges] == [
            ("2.6.27", "5.10.272"),
            ("2.6.27", "6.12.113"),
            ("2.6.27", "7.3"),
            ("7.2.6", "0"),
        ]
        # the malformed line is skipped with a warning, not a crash
        assert any("malformed" in w or "bad line" in w for w in rec.warnings)


def test_parse_rejected_json_only():
    with tempfile.TemporaryDirectory() as tmp:
        root = _make_tree(tmp)
        rec = parse_record(root, "CVE-2025-000009")
        assert rec is not None
        assert rec.state == "rejected"
        assert rec.ranges == []
        assert any("no .dyad" in w for w in rec.warnings)


def test_parse_missing():
    with tempfile.TemporaryDirectory() as tmp:
        root = _make_tree(tmp)
        assert parse_record(root, "CVE-2026-424242") is None


def test_iter_cve_ids():
    with tempfile.TemporaryDirectory() as tmp:
        root = _make_tree(tmp)
        assert iter_cve_ids(root, "published") == {"CVE-2026-000001"}
        # json-only rejected records are included; placeholder-only are not
        assert iter_cve_ids(root, "rejected") == {"CVE-2025-000009"}
        # testing/ fixtures must not leak into the published set
        assert "CVE-2026-999999" not in iter_cve_ids(root, "published")


def test_parse_dyad_shapes():
    ranges, warnings = parse_dyad(
        "# comment\n"
        "2.6.12:" + "a" * 40 + ":2.6.12.5:" + "b" * 40 + "\n"
        "5.15.100:" + "c" * 40 + ":0:0\n"
        "bad line\n",
        "CVE-X",
    )
    assert len(ranges) == 2
    assert ranges[0].introduced_version == "2.6.12"
    assert ranges[1].fixed_version == "0"
    assert warnings  # 'bad line' flagged


def test_parse_cvss_shapes():
    vec, _ = parse_cvss_file(
        "f4215fc3-5b6b-47ff-a258-f7189bd81038 CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:H\n\n"
        "AV:L - reason\n",
        "CVE-X",
    )
    assert vec == "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:H"
    _, warns = parse_cvss_file("nonsense\n", "CVE-X")
    assert warns


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"PASS {name}")
    print("all record tests passed")
