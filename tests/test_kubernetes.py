"""Kubernetes feed tests: fix extraction, scope filter, CVSS parsing.

The advisory texts below are compressed from real feed items, keeping the
format drift the parser must survive: component-prefixed and bare version
lines, ``vX.Y+`` forms, ``master`` lines, "no fix" sections, alpha-feature
notes, client-go 0.x module versions, and sub-project advisories that must
be skipped wholesale.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from kcvt.projects.kubernetes import fixes, feed, releases


# ------------------------------------------------------------ fix extraction


def test_modern_component_lines():
    text = (
        "#### Fixed Versions\n"
        "* kubelet master/v1.31.0  - fixed by #124531\n"
        "* kubelet v1.30.3  - fixed by #125988\n"
        "* kubelet v1.29.7 - fixed by #125989\n"
    )
    assert fixes.extract_fixed_versions(text) == ["1.31.0", "1.30.3", "1.29.7"]


def test_bare_version_lines_and_bold_heading():
    text = (
        "**Fixed Versions**\n"
        "v1.17.3\n"
        "v1.16.7\n"
        "V1.15.10\n"  # capital V seen in the wild
        "\n"
        "**Detection**\nnot a version: 8.8\n"
    )
    assert fixes.extract_fixed_versions(text) == ["1.17.3", "1.16.7", "1.15.10"]


def test_two_component_and_plus_forms():
    text = (
        "### Fixed Versions\n"
        "- Kubernetes v1.14+ - Fixed by default in https://github.com/kubernetes/kubernetes/pull/72552\n"
        "- Kubernetes v1.10-v1.14 - Fix available as alpha in https://github.com/kubernetes/kubernetes/pull/66516\n"
    )
    # the alpha line's v1.10-v1.14 never shipped in a GA release -> dropped
    assert fixes.extract_fixed_versions(text) == ["1.14.0"]


def test_master_lines_and_module_versions_yield_no_release():
    text = (
        "### Fixed Versions\n"
        "- kube-apiserver master - fixed by #144792\n"
        "- k8s.io/client-go v0.37.4, v0.36.8, v0.35.12\n"
    )
    assert fixes.extract_fixed_versions(text) == []


def test_alpha_feature_note_inside_section_is_skipped():
    text = (
        "#### Fixed Versions\n"
        "- kubelet v1.32.2 - fixed by #130010\n"
        "- kubelet v1.31.6 - fixed by #130011\n"
        "  - Note: Container checkpoint support was an off by default Alpha feature in v1.25-v1.29\n"
    )
    assert fixes.extract_fixed_versions(text) == ["1.32.2", "1.31.6"]


def test_no_fix_section():
    text = "#### Fixed Versions\nThere is no fix for this issue at this time.\n"
    assert fixes.extract_fixed_versions(text) == []


def test_2017_fallback_fixed_in():
    text = (
        "* Fixed in [v1.5.5](https://github.com/kubernetes/kubernetes/releases/tag/v1.5.5) in commit\n"
        "* Fixed in release-1.5 branch in https://github.com/kubernetes/kubernetes/pull/43491\n"
    )
    assert fixes.extract_fixed_versions(text) == ["1.5.5"]


def test_urls_do_not_leak_versions():
    text = (
        "#### Fixed Versions\n"
        "- kubelet v1.19.3 - fixed by https://github.com/kubernetes/kubernetes/pull/92921\n"
        "To upgrade, refer to the documentation: https://github.com/kubernetes-sigs/foo/tree/release-1.19\n"
    )
    assert fixes.extract_fixed_versions(text) == ["1.19.3"]


# ------------------------------------------------------------ scope filter


def test_subproject_markers():
    assert fixes.is_subproject("A flaw in ingress-nginx controller ...")
    assert fixes.is_subproject("Cluster API Provider Azure (CAPZ) versions 1.19.0")
    assert fixes.is_subproject("Kubernetes Image Builder release v0.1.38")
    assert fixes.is_subproject("Kubernetes C# client >= v17.0.14")
    assert fixes.is_subproject("azurefile-csi-driver discloses tokens")
    assert not fixes.is_subproject("A flaw in kubelet allows ...")
    assert not fixes.is_subproject("kube-apiserver vulnerable to ...")


# ------------------------------------------------------------ CVSS extraction


def test_cvss_modern_rating():
    text = (
        "This issue has been rated **High** "
        "([CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H]"
        "(https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H), 8.8), "
        "and assigned **CVE-2026-126533**."
    )
    vector, score, severity = fixes.extract_cvss(text)
    assert vector == "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
    assert score == 8.8
    assert severity == "HIGH"


def test_cvss_explicit_score_wording():
    text = (
        "This issue has been rated Medium "
        "([CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N)) "
        "(score: 6.5), and assigned CVE-2025-1767."
    )
    _vector, score, severity = fixes.extract_cvss(text)
    assert score == 6.5
    assert severity == "MEDIUM"


def test_cvss_word_before_score_without_rated():
    text = (
        "CVSS Rating:\n\nIn typical clusters: medium (5.4) "
        "[CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N)\n"
    )
    _vector, score, severity = fixes.extract_cvss(text)
    assert score == 5.4
    assert severity == "MEDIUM"


def test_cvss_absent_yields_none():
    vector, score, severity = fixes.extract_cvss("no rating in this old advisory")
    assert vector is None and score is None and severity is None


def test_cvss_vector_without_score_or_word_is_unscored():
    text = "CVSS Rating: [CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:C/C:H/I:H/A:N](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:C/C:H/I:H/A:N)"
    vector, score, severity = fixes.extract_cvss(text)
    assert vector.startswith("CVSS:3.1/")
    assert score is None
    assert severity is None


# ---------------------------------------------------------------- feed parse


def _feed_item(cid, text, published="2026-12-08T16:28:27Z"):
    return {
        "id": cid,
        "summary": cid + " summary",
        "content_text": text,
        "date_published": published,
        "url": "https://github.com/kubernetes/kubernetes/issues/1",
        "external_url": "https://www.cve.org/cverecord?id=" + cid,
    }


def test_parse_feed_filters_and_attributes():
    raw = json.dumps(
        {
            "version": "https://jsonfeed.org/version/1.1",
            "items": [
                _feed_item(
                    "CVE-2026-126533",
                    "A security issue was discovered in Kubernetes ...\n\n"
                    "#### Affected Versions\n- kube-controller-manager v1.37.0 - v1.37.3\n\n"
                    "#### Fixed Versions\n"
                    "- kube-controller-manager v1.37.4\n"
                    "- kube-controller-manager v1.36.8\n",
                ),
                # sub-project: skipped wholesale
                _feed_item(
                    "CVE-2025-1097",
                    "ingress-nginx controller - configuration injection ...\n"
                    "#### Fixed Versions\n- controller v1.12.1\n",
                ),
                # core but no GA fix named: kept, unattributed
                _feed_item(
                    "CVE-2020-8561",
                    "Webhook redirect in kube-apiserver\n\n"
                    "#### Fixed Versions\nThere is no fix for this issue at this time.\n",
                    published="2020-10-15T00:00:00Z",
                ),
                _feed_item("NOT-A-CVE", "junk"),
            ]
        }
    ).encode("utf-8")
    items, stats, warnings = feed.parse_feed(raw)
    assert len(items) == 2
    assert stats.items == 4
    assert stats.core_kept == 2
    assert stats.subproject_skipped == 1
    assert stats.unattributed == 1
    assert any("without a CVE id" in w for w in warnings)

    rec = items[0].record
    assert rec.cve_id == "CVE-2026-126533"
    assert [r.fixed_version for r in rec.ranges] == ["1.37.4", "1.36.8"]
    assert items[0].published_at == "2026-12-08T16:28:27+00:00"

    rec = items[1].record
    assert rec.ranges == []
    assert items[1].published_at == "2020-10-15T00:00:00+00:00"


def test_ga_tag_filter():
    assert releases.tag_to_version("v1.38.0") == "1.38.0"
    assert releases.tag_to_version("v1.5.5") == "1.5.5"
    assert releases.tag_to_version("v1.5.0-beta.3") is None
    assert releases.tag_to_version("v1.0.0") == "1.0.0"
    assert releases.tag_to_version("v0.4") is None  # pre-1.0 tag: not GA-shaped


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"PASS {name}")
    print("all kubernetes tests passed")
