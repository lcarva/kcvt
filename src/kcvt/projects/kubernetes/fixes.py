"""Fixed-version and CVSS extraction from Kubernetes advisory text.

The official CVE feed carries each advisory as markdown text (the GitHub
issue body), not structured data.  Fix versions appear in a "Fixed
Versions" section whose shape drifted across nine years of advisories:

* ``* kubelet v1.30.3 - fixed by #125988``   (component + version)
* ``- kube-apiserver v1.27.3``               (component + version)
* ``v1.19.3``                                (bare version lines)
* ``kubelet v1.19.0+ (master branch #91370)`` (``+`` = "and later")
* ``Kubernetes v1.14+ - Fixed by default``    (two-component -> pad .0)
* ``kubelet master - fixed by #92916``       (no release -> no attribution)
* ``There is no fix for this issue at this time.``
* 2017-era items: ``* Fixed in [v1.5.5](.../releases/tag/v1.5.5)``

Scope: the feed also carries sub-project advisories announced by the SRC
(ingress-nginx, Cluster API Provider Azure, secrets-store-csi-driver, ...).
Those live in different version spaces - an ingress-nginx ``v1.2.1`` must
never be mistaken for Kubernetes 1.2.1 (2018) - so any item naming a
sub-project is skipped wholesale (``SUBPROJECT_MARKERS``).  Items that
survive the filter but yield no parseable fix version are kept for
headline counts, unattributed.

CVSS ratings appear as prose too ("rated **High** ([CVSS:3.1/...], 8.8)",
"CVSS Rating: [CVSS:3.1/...]", "medium (5.4) [CVSS:3.1/...]"); the first
vector in the item wins.  Bundled items covering several related CVEs
(one issue body, one feed id) usually share one fix set, so all Fixed
Versions sections in the text are unioned.
"""

from __future__ import annotations

import re
from typing import Optional

# Components whose fixes ship in kubernetes/kubernetes releases.
CORE_COMPONENT = re.compile(
    r"(?i)\b(kube[- ]?let|kube[- ]?apiserver|apiserver|api[- ]server|"
    r"kube[- ]?controller[- ]?manager|kube[- ]?proxy|kube[- ]?scheduler|"
    r"kubectl|client[- ]go|kubernetes|control[- ]plane)\b"
)

# Ecosystem pieces announced through the same SRC feed but versioned
# outside kubernetes/kubernetes.  Deliberately broad: precision of the
# core dashboard beats recall here.
SUBPROJECT_MARKERS = re.compile(
    r"(?i)(ingress[- ]nginx|cluster[- ]api\b|capz\b|secrets[- ]store|"
    r"containernetworking|gogo/protobuf|headlamp|kubernetes-client|"
    r"c# client|image[- ]builder|kubevirt|external[- ]secrets|"
    r"csi[- ]driver|cni[- ]plugin|metrics-server|kube[- ]router)"
)

# Lines inside a Fixed Versions section that mention pre-release fixes
# ("Fix available as alpha in <pr>", "off by default Alpha feature in
# v1.25-v1.29") name versions that never shipped in a GA release.
_NOT_GA_LINE = re.compile(r"(?i)\balpha\b|\bbeta\b")

# "### Fixed Versions" / "#### Fixed Versions" / "**Fixed Versions**" (and
# the occasional lowercase / colon variants).
_FV_HEADING = re.compile(
    r"^[ \t]*(?:#{1,6}[ \t]+|\*\*)[ \t]*fixed versions?[ \t]*:?[ \t]*\**[ \t]*$",
    re.M | re.I,
)
_FV_NEXT_SECTION = re.compile(r"^[ \t]*(?:#{1,6}[ \t]+|\*\*)", re.M)
# 2017-era fallback: "Fixed in [v1.5.5](https://.../releases/tag/v1.5.5)"
_FALLBACK_FIX = re.compile(r"(?i)fixed in\s+\[?[Vv]?(\d+\.\d+(?:\.\d+)?)")
_URL = re.compile(r"https?://\S+")
# a version number, not part of a longer word/number (blocks "release-1.19"
# only after URLs are stripped, and PR ids like #91370 never match)
_VERSION = re.compile(r"(?<![.\w])[Vv]?(\d+\.\d+(?:\.\d+)?)(?![.\w])")

_CVSS_VECTOR = re.compile(r"CVSS:\d(?:\.\d)?/[A-Z0-9:/]+")
_RATED_WORD = re.compile(
    r"(?i)rated\s*\**\s*(None|Low|Medium|Moderate|High|Critical)\b"
)
_WORD_BEFORE_SCORE = re.compile(
    r"(?i)\b(none|low|medium|moderate|high|critical)\s*\([0-9.]+\)\s*\[?\s*$"
)
_SCORE_EXPLICIT = re.compile(r"(?i)score[: ]*\(*\s*([0-9](?:\.[0-9])?)\s*\)*")
_SCORE_AFTER_VECTOR = re.compile(r",\s*([0-9](?:\.[0-9])?)\s*\)")
_SCORE_BEFORE_VECTOR = re.compile(r"\(([0-9](?:\.[0-9])?)\)\s*\[?\s*$")

_SEVERITY_FROM_SCORE = (
    (9.0, "CRITICAL"),
    (7.0, "HIGH"),
    (4.0, "MEDIUM"),
    (0.1, "LOW"),
)


def is_subproject(text: str) -> bool:
    return bool(SUBPROJECT_MARKERS.search(text))


def mentions_core_component(text: str) -> bool:
    return bool(CORE_COMPONENT.search(text))


def _strip_urls(line: str) -> str:
    return _URL.sub(" ", line)


def _normalize(v: str) -> str:
    """"1.30" -> "1.30.0" (two-component forms mean the x.y.0 release)."""
    if v.count(".") == 1:
        return v + ".0"
    return v


def _fv_sections(text: str) -> list[str]:
    sections = []
    for m in _FV_HEADING.finditer(text):
        rest = text[m.end():]
        cut = _FV_NEXT_SECTION.search(rest)
        sections.append(rest[: cut.start()] if cut else rest)
    return sections


def extract_fixed_versions(text: str) -> list[str]:
    """Normalized core fix versions ("1.30.3") named by the advisory.

    Module versions with major 0 (``k8s.io/client-go v0.37.4``) are dropped:
    kubernetes/kubernetes GA releases are 1.x, and the 1.x patch releases
    carrying the same fix are already captured from the component lines.
    """
    versions: list[str] = []
    for section in _fv_sections(text):
        for raw_line in section.split("\n"):
            line = _strip_urls(raw_line).strip()
            if not line or _NOT_GA_LINE.search(line):
                continue
            if re.search(r"(?i)\bno fix\b", line):
                continue
            for m in _VERSION.finditer(line):
                v = _normalize(m.group(1))
                if v.startswith("0."):
                    continue
                versions.append(v)
    if not versions:
        for m in _FALLBACK_FIX.finditer(_strip_urls(text)):
            versions.append(_normalize(m.group(1)))
    # de-duplicate, keep first-seen order
    seen: set[str] = set()
    out: list[str] = []
    for v in versions:
        if v not in seen:
            seen.add(v)
            out.append(v)
    return out


def severity_from_score(score: float) -> Optional[str]:
    for threshold, name in _SEVERITY_FROM_SCORE:
        if score >= threshold:
            return name
    return None


def extract_cvss(text: str) -> tuple[Optional[str], Optional[float], Optional[str]]:
    """(vector, score, severity) from the advisory prose, first one wins.

    A "no fix at this time" or pre-CVSS-era advisory yields all-None; the
    dashboard buckets those as UNSCORED.
    """
    m = _CVSS_VECTOR.search(text)
    if not m:
        return None, None, None
    vector = m.group(0)
    before = text[max(0, m.start() - 300):m.start()]
    after = text[m.end():m.end() + 300]

    score: Optional[float] = None
    sm = _SCORE_EXPLICIT.search(before + " " + after)
    if sm:
        score = float(sm.group(1))
    else:
        sm = _SCORE_AFTER_VECTOR.search(after)
        if sm:
            score = float(sm.group(1))
        else:
            sm = _SCORE_BEFORE_VECTOR.search(before)
            if sm:
                score = float(sm.group(1))

    severity: Optional[str] = None
    sm = _RATED_WORD.search(before)
    if sm:
        severity = sm.group(1).upper()
        if severity == "MODERATE":
            severity = "MEDIUM"
    else:
        sm = _WORD_BEFORE_SCORE.search(before)
        if sm:
            severity = sm.group(1).upper()
            if severity == "MODERATE":
                severity = "MEDIUM"
    if severity is None and score is not None:
        severity = severity_from_score(score)
    return vector, score, severity
