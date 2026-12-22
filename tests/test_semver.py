"""SemVersion ordering tests.

Numeric component comparison with zero padding - the ordering Kubernetes
(``v1.5.5`` vs ``v1.38.0``) and curl (``8.9`` vs ``8.14``) need and a plain
string sort gets wrong.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from kcvt.core.semver import SemVersion, series_of

V = SemVersion.parse


def assert_cmp(a, b, expected):
    got = "<" if V(a) < V(b) else (">" if V(a) > V(b) else "==")
    assert got == expected, f"compare({a!r}, {b!r}) == {got}, want {expected}"


def test_ordering_is_numeric_not_lexicographic():
    assert_cmp("8.9", "8.14", "<")        # string sort would say "8.9" > "8.14"
    assert_cmp("1.5.5", "1.38.0", "<")
    assert_cmp("8.14.4", "8.14.10", "<")
    assert_cmp("7.88.1", "8.0.0", "<")
    assert_cmp("1.20.0", "1.9.0", ">")


def test_padding_and_equality():
    assert_cmp("8.14", "8.14.0", "==")
    assert_cmp("8.14", "8.14.4", "<")
    assert_cmp("1.30", "1.30.3", "<")


def test_prefix_and_suffix_stripping():
    assert_cmp("v1.5.5", "1.5.5", "==")       # tag-style v prefix
    assert_cmp("1.2.0-beta.1", "1.2.0", "==")  # pre-release suffix
    assert_cmp("V2.0.0+build", "2.0.0", "==")  # build suffix, capital V


def test_junk_is_ordered_lowest():
    assert_cmp("master", "1.0.0", "<")
    assert V("master").components == ()


def test_major():
    assert V("8.14.4").major() == "8.14"
    assert V("7.88.1").major() == "7.88"
    assert V("v1.5.5").major() == "1.5"
    assert V("8").major() == "8"


def test_series_of():
    assert series_of("8.14.4") == "8.14"
    assert series_of("v1.38.0") == "1.38"
    assert series_of("7.62.0") == "7.62"


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"PASS {name}")
    print("all semver tests passed")
