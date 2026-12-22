"""Port of the Rust cve_utils version tests (tools/cve_utils/src/version_utils.rs,
kernel.rs). If these pass, our ordering semantics match the CNA's own tooling."""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from kcvt.projects.kernel.versions import KernelVersion, series_of

V = KernelVersion.parse


def assert_mainline(version, expected):
    assert V(version).is_mainline() == expected, f"mainline({version!r}) != {expected}"


def assert_cmp(a, b, expected):
    """expected: '<', '>', or '=='"""
    got = "<" if V(a) < V(b) else (">" if V(a) > V(b) else "==")
    assert got == expected, f"compare({a!r}, {b!r}) == {got}, want {expected}"


def test_is_mainline():
    # test_version_is_mainline
    assert_mainline("5.4", True)
    assert_mainline("4.19", True)
    assert_mainline("2.6.39", True)
    assert_mainline("5.4-rc1", True)
    assert_mainline("5.4.123", False)
    assert_mainline("5.4-queue", False)
    assert_mainline("next", False)
    assert_mainline("0", False)
    assert_mainline("2.6.39.12", False)
    # test_2_6_x_mainline / test_2_4_x_mainline
    assert_mainline("2.6.32", True)
    assert_mainline("2.6.32.1", False)
    assert_mainline("2.4.37", True)
    assert_mainline("2.4.37.1", False)
    # version_is_mainline vectors from kernel.rs
    assert_mainline("6.9", True)
    assert_mainline("6.9.1", False)
    assert_mainline("6.16-rc1", True)


def test_is_rc():
    assert V("5.4-rc1").is_rc()
    assert V("6.5-rc").is_rc()
    assert V("2.6.12.13-rc1").is_rc()
    assert not V("5.4").is_rc()
    assert not V("5.4.123").is_rc()
    assert V("5.14-rcx").is_rc()  # rc-by-name even with unparsable number


def test_rc_number():
    assert V("6.8-rc3").rc_num == 3
    assert V("6.8-rc").rc_num == 0
    assert V("6.8").rc_num is None
    assert V("6.8.1").rc_num is None


def test_is_queue():
    assert V("6.8.1-queue").is_queue
    assert not V("6.8.1-queue").is_mainline()


def test_major():
    assert V("2.6.12.11").major() == "2.6.12"
    assert V("2.6.12").major() == "2.6.12"
    assert V("5.14").major() == "5.14"
    assert V("5.14.10").major() == "5.14"
    assert V("5.14-rc1").major() == "5.14"
    assert V("0").major() == ""


def test_major_matches():
    assert V("5.1.12").major_matches(V("5.1.24"))
    assert not V("5.2.24").major_matches(V("5.1.24"))
    assert V("5.1").major_matches(V("5.1.24"))
    assert V("2.6.31.1").major_matches(V("2.6.31.4"))
    assert not V("2.6.31.1").major_matches(V("2.6.30.1"))
    assert V("5.10-rc1").major_matches(V("5.10.1"))


def test_comparisons():
    assert_cmp("5.4", "5.4", "==")
    assert_cmp("5.4.1", "5.4.1", "==")
    assert_cmp("5.4-rc3", "5.4-rc3", "==")

    assert_cmp("5.4", "5.4.1", "<")      # mainline before stable of same major
    assert_cmp("5.4.1", "5.4.2", "<")
    assert_cmp("5.4-rc2", "5.4-rc3", "<")
    assert_cmp("5.4.1", "5.4", ">")
    assert_cmp("5.4.200", "5.4.1", ">")
    assert_cmp("5.4-rc6", "5.4-rc3", ">")

    assert_cmp("6.1", "6.0.100", ">")
    assert_cmp("5.4.234", "5.3.600", ">")
    assert_cmp("6.10.100", "3.2", ">")
    assert_cmp("5.15.100", "6.1.1", "<")

    # rc ordering
    assert_cmp("6.8-rc1", "6.8-rc2", "<")
    assert_cmp("6.8-rc1", "6.8", "<")
    assert_cmp("6.8", "6.8-rc7", ">")
    assert_cmp("6.12", "6.13-rc1", "<")
    assert_cmp("6.13", "6.13-rc1", ">")
    assert_cmp("6.14", "6.13-rc1", ">")

    # kernel.rs version_compare vectors
    assert_cmp("4.19", "4.19.1", "<")
    assert_cmp("3.19.1", "4.19.1", "<")
    assert_cmp("5.19.1", "4.19.1", ">")
    assert_cmp("4.2.201", "4.19.1", "<")
    assert_cmp("4.19.123", "4.19.12", ">")
    assert_cmp("4.9.123", "4.19.1", "<")

    # 2.6.x ordering: mainline 2.6.27 sorts before stable 2.6.27.12
    assert_cmp("2.6.27", "2.6.27.12", "<")
    assert_cmp("2.6.27.4", "2.6.27.12", "<")


def test_series():
    assert series_of("6.12.113") == "6.12"
    assert series_of("7.4") == "7.4"
    assert series_of("2.6.27.12") == "2.6.27"


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"PASS {name}")
    print("all version tests passed")
