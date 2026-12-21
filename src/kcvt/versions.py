"""Kernel version parsing and comparison.

A faithful Python port of the kernel.org CNA's own semantics, defined in
``tools/cve_utils/src/version_utils.rs`` and ``tools/strak/src/main.rs`` of the
vulns.git repository.  Keeping these identical is what makes ``kcvt`` query
results agree with the CNA's ``strak`` tool:

* A version is ``mainline`` if it has exactly two components (``7.4``),
  or three components starting with ``2.6``/``2.4`` (``2.6.27``),
  or carries an ``-rc`` suffix.  ``6.8.1-queue`` is never mainline.
* Within the same major (``X.Y``), a mainline release sorts *before* the
  stable series it spawns: ``6.12 < 6.12.1``.
* ``-rc`` releases sort before the final release: ``6.13-rc2 < 6.13``.
* Otherwise comparison is component-wise with zero padding:
  ``4.19.123 > 4.19.12``, ``6.1 > 6.0.100``.

Ancestry (``is_ancestor``) implements the "fast path" version-only logic of
``strak``'s ``do_is_ancestor``: an *empty* version ("0") is the root of
everything; a version is an ancestor of a test kernel if they share a major
and it sorts ``<=`` it, or if it is a mainline release that sorts ``<`` the
test kernel (everything merged in mainline ``6.12`` is contained in, say,
``6.12.113`` and ``7.3``).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import total_ordering
from typing import Optional


@total_ordering
@dataclass(frozen=True)
class KernelVersion:
    """A parsed kernel version string (e.g. ``6.12.1``, ``7.4-rc1``)."""

    version: str
    components: tuple[int, ...] = field(default_factory=tuple)
    rc_num: Optional[int] = None
    is_queue: bool = False
    is_rc_by_name: bool = False

    # ------------------------------------------------------------------ parse

    @classmethod
    def parse(cls, version: str) -> "KernelVersion":
        is_queue = "-queue" in version
        is_rc_by_name = "-rc" in version

        rc_idx = version.find("-rc")
        if rc_idx >= 0:
            base = version[:rc_idx]
            # Rust: parse everything after "-rc" as the rc number, or None
            tail = version[rc_idx + 3 :]
            rc_num: Optional[int]
            if rc_idx + 3 < len(version):
                try:
                    rc_num = int(tail)
                except ValueError:
                    rc_num = None
            else:
                rc_num = 0  # bare "-rc" with no number
        else:
            base = version
            rc_num = None

        components: list[int] = []
        for part in base.split("."):
            try:
                components.append(int(part))
            except ValueError:
                pass  # Rust filter_map drops non-numeric parts

        return cls(
            version=version,
            components=tuple(components),
            rc_num=rc_num,
            is_queue=is_queue,
            is_rc_by_name=is_rc_by_name,
        )

    # ------------------------------------------------------------- properties

    def is_rc(self) -> bool:
        return self.rc_num is not None or self.is_rc_by_name

    def is_mainline(self) -> bool:
        if not self.components or self.components[0] == 0:
            return False
        if self.is_rc():
            return True
        if self.is_queue:
            return False
        # 2.6.x / 2.4.x special cases: three components == mainline
        if (
            len(self.components) >= 3
            and self.components[0] == 2
            and self.components[1] in (6, 4)
        ):
            return len(self.components) == 3
        return len(self.components) == 2

    def major(self) -> str:
        """The "major" (branch) portion: ``6.12`` from ``6.12.7``, ``2.6.27``
        from ``2.6.27.12``."""
        if not self.components:
            return ""
        if (
            len(self.components) >= 3
            and self.components[0] == 2
            and self.components[1] == 6
        ):
            return f"2.6.{self.components[2]}"
        if len(self.components) >= 2:
            return f"{self.components[0]}.{self.components[1]}"
        return ""

    def major_matches(self, other: "KernelVersion") -> bool:
        a, b = self.major(), other.major()
        return bool(a) and bool(b) and a == b

    def is_empty(self) -> bool:
        """The '0' placeholder used by dyads for unknown/absent versions."""
        return (
            self.version == "0"
            or self.components == ()
            or self.components == (0,)
        )

    # -------------------------------------------------------------- ordering

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, KernelVersion):
            return NotImplemented
        return self._cmp(other) == 0

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, KernelVersion):
            return NotImplemented
        return self._cmp(other) < 0

    def _cmp(self, other: "KernelVersion") -> int:
        # Special case for mainline vs stable of the same major version:
        # 6.12 < 6.12.1
        if self.major_matches(other):
            if self.is_mainline() and not other.is_mainline():
                return -1
            if not self.is_mainline() and other.is_mainline():
                return 1

        # Component-wise compare with zero padding
        max_len = max(len(self.components), len(other.components))
        for i in range(max_len):
            a = self.components[i] if i < len(self.components) else 0
            b = other.components[i] if i < len(other.components) else 0
            if a != b:
                return -1 if a < b else 1

        # RC status: rc sorts before final release
        if self.is_rc() and not other.is_rc():
            return -1
        if not self.is_rc() and other.is_rc():
            return 1
        if self.is_rc() and other.is_rc():
            a = self.rc_num if self.rc_num is not None else 0
            b = other.rc_num if other.rc_num is not None else 0
            return (a > b) - (a < b)
        return 0


EMPTY_VERSION = KernelVersion.parse("0")


def compare_kernel_versions(a: str, b: str) -> int:
    """Compare two version strings: -1/0/1 (port of the Rust helper)."""
    if a == b:
        return 0
    va, vb = KernelVersion.parse(a), KernelVersion.parse(b)
    return va._cmp(vb)


def is_ancestor(first: KernelVersion, test: KernelVersion) -> bool:
    """Version-only "is ``first`` contained in ``test``" check.

    Ports the fast paths of ``strak``'s ``do_is_ancestor``: equal versions are
    treated as contained (a bug introduced in 6.12.113 is present in 6.12.113;
    a fix released in 6.12.113 is present in 6.12.113).
    """
    if first.is_empty():
        # The root of the tree: everyone contains it.
        return True
    if first.major_matches(test):
        return first <= test
    if first.is_mainline() and first < test:
        return True
    return False


def cve_affects(version: str, ranges: list[tuple[str, str]]) -> bool:
    """Is ``version`` vulnerable, given a CVE's (introduced, fixed) pairs?

    Mirrors ``strak``'s ``print_unfixed_cves``: vulnerable iff some introduced
    side is an ancestor of ``version`` and no fixed side is.
    """
    test = KernelVersion.parse(version)
    must_look = False
    for introduced, fixed in ranges:
        if is_ancestor(KernelVersion.parse(introduced), test):
            must_look = True
            fixed_v = KernelVersion.parse(fixed)
            if fixed_v.is_empty():
                continue
            if is_ancestor(fixed_v, test):
                return False  # a fix reached the test version
    return must_look


def series_of(version: str) -> str:
    """The series (branch) a version belongs to: ``6.12`` for ``6.12.113``."""
    return KernelVersion.parse(version).major()
