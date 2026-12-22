"""Kernel version parsing and comparison.

A faithful Python port of the kernel.org CNA's own semantics, defined in
``tools/cve_utils/src/version_utils.rs`` of the vulns.git repository,
verified against the Rust test vectors in ``tests/test_versions.py``:

* A version is ``mainline`` if it has exactly two components (``7.4``),
  or three components starting with ``2.6``/``2.4`` (``2.6.27``),
  or carries an ``-rc`` suffix.  ``6.8.1-queue`` is never mainline.
* Within the same major (``X.Y``), a mainline release sorts *before* the
  stable series it spawns: ``6.12 < 6.12.1``.
* ``-rc`` releases sort before the final release: ``6.13-rc2 < 6.13``.
* Otherwise comparison is component-wise with zero padding:
  ``4.19.123 > 4.19.12``, ``6.1 > 6.0.100``.

The ordering drives chart series sorting (``6.18`` above ``6.6``) and the
release calendar's notion of a series' newest release.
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


def series_of(version: str) -> str:
    """The series (branch) a version belongs to: ``6.12`` for ``6.12.113``."""
    return KernelVersion.parse(version).major()
