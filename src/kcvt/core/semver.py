"""Plain numeric ``X.Y.Z`` version parsing and comparison.

The order semantics the GitHub-era projects need - Kubernetes tags
(``v1.38.0``) and curl releases (``8.24.0``) - are the boring ones: strip
an optional ``v`` prefix and any pre-release suffix, then compare the
integer components with zero padding (``8.9 < 8.14``, ``1.5.5 < 1.38.0``).
The kernel's own far stranger semantics (``-rc`` sorts before final,
``6.12 < 6.12.1``, ``2.6.x`` mainline rules) stay in
``projects/kernel/versions.py``, a port of the CNA's Rust code.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import total_ordering

_NUM = re.compile(r"\d+")


@total_ordering
@dataclass(frozen=True)
class SemVersion:
    """A parsed numeric dotted version (e.g. ``8.14.4``, ``v1.5.5``)."""

    version: str
    components: tuple[int, ...] = ()

    # ------------------------------------------------------------------ parse

    @classmethod
    def parse(cls, version: str) -> "SemVersion":
        raw = (version or "").strip()
        if raw[:1] in ("v", "V"):
            raw = raw[1:]
        # drop pre-release / build suffixes: "1.2.0-beta.1" -> "1.2.0"
        raw = raw.split("+")[0].split("-")[0]
        return cls(
            version=version or "",
            components=tuple(int(m.group()) for m in _NUM.finditer(raw)),
        )

    # ------------------------------------------------------------- properties

    def major(self) -> str:
        """The series (branch) portion: ``8.14`` from ``8.14.4``."""
        if len(self.components) >= 2:
            return f"{self.components[0]}.{self.components[1]}"
        if self.components:
            return str(self.components[0])
        return self.version

    # -------------------------------------------------------------- ordering

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SemVersion):
            return NotImplemented
        return self._cmp(other) == 0

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, SemVersion):
            return NotImplemented
        return self._cmp(other) < 0

    def _cmp(self, other: "SemVersion") -> int:
        # component-wise compare with zero padding: (8, 14) < (8, 14, 4)
        max_len = max(len(self.components), len(other.components))
        for i in range(max_len):
            a = self.components[i] if i < len(self.components) else 0
            b = other.components[i] if i < len(other.components) else 0
            if a != b:
                return -1 if a < b else 1
        return 0


def series_of(version: str) -> str:
    """The series a version belongs to: ``1.5`` for ``v1.5.5``."""
    return SemVersion.parse(version).major()
