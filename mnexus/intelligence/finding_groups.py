"""Lossless duplicate grouping.

The same pattern shows up in every library and framework. Grouping gives reports
and SARIF a rule per pattern and a count per rule — but every occurrence keeps its
id and location. Unlike ``_collapse_native_duplicates`` nothing is merged away.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from mnexus.models.finding import Finding, Severity

_SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
# " in libfoo.so" / " in Bar.java" — a trailing file name, nothing else.
_TRAILING_FILE = re.compile(r"\s+in\s+\S*\.\w+$")


@dataclass(frozen=True)
class FindingGroup:
    group_id: str
    category: str
    title: str
    count: int
    occurrence_ids: tuple[str, ...]
    locations: tuple[str, ...]
    representative: Finding


def _base_title(title: str) -> str:
    return _TRAILING_FILE.sub("", title).strip()


def group_findings(findings: list[Finding]) -> list[FindingGroup]:
    """Group by (category, title without trailing file, CWE). Order: severity, then title."""
    buckets: dict[tuple[str, str, str | None], list[Finding]] = {}
    for f in findings:
        key = (f.category.value, _base_title(f.title).lower(), f.cwe_id)
        buckets.setdefault(key, []).append(f)

    groups: list[FindingGroup] = []
    for key, members in buckets.items():
        rep = min(members, key=lambda m: (_SEVERITY_ORDER.index(m.severity), m.id))
        digest = hashlib.sha1("\x1f".join(str(k) for k in key).encode()).hexdigest()[:10]  # noqa: S324 - id, not security
        groups.append(
            FindingGroup(
                group_id=digest,
                category=key[0],
                title=_base_title(rep.title),
                count=len(members),
                occurrence_ids=tuple(m.id for m in sorted(members, key=lambda m: m.id)),
                locations=tuple(m.location for m in sorted(members, key=lambda m: m.id) if m.location),
                representative=rep,
            )
        )
    groups.sort(key=lambda g: (_SEVERITY_ORDER.index(g.representative.severity), g.title, g.group_id))
    return groups
