"""Lossless duplicate grouping."""

from __future__ import annotations

from mnexus.intelligence.finding_groups import group_findings
from mnexus.models.finding import Severity

from .assessment_helpers import make_finding


def test_same_pattern_in_many_libs_is_one_group_with_all_occurrences() -> None:
    fs = [make_finding(f"FND-{i}", title=f"Anti-Frida tripwire in lib{c}.so", location=f"lib/{c}.so")
          for i, c in enumerate("abc")]
    groups = group_findings(fs)
    assert len(groups) == 1
    g = groups[0]
    assert g.count == 3
    assert set(g.occurrence_ids) == {"FND-0", "FND-1", "FND-2"}
    assert len(g.locations) == 3


def test_grouping_is_lossless() -> None:
    fs = [make_finding("FND-1", title="A in x.so"), make_finding("FND-2", title="A in y.so"),
          make_finding("FND-3", title="B"), make_finding("FND-4", title="B", cwe="CWE-1")]
    groups = group_findings(fs)
    assert sum(g.count for g in groups) == len(fs)
    assert sorted(i for g in groups for i in g.occurrence_ids) == ["FND-1", "FND-2", "FND-3", "FND-4"]


def test_different_cwe_splits_groups() -> None:
    fs = [make_finding("FND-1", cwe="CWE-1"), make_finding("FND-2", cwe="CWE-2")]
    assert len(group_findings(fs)) == 2


def test_empty_input() -> None:
    assert group_findings([]) == []


def test_order_is_severity_then_title_and_stable() -> None:
    fs = [make_finding("FND-1", sev=Severity.LOW, title="b"),
          make_finding("FND-2", sev=Severity.CRITICAL, title="z"),
          make_finding("FND-3", sev=Severity.LOW, title="a")]
    first = [g.title for g in group_findings(fs)]
    assert first == ["z", "a", "b"]
    assert first == [g.title for g in group_findings(list(reversed(fs)))]


def test_group_id_is_stable() -> None:
    f = make_finding()
    assert group_findings([f])[0].group_id == group_findings([f])[0].group_id
    assert len(group_findings([f])[0].group_id) == 10
