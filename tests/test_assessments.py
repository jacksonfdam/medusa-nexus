"""Assessment logic — submit, idempotency, status, disputes, orphans."""

from __future__ import annotations

from pathlib import Path

import pytest

from mnexus.intelligence.assessments import (
    MAX_ASSESSMENTS,
    AssessmentError,
    finding_status,
    split_orphans,
    submit,
)
from mnexus.models.assessment import AssessmentVerdict
from mnexus.models.finding import Severity
from mnexus.reporting.generator import collect_findings

from .assessment_helpers import make_finding, make_project, proposal, sub


def test_unknown_finding_is_refused(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding()])
    with pytest.raises(AssessmentError) as e:
        submit(p, sub("FND-NOPE"))
    assert e.value.kind == "unknown_finding"


def test_new_finding_goes_to_agent_findings_not_tool_totals(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding()])
    a, created = submit(p, sub("new", new_finding=proposal()))
    assert created
    assert len(p.agent_findings) == 1
    assert p.agent_findings[0].source_engine == "agent"
    assert a.proposed_finding_id == p.agent_findings[0].id
    assert [f.id for f in collect_findings(p)] == ["FND-1"]


def test_severity_opinion_never_touches_the_finding(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding(sev=Severity.CRITICAL)])
    submit(p, sub(severity_opinion="low"))
    assert collect_findings(p)[0].severity is Severity.CRITICAL


def test_exact_resubmission_is_idempotent(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding()])
    a1, c1 = submit(p, sub())
    a2, c2 = submit(p, sub())
    assert (c1, c2) == (True, False)
    assert a1.id == a2.id
    assert len(p.assessments) == 1


def test_changed_verdict_appends_and_latest_drives_headline(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding()])
    submit(p, sub(verdict="likely"))
    submit(p, sub(verdict="false-positive", evidence="dead code, never called"))
    assert len(p.assessments) == 2
    st = finding_status(p, "FND-1")
    assert st.headline is AssessmentVerdict.FALSE_POSITIVE
    assert not st.disputed
    assert st.assessors == 1


def test_two_authors_disagreeing_is_disputed(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding()])
    submit(p, sub(verdict="false-positive", author="a"))
    submit(p, sub(verdict="confirmed-by-source", author="b"))
    st = finding_status(p, "FND-1")
    assert st.disputed
    assert st.assessors == 2


def test_unassessed_finding_has_no_headline(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding()])
    st = finding_status(p, "FND-1")
    assert st.headline is None
    assert st.assessors == 0


def test_cap_is_enforced(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding()])
    for i in range(MAX_ASSESSMENTS):
        submit(p, sub(evidence=f"e{i}"))
    with pytest.raises(AssessmentError) as e:
        submit(p, sub(evidence="one too many"))
    assert e.value.kind == "limit"


def test_orphans_are_split_out(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding()])
    submit(p, sub())
    p.attack_surface.findings.clear()  # a rescan replaced the findings
    attached, orphaned = split_orphans(p)
    assert attached == []
    assert len(orphaned) == 1


def test_assessment_of_agent_finding_is_attached(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding()])
    a, _ = submit(p, sub("new", new_finding=proposal()))
    second, _ = submit(p, sub(a.proposed_finding_id or "", author="agent-b"))
    attached, orphaned = split_orphans(p)
    assert {x.id for x in attached} == {a.id, second.id}
    assert orphaned == []


def test_false_positive_finding_stays_in_collect_findings(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding()])
    submit(p, sub(verdict="false-positive"))
    assert [f.id for f in collect_findings(p)] == ["FND-1"]


def test_resubmit_with_changed_confidence_or_opinion_is_a_new_record(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding()])
    first, _ = submit(p, sub(confidence=0.2))
    second, created = submit(p, sub(confidence=0.95, severity_opinion="low", counter_evidence="new"))
    assert created
    assert second.id != first.id
    assert finding_status(p, "FND-1").latest[-1].confidence == 0.95
    _, replay = submit(p, sub(confidence=0.95, severity_opinion="low", counter_evidence="new"))
    assert not replay
