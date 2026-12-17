"""Agent assessment model — verdict vocabulary, mandatory mitigation, hostile text."""

from __future__ import annotations

from pathlib import Path

import pytest

from mnexus.models.assessment import (
    MAX_TEXT,
    AgentAssessment,
    AssessmentSubmission,
    AssessmentVerdict,
    NewFindingProposal,
)
from mnexus.models.finding import FindingCategory, Severity
from mnexus.models.project import Project


def _sub(**kw: object) -> AssessmentSubmission:
    base: dict[str, object] = {
        "finding_id": "FND-1",
        "verdict": "likely",
        "confidence": 0.7,
        "evidence": "key at Foo.java:12",
        "mitigation": "move the key to the keystore",
    }
    base.update(kw)
    return AssessmentSubmission.model_validate(base)


def _proposal(**kw: object) -> dict[str, object]:
    base: dict[str, object] = {
        "title": "Hardcoded token",
        "description": "d",
        "severity": "medium",
        "category": FindingCategory.CRYPTO.value,
        "evidence": "tok = 'abc'",
    }
    base.update(kw)
    return base


@pytest.mark.parametrize("bad", ["confirmed", "CONFIRMED", "proven"])
def test_confirmed_is_not_a_verdict(bad: str) -> None:
    with pytest.raises(ValueError):  # noqa: PT011 - pydantic wraps it, value is the point
        AssessmentVerdict(bad)


def test_mitigation_is_mandatory() -> None:
    with pytest.raises(ValueError, match="mitigation"):
        _sub(mitigation="   ")


def test_evidence_is_mandatory_and_capped() -> None:
    with pytest.raises(ValueError, match="evidence"):
        _sub(evidence="  ")
    with pytest.raises(ValueError, match=str(MAX_TEXT)):
        _sub(evidence="x" * (MAX_TEXT + 1))


@pytest.mark.parametrize(("conf", "ok"), [(-0.1, False), (1.1, False), (0, True), (1, True)])
def test_confidence_bounds(conf: float, ok: bool) -> None:
    if ok:
        assert _sub(confidence=conf).confidence == conf
    else:
        with pytest.raises(ValueError, match="confidence"):
            _sub(confidence=conf)


def test_control_chars_are_stripped() -> None:
    s = _sub(evidence="a\x00b\x1bc\nd\te", mitigation="fix\x00 it", author="ag\x1bent")
    assert s.evidence == "abc\nd\te"
    assert s.mitigation == "fix it"
    assert s.author == "agent"


def test_author_is_a_bounded_label() -> None:
    with pytest.raises(ValueError, match="author"):
        _sub(author="")
    with pytest.raises(ValueError, match="author"):
        _sub(author="a" * 65)


def test_new_requires_proposal_and_existing_forbids_it() -> None:
    with pytest.raises(ValueError, match="new_finding"):
        _sub(finding_id="new")
    with pytest.raises(ValueError, match="new_finding"):
        _sub(finding_id="FND-1", new_finding=_proposal())
    assert _sub(finding_id="new", new_finding=_proposal()).new_finding is not None


def test_proposal_obeys_finding_invariant() -> None:
    with pytest.raises(ValueError, match="remediation"):
        NewFindingProposal.model_validate(_proposal(severity="critical"))
    ok = NewFindingProposal.model_validate(_proposal(severity="critical", remediation="rotate"))
    assert ok.severity is Severity.CRITICAL


def test_assessment_record_gets_id_and_timestamp() -> None:
    a = AgentAssessment(
        finding_id="FND-1", verdict=AssessmentVerdict.LIKELY, confidence=0.5,
        evidence="e", mitigation="m", author="mcp:x",
    )
    assert a.id.startswith("ASM-")
    assert a.created_at is not None


def test_old_project_payload_loads(tmp_path: Path) -> None:
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"x")
    p = Project.from_apk(apk, "com.x", "1.0")
    payload = p.model_dump(mode="json")
    del payload["assessments"], payload["agent_findings"]
    loaded = Project.model_validate(payload)
    assert loaded.assessments == []
    assert loaded.agent_findings == []
