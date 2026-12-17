"""Agent assessments — submit, status, disputes, orphans.

Pure project-in, project-out. No I/O and no ``await``: the API route loads the
project, calls :func:`submit`, saves it, and nothing can interleave in between.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from mnexus.models.assessment import NEW, AgentAssessment, AssessmentSubmission, AssessmentVerdict
from mnexus.models.finding import Finding
from mnexus.models.project import Project
from mnexus.reporting.generator import collect_findings

# A runaway agent gets a wall, not an ever-growing SQLite row.
MAX_ASSESSMENTS = 2000

ErrorKind = Literal["unknown_finding", "limit", "invalid"]


class AssessmentError(ValueError):
    """A submission the project cannot take. ``kind`` maps to an HTTP status."""

    def __init__(self, kind: ErrorKind, message: str) -> None:
        super().__init__(message)
        self.kind = kind


@dataclass(frozen=True)
class FindingStatus:
    finding_id: str
    headline: AssessmentVerdict | None
    disputed: bool
    assessors: int
    latest: tuple[AgentAssessment, ...]


def known_finding_ids(project: Project) -> set[str]:
    return {f.id for f in collect_findings(project)} | {f.id for f in project.agent_findings}


def _same(a: AgentAssessment, finding_id: str, sub: AssessmentSubmission) -> bool:
    return (
        a.finding_id == finding_id
        and a.author == sub.author
        and a.verdict == sub.verdict
        and a.evidence == sub.evidence
        and a.mitigation == sub.mitigation
        and a.confidence == sub.confidence
        and a.counter_evidence == sub.counter_evidence
        and a.severity_opinion == sub.severity_opinion
    )


def _existing_proposal(project: Project, sub: AssessmentSubmission) -> Finding | None:
    assert sub.new_finding is not None
    n = sub.new_finding
    for f in project.agent_findings:
        if f.title == n.title and f.evidence == n.evidence and f.location == n.location:
            return f
    return None


def submit(project: Project, sub: AssessmentSubmission) -> tuple[AgentAssessment, bool]:
    """Record an assessment. Returns ``(assessment, created)``; ``created`` is False on a replay."""
    proposed: Finding | None = None
    if sub.finding_id == NEW:
        proposed = _existing_proposal(project, sub)
        finding_id = proposed.id if proposed else ""
    else:
        finding_id = sub.finding_id
        if finding_id not in known_finding_ids(project):
            raise AssessmentError("unknown_finding", f"no finding {finding_id!r} in project {project.id}")

    if finding_id:
        for a in project.assessments:
            if _same(a, finding_id, sub):
                return a, False  # a retrying agent must not grow the store

    if len(project.assessments) >= MAX_ASSESSMENTS:
        raise AssessmentError("limit", f"assessment limit ({MAX_ASSESSMENTS}) reached for {project.id}")

    if sub.finding_id == NEW and proposed is None:
        assert sub.new_finding is not None
        proposed = sub.new_finding.to_finding()
        project.agent_findings.append(proposed)
        finding_id = proposed.id

    record = AgentAssessment(
        finding_id=finding_id,
        verdict=sub.verdict,
        confidence=sub.confidence,
        evidence=sub.evidence,
        counter_evidence=sub.counter_evidence,
        severity_opinion=sub.severity_opinion,
        mitigation=sub.mitigation,
        author=sub.author,
        proposed_finding_id=proposed.id if proposed else None,
    )
    project.assessments.append(record)
    return record, True


_AGREE = {AssessmentVerdict.CONFIRMED_BY_SOURCE, AssessmentVerdict.LIKELY}


def finding_status(project: Project, finding_id: str) -> FindingStatus:
    """Latest opinion per author; the newest of those is the headline."""
    per_author: dict[str, tuple[int, AgentAssessment]] = {}
    for idx, a in enumerate(project.assessments):
        if a.finding_id == finding_id:
            per_author[a.author] = (idx, a)
    ordered = sorted(per_author.values(), key=lambda t: t[0])
    latest = tuple(a for _, a in ordered)
    verdicts = {a.verdict for a in latest}
    disputed = AssessmentVerdict.FALSE_POSITIVE in verdicts and bool(verdicts & _AGREE)
    return FindingStatus(
        finding_id=finding_id,
        headline=latest[-1].verdict if latest else None,
        disputed=disputed,
        assessors=len(latest),
        latest=latest,
    )


def split_orphans(project: Project) -> tuple[list[AgentAssessment], list[AgentAssessment]]:
    """``(attached, orphaned)``. A rescan replaces finding ids; nothing may crash on the leftovers."""
    known = known_finding_ids(project)
    attached = [a for a in project.assessments if a.finding_id in known]
    orphaned = [a for a in project.assessments if a.finding_id not in known]
    return attached, orphaned
