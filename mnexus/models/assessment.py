"""Agent assessments — an AI agent's opinion on a finding, with receipts.

Anti-goals baked into the shape of this model (see the Phase 2 design):

* an agent verdict never replaces what a tool proved — there is no ``confirmed``
  verdict here, that word belongs to a live-device repro;
* ``severity_opinion`` is an opinion, stored beside ``Finding.severity``, never over it;
* ``false-positive`` is display-only, the finding stays visible everywhere;
* no assessment without a mitigation. "Looks fine" is not a deliverable.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator, model_validator

from mnexus.models.finding import Finding, FindingCategory, Severity

MAX_TEXT = 8_000
MAX_AUTHOR = 64
NEW = "new"

# Everything below 0x20 except \n and \t, plus DEL. Agents and APKs both feed this.
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def clean_text(value: str) -> str:
    """Strip control characters; keep newlines and tabs."""
    return _CONTROL.sub("", value)


def _required(value: str, name: str, cap: int = MAX_TEXT) -> str:
    cleaned = clean_text(value).strip()
    if not cleaned:
        raise ValueError(f"{name} must not be blank")
    if len(cleaned) > cap:
        raise ValueError(f"{name} is capped at {cap} characters (got {len(cleaned)})")
    return cleaned


class AssessmentVerdict(StrEnum):
    """What the agent concluded. Deliberately no CONFIRMED."""

    CONFIRMED_BY_SOURCE = "confirmed-by-source"
    LIKELY = "likely"
    FALSE_POSITIVE = "false-positive"
    NEEDS_HUMAN = "needs-human"


class _AssessmentFields(BaseModel):
    finding_id: str = Field(description='An existing FND id, or "new" together with `new_finding`.')
    verdict: AssessmentVerdict
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: str
    counter_evidence: str = ""
    severity_opinion: Severity | None = Field(
        default=None, description="What the agent thinks the severity should be. Never applied."
    )
    mitigation: str

    @field_validator("finding_id")
    @classmethod
    def _finding_id(cls, v: str) -> str:
        return _required(v, "finding_id", 64)

    @field_validator("evidence", "mitigation")
    @classmethod
    def _need_text(cls, v: str, info: Any) -> str:
        return _required(v, info.field_name)

    @field_validator("counter_evidence")
    @classmethod
    def _opt_text(cls, v: str) -> str:
        cleaned = clean_text(v).strip()
        if len(cleaned) > MAX_TEXT:
            raise ValueError(f"counter_evidence is capped at {MAX_TEXT} characters")
        return cleaned


class NewFindingProposal(BaseModel):
    """A finding the agent found that no tool did. Lives in ``Project.agent_findings``."""

    title: str
    description: str
    severity: Severity
    category: FindingCategory
    evidence: str
    location: str | None = None
    remediation: str | None = None

    @field_validator("title", "description", "evidence")
    @classmethod
    def _need_text(cls, v: str, info: Any) -> str:
        return _required(v, info.field_name)

    @model_validator(mode="after")
    def _is_a_valid_finding(self) -> NewFindingProposal:
        self.to_finding()  # raises the Finding invariant (remediation for CRITICAL/HIGH)
        return self

    def to_finding(self) -> Finding:
        return Finding(
            title=self.title,
            description=self.description,
            severity=self.severity,
            category=self.category,
            source_engine="agent",
            evidence=self.evidence,
            location=self.location,
            remediation=self.remediation,
        )


class AssessmentSubmission(_AssessmentFields):
    """What a client sends. ``author`` is a label, never an identity."""

    author: str = "api"
    new_finding: NewFindingProposal | None = None

    @field_validator("author")
    @classmethod
    def _author(cls, v: str) -> str:
        return _required(v, "author", MAX_AUTHOR)

    @model_validator(mode="after")
    def _new_finding_matches_id(self) -> AssessmentSubmission:
        if self.finding_id == NEW and self.new_finding is None:
            raise ValueError('finding_id "new" requires new_finding')
        if self.finding_id != NEW and self.new_finding is not None:
            raise ValueError('new_finding is only allowed with finding_id "new"')
        return self


class AgentAssessment(_AssessmentFields):
    """A stored assessment. History is kept: later opinions append, nothing is rewritten."""

    id: str = Field(default_factory=lambda: f"ASM-{uuid4().hex[:8].upper()}")
    author: str
    proposed_finding_id: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("author")
    @classmethod
    def _author(cls, v: str) -> str:
        return _required(v, "author", MAX_AUTHOR)
