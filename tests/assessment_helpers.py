"""Shared builders for the assessment tests (not a test module)."""

from __future__ import annotations

from pathlib import Path

from mnexus.models.assessment import AssessmentSubmission, NewFindingProposal
from mnexus.models.attack_surface import AttackSurface
from mnexus.models.finding import Finding, FindingCategory, Severity
from mnexus.models.project import Project


def make_finding(
    fid: str = "FND-1", sev: Severity = Severity.CRITICAL, title: str = "Hardcoded AES key",
    location: str | None = "a/B.java:10", cwe: str | None = "CWE-321",
    category: FindingCategory = FindingCategory.CRYPTO,
) -> Finding:
    return Finding(
        id=fid, title=title, description="desc", severity=sev, category=category,
        source_engine="jadx", evidence="byte[] k = ...", location=location, cwe_id=cwe,
        remediation="move to keystore",
    )


def make_project(tmp_path: Path, findings: list[Finding] | None = None) -> Project:
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"x")
    p = Project.from_apk(apk, "com.x", "1.0")
    p.attack_surface = AttackSurface(findings=findings or [])
    return p


def sub(finding_id: str = "FND-1", **kw: object) -> AssessmentSubmission:
    base: dict[str, object] = {
        "finding_id": finding_id, "verdict": "likely", "confidence": 0.6,
        "evidence": "seen in source", "mitigation": "use the keystore", "author": "agent-a",
    }
    base.update(kw)
    return AssessmentSubmission.model_validate(base)


def proposal(**kw: object) -> NewFindingProposal:
    base: dict[str, object] = {
        "title": "Debug endpoint left on", "description": "d", "severity": "medium",
        "category": FindingCategory.CRYPTO.value, "evidence": "if (DEBUG) expose()",
    }
    base.update(kw)
    return NewFindingProposal.model_validate(base)
