"""SARIF 2.1.0 — findings for GitHub code scanning, IDEs and CI gates.

Shape decisions (the idea of SARIF output is borrowed from Strix, see CREDITS.md):

* one *rule* per finding group, one *result* per occurrence — nothing is merged away;
* agent verdicts ride along in ``properties.agentAssessments``; a ``false-positive``
  stays a normal result. There is deliberately no ``suppressions`` anywhere;
* agent-proposed findings are results too, tagged ``provenance: "agent-proposed"``;
* every message ends with a mitigation, or says plainly that none was recorded.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from mnexus import __version__
from mnexus.intelligence.assessments import finding_status
from mnexus.intelligence.finding_groups import FindingGroup, group_findings
from mnexus.models.finding import Finding, Severity
from mnexus.models.project import Project
from mnexus.reporting.generator import collect_findings

SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
INFO_URI = "https://github.com/jacksonfdam/medusa-nexus"

_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
          Severity.LOW: "note", Severity.INFO: "note"}
# GitHub code scanning ranks by this numeric string (CVSS-like), not by "level".
_SECURITY_SEVERITY = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.0",
                      Severity.LOW: "3.0", Severity.INFO: "0.5"}
_PATH_LINE = re.compile(r"^(?P<path>.+?):(?P<line>\d+)$")


def _location(loc: str | None) -> list[dict[str, Any]]:
    if not loc:
        return []
    m = _PATH_LINE.match(loc)
    art = {"uri": m["path"] if m else loc}
    phys: dict[str, Any] = {"artifactLocation": art}
    if m:
        phys["region"] = {"startLine": int(m["line"])}
    return [{"physicalLocation": phys}]


def _level(f: Finding, provenance: str) -> str:
    # An agent's claim must not trip a severity gate until a tool or a human proves it.
    return "note" if provenance == "agent-proposed" else _LEVEL[f.severity]


def _rule(group: FindingGroup, rule_id: str, provenance: str) -> dict[str, Any]:
    rep = group.representative
    props: dict[str, Any] = {
        "tags": [t for t in ("security", group.category, rep.cwe_id, rep.owasp_mobile, rep.masvs) if t],
    }
    if provenance == "tool":
        props["security-severity"] = _SECURITY_SEVERITY[rep.severity]
    return {
        "id": rule_id,
        "name": group.title,
        "shortDescription": {"text": group.title},
        "fullDescription": {"text": rep.description or group.title},
        "help": {"text": rep.remediation or "No remediation recorded by the engine."},
        "defaultConfiguration": {"level": _level(rep, provenance)},
        "properties": props,
    }


def _message(project: Project, f: Finding) -> str:
    st = finding_status(project, f.id)
    parts = [f.description or f.title, "", f"Mitigation: {f.remediation or 'no remediation recorded by the engine.'}"]
    for a in st.latest:
        note = " (display-only, not suppressed)" if a.verdict.value == "false-positive" else ""
        parts.append(f"Agent verdict ({a.author}): {a.verdict.value}{note}")
    if st.disputed:
        parts.append("DISPUTED: agents disagree on this finding.")
    for a in st.latest:
        parts.append(f"Agent mitigation ({a.author}): {a.mitigation}")
    return "\n".join(parts)


def _result(project: Project, f: Finding, group: FindingGroup, rule_id: str, rule_index: int, provenance: str,
            ordinal: int) -> dict[str, Any]:
    st = finding_status(project, f.id)
    # group + location + evidence + the n-th identical twin: multi-dex APKs report the same
    # pattern at the same "classes.dex", and GitHub folds equal fingerprints into one alert.
    ev = hashlib.sha1(f.evidence.encode()).hexdigest()[:12]  # noqa: S324 - fingerprint, not security
    fp = hashlib.sha1(f"{group.group_id}|{f.location or ''}|{ev}|{ordinal}".encode()).hexdigest()  # noqa: S324
    props: dict[str, Any] = {
        "findingId": f.id,
        "groupId": group.group_id,
        "occurrences": group.count,
        "severity": f.severity.value,
        "category": f.category.value,
        "sourceEngine": f.source_engine,
        "provenance": provenance,
        "disputed": st.disputed,
        "agentAssessments": [
            {"id": a.id, "author": a.author, "verdict": a.verdict.value, "confidence": a.confidence,
             "severityOpinion": a.severity_opinion.value if a.severity_opinion else None}
            for a in st.latest
        ],
    }
    for key, val in (("cwe", f.cwe_id), ("owaspMobile", f.owasp_mobile), ("masvs", f.masvs)):
        if val:
            props[key] = val
    res: dict[str, Any] = {
        "ruleId": rule_id,
        "ruleIndex": rule_index,
        "level": _level(f, provenance),
        "message": {"text": _message(project, f)},
        "partialFingerprints": {"mnexus/v1": fp},
        "properties": props,
    }
    locs = _location(f.location)
    if locs:
        res["locations"] = locs
    return res


def to_sarif(project: Project) -> dict[str, Any]:
    """The project's findings as a SARIF 2.1.0 log. Pure; no I/O."""
    rules: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    by_id: dict[str, Finding] = {}

    for provenance, findings, prefix in (
        ("tool", collect_findings(project), ""),
        ("agent-proposed", list(project.agent_findings), "agent/"),
    ):
        by_id.update({f.id: f for f in findings})
        for group in group_findings(findings):
            rule_id = f"{prefix}{group.category}/{group.group_id}"
            rules.append(_rule(group, rule_id, provenance))
            index = len(rules) - 1
            seen: dict[tuple[str | None, str], int] = {}
            for fid in group.occurrence_ids:
                f = by_id[fid]
                key = (f.location, f.evidence)
                seen[key] = seen.get(key, 0) + 1
                results.append(_result(project, f, group, rule_id, index, provenance, seen[key]))

    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "MedusaNexus", "version": __version__,
                                "informationUri": INFO_URI, "rules": rules}},
            "results": results,
        }],
    }
