"""What should an agent look at next? A pure ranking, no I/O.

The route supplies ``native_libs`` (lib path -> ``"ready" | "none"``) so this
module stays testable without a zip or a Ghidra install.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Literal

from mnexus.intelligence.assessments import finding_status
from mnexus.models.finding import Severity
from mnexus.models.project import Project
from mnexus.reporting.generator import collect_findings

Kind = Literal["assess_finding", "attack_component", "corroborate_agent_finding", "decompile_native",
               "resolve_dispute"]

DEFAULT_LIMIT = 20
MAX_LIMIT = 100


@dataclass(frozen=True)
class NextAction:
    kind: Kind
    target: str
    reason: str
    priority: int
    tool: str
    args: dict[str, str] = field(default_factory=dict)


def rank_next_actions(project: Project, native_libs: Mapping[str, str], limit: int = DEFAULT_LIMIT) -> list[NextAction]:
    limit = max(1, min(MAX_LIMIT, limit))
    pid = project.id
    out: list[NextAction] = []

    for f in collect_findings(project):
        if f.severity not in (Severity.CRITICAL, Severity.HIGH):
            continue
        st = finding_status(project, f.id)
        if st.assessors and not st.disputed:
            continue
        if st.disputed:
            # More agent opinions cannot settle this one, and an item that never leaves the
            # queue would pin a looping agent. Park it below fresh work, flagged for a person.
            out.append(NextAction(
                "resolve_dispute", f.id,
                f"{f.severity.value.upper()} finding, disputed between assessors — a human must tie-break; "
                "do not assess it again", 50, "get_finding", {"project_id": pid, "finding_id": f.id},
            ))
            continue
        out.append(NextAction(
            "assess_finding", f.id, f"{f.severity.value.upper()} finding with no agent verdict yet",
            100 if f.severity is Severity.CRITICAL else 90,
            "get_finding", {"project_id": pid, "finding_id": f.id},
        ))

    surface = project.attack_surface
    for comp in surface.exported_components if surface else []:
        if any(comp.name in a.target for a in project.exploit_attempts):
            continue
        out.append(NextAction(
            "attack_component", comp.name, f"exported {comp.component_type} with no PoC attempt", 80,
            "plan_attack", {"project_id": pid},
        ))

    for f in project.agent_findings:
        if any(a.author != _proposer(project, f.id) for a in project.assessments if a.finding_id == f.id):
            continue
        out.append(NextAction(
            "corroborate_agent_finding", f.id, "agent-proposed finding with no second opinion — needs proof", 70,
            "get_finding", {"project_id": pid, "finding_id": f.id},
        ))

    for lib, state in native_libs.items():
        if state == "none":
            out.append(NextAction(
                "decompile_native", lib, "native library never decompiled", 60,
                "decompile_native", {"project_id": pid, "lib": lib},
            ))

    out.sort(key=lambda a: (-a.priority, a.target))
    return out[:limit]


def _proposer(project: Project, finding_id: str) -> str | None:
    for a in project.assessments:
        if a.proposed_finding_id == finding_id:
            return a.author
    return None
