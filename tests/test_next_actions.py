"""Next-actions ranking — what should an agent look at next."""

from __future__ import annotations

from pathlib import Path

from mnexus.intelligence.assessments import submit
from mnexus.intelligence.next_actions import rank_next_actions
from mnexus.models.attack_surface import ExportedComponent
from mnexus.models.exploit import ExploitAttempt, ExploitVerdict, PocKind
from mnexus.models.finding import Severity

from .assessment_helpers import make_finding, make_project, proposal, sub

TOOLS = {"get_finding", "plan_attack", "decompile_native", "submit_assessment"}


def _kinds(actions) -> list[str]:  # type: ignore[no-untyped-def]
    return [a.kind for a in actions]


def test_critical_then_high_then_the_rest(tmp_path: Path) -> None:
    p = make_project(tmp_path, [
        make_finding("FND-H", sev=Severity.HIGH, title="h"),
        make_finding("FND-C", sev=Severity.CRITICAL, title="c"),
        make_finding("FND-M", sev=Severity.MEDIUM, title="m"),
    ])
    p.attack_surface.exported_components.append(ExportedComponent(name=".Deep", component_type="activity"))
    actions = rank_next_actions(p, {"lib/arm64-v8a/libx.so": "none"})
    assert [a.target for a in actions][:2] == ["FND-C", "FND-H"]
    assert _kinds(actions) == ["assess_finding", "assess_finding", "attack_component", "decompile_native"]
    assert "FND-M" not in [a.target for a in actions]


def test_assessed_findings_drop_out(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding()])
    submit(p, sub())
    assert rank_next_actions(p, {}) == []


def test_disputed_finding_goes_to_a_human_and_ranks_below_fresh_work(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding("FND-D"), make_finding("FND-M", sev=Severity.HIGH, title="m", cwe=None)])
    submit(p, sub("FND-D", verdict="false-positive", author="a"))
    submit(p, sub("FND-D", verdict="likely", author="b"))
    acts = rank_next_actions(p, {"lib/a/x.so": "none"})
    assert [a.target for a in acts] == ["FND-M", "lib/a/x.so", "FND-D"]
    dispute = acts[-1]
    assert dispute.kind == "resolve_dispute"
    assert "human" in dispute.reason.lower()


def test_component_with_an_attempt_drops_out(tmp_path: Path) -> None:
    p = make_project(tmp_path)
    p.attack_surface.exported_components.append(ExportedComponent(name=".ui.Deep", component_type="activity"))
    assert _kinds(rank_next_actions(p, {})) == ["attack_component"]
    p.exploit_attempts.append(ExploitAttempt(
        technique="exported-activity", title="t", target="com.x/.ui.Deep",
        verdict=ExploitVerdict.PROVABLE, poc_kind=PocKind.ADB, rationale="r", mitigation="m",
    ))
    assert rank_next_actions(p, {}) == []


def test_native_only_when_not_decompiled(tmp_path: Path) -> None:
    p = make_project(tmp_path)
    acts = rank_next_actions(p, {"lib/a/x.so": "none", "lib/a/y.so": "ready"})
    assert [a.target for a in acts] == ["lib/a/x.so"]
    assert acts[0].args == {"project_id": p.id, "lib": "lib/a/x.so"}


def test_agent_finding_needs_a_second_opinion(tmp_path: Path) -> None:
    p = make_project(tmp_path)
    a, _ = submit(p, sub("new", new_finding=proposal(), author="proposer"))
    fid = a.proposed_finding_id or ""
    acts = rank_next_actions(p, {})
    assert _kinds(acts) == ["corroborate_agent_finding"]
    assert acts[0].target == fid
    submit(p, sub(fid, author="someone-else"))
    assert rank_next_actions(p, {}) == []


def test_tools_named_exist_and_args_fit(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding()])
    p.attack_surface.exported_components.append(ExportedComponent(name=".A", component_type="activity"))
    for a in rank_next_actions(p, {"lib/a/x.so": "none"}):
        assert a.tool in {"get_finding", "plan_attack", "decompile_native"}
        assert a.args["project_id"] == p.id


def test_deterministic_and_limit_clamped(tmp_path: Path) -> None:
    fs = [make_finding(f"FND-{i}", title=f"t{i}") for i in range(30)]
    p = make_project(tmp_path, fs)
    one = rank_next_actions(p, {})
    assert one == rank_next_actions(p, {})
    assert len(one) == 20
    assert len(rank_next_actions(p, {}, limit=0)) == 1
    assert len(rank_next_actions(p, {}, limit=1000)) == 30


def test_nothing_to_do(tmp_path: Path) -> None:
    assert rank_next_actions(make_project(tmp_path), {}) == []
