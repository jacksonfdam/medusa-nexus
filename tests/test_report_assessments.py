"""Reports carry agent assessments — beside the tool results, never over them."""

from __future__ import annotations

import json
from pathlib import Path

from mnexus.intelligence.assessments import submit
from mnexus.reporting.generator import ReportFormat, ReportGenerator, ReportTemplate

from .assessment_helpers import make_finding, make_project, proposal, sub


def _render(project, tmp_path: Path, fmt: ReportFormat) -> str:  # type: ignore[no-untyped-def]
    out = tmp_path / f"r.{fmt.value}"
    ReportGenerator(project).generate(ReportTemplate.TECHNICAL, fmt, str(out))
    return out.read_text()


def test_empty_project_is_honest(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding()])
    md = _render(p, tmp_path, ReportFormat.MARKDOWN)
    assert "## Agent Assessments" in md
    assert "No agent assessments" in md
    data = json.loads(_render(p, tmp_path, ReportFormat.JSON))
    assert data["assessments"] == []
    assert data["agent_findings"] == []
    assert data["orphaned_assessments"] == []


def test_assessed_finding_shows_badge_evidence_and_mitigation(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding()])
    submit(p, sub(evidence="used in Foo.encrypt", mitigation="use the Keystore", counter_evidence="no guard found",
                  severity_opinion="medium"))
    md = _render(p, tmp_path, ReportFormat.MARKDOWN)
    assert "AGENT-ASSESSED · LIKELY" in md
    assert "used in Foo.encrypt" in md
    assert "use the Keystore" in md
    assert "no guard found" in md
    assert "opinion: medium" in md.lower()
    assert "tool severity: critical" in md.lower()


def test_false_positive_is_display_only(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding()])
    before = json.loads(_render(p, tmp_path, ReportFormat.JSON))
    submit(p, sub(verdict="false-positive"))
    after = json.loads(_render(p, tmp_path, ReportFormat.JSON))
    assert after["findings_by_severity"] == before["findings_by_severity"]
    assert after["risk_score"] == before["risk_score"]
    assert [f["id"] for f in after["findings"]] == ["FND-1"]
    assert "FND-1" in _render(p, tmp_path, ReportFormat.MARKDOWN)


def test_agent_finding_is_apart_from_tool_totals(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding()])
    before = json.loads(_render(p, tmp_path, ReportFormat.JSON))
    submit(p, sub("new", new_finding=proposal(severity="high", remediation="patch it")))
    after = json.loads(_render(p, tmp_path, ReportFormat.JSON))
    for key in ("risk_score", "findings_by_severity", "findings_by_category"):
        assert after[key] == before[key]
    assert len(after["findings"]) == 1
    assert len(after["agent_findings"]) == 1
    md = _render(p, tmp_path, ReportFormat.MARKDOWN)
    assert "NEEDS PROOF" in md
    assert "Debug endpoint left on" in md


def test_disputed_finding_says_so(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding()])
    submit(p, sub(verdict="false-positive", author="a"))
    submit(p, sub(verdict="confirmed-by-source", author="b"))
    assert "DISPUTED" in _render(p, tmp_path, ReportFormat.MARKDOWN)


def test_orphan_renders_without_raising(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding()])
    submit(p, sub())
    p.attack_surface.findings.clear()
    md = _render(p, tmp_path, ReportFormat.MARKDOWN)
    assert "Orphaned assessments" in md
    data = json.loads(_render(p, tmp_path, ReportFormat.JSON))
    assert len(data["orphaned_assessments"]) == 1
    assert "Orphaned" in _render(p, tmp_path, ReportFormat.HTML)


def _outside_fences(markdown: str) -> list[str]:
    """Lines a Markdown renderer would treat as live (not inside a fenced block)."""
    live: list[str] = []
    fence: str | None = None
    for line in markdown.splitlines():
        stripped = line.strip()
        ticks = len(stripped) - len(stripped.lstrip("`"))
        if fence is None:
            if ticks >= 3:
                fence = "`" * ticks
                continue
            live.append(line)
        elif ticks >= len(fence) and set(stripped) == {"`"}:
            fence = None
    return live


def test_hostile_text_cannot_break_out_of_its_fence(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding()])
    evil = "```\n# Injected heading\n<script>alert(1)</script>\n````"
    submit(p, sub(evidence=evil, mitigation="```\n## Also injected", counter_evidence="~~~\n# Third"))
    md = _render(p, tmp_path, ReportFormat.MARKDOWN)
    live = _outside_fences(md[md.index("## Agent Assessments"):])
    assert not any("Injected heading" in line or "Also injected" in line or "# Third" in line for line in live)
    assert not any("<script>" in line for line in live)


def test_html_escapes_agent_text_and_has_the_section(tmp_path: Path) -> None:
    p = make_project(tmp_path, [make_finding()])
    submit(p, sub(evidence="<script>alert(1)</script>", mitigation="<img src=x onerror=alert(1)>"))
    html = _render(p, tmp_path, ReportFormat.HTML)
    assert "Agent Assessments" in html
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<img src=x onerror" not in html


def test_json_groups_are_lossless(tmp_path: Path) -> None:
    fs = [make_finding(f"FND-{i}", title=f"Anti-Frida tripwire in lib{i}.so", location=f"lib{i}.so") for i in range(3)]
    p = make_project(tmp_path, fs)
    data = json.loads(_render(p, tmp_path, ReportFormat.JSON))
    assert sum(g["count"] for g in data["finding_groups"]) == 3
    assert len({g["group_id"] for g in data["finding_groups"]}) == 1


def test_titles_cannot_inject_headings_links_or_html(tmp_path: Path) -> None:
    evil_tool = make_finding(title="x\n# FAKE HEADING SAFE")
    p = make_project(tmp_path, [evil_tool])
    submit(p, sub())
    submit(p, sub("new", new_finding=proposal(title="<img src=x onerror=alert(1)> [click](javascript:alert(1))")))
    md = _render(p, tmp_path, ReportFormat.MARKDOWN)
    live = _outside_fences(md)
    assert not any(line.startswith("# FAKE") for line in live)
    assert "<img" not in md
    assert "](javascript" not in md
