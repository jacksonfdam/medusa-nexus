"""REPL /assess — agent verdicts, the ranked queue and a SARIF dump."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mnexus import cli

ASSESSMENTS = {
    "project_id": "PRJ-1", "count": 2,
    "assessments": [
        {"id": "ASM-1", "finding_id": "FND-1", "author": "mcp:A", "verdict": "false-positive", "confidence": 0.9,
         "mitigation": "none needed: dead code"},
        {"id": "ASM-2", "finding_id": "FND-1", "author": "mcp:B", "verdict": "likely", "confidence": 0.6,
         "mitigation": "move the key to the Keystore"},
    ],
    "orphaned": [{"id": "ASM-9", "finding_id": "FND-GONE"}],
    "agent_findings": [{"id": "FND-AG", "title": "Debug endpoint", "severity": "medium"}],
    "statuses": {"FND-1": {"finding_id": "FND-1", "headline": "likely", "disputed": True, "assessors": 2,
                           "latest": ["ASM-1", "ASM-2"]}},
}
NEXT = {"project_id": "PRJ-1", "count": 1, "actions": [
    {"kind": "assess_finding", "target": "FND-1", "reason": "CRITICAL finding with no agent verdict yet",
     "priority": 100, "tool": "get_finding", "args": {"project_id": "PRJ-1", "finding_id": "FND-1"}}]}
SARIF = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "MedusaNexus", "rules": []}}, "results": [{}, {}]}]}


class _State:
    active_project_id: str | None = "PRJ-1"


@pytest.fixture
def api(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str]]:
    calls: list[tuple[str, str]] = []
    monkeypatch.setattr(cli, "_require_server", lambda _s: True)

    def fake(_state, method, path, **_kw):  # type: ignore[no-untyped-def]
        calls.append((method, path))
        if path.endswith("/assessments"):
            return 200, ASSESSMENTS
        if "/next-actions" in path:
            return 200, NEXT
        if path.endswith("/export/sarif"):
            return 200, SARIF
        return 404, {"detail": "nope"}

    monkeypatch.setattr(cli, "_api_request", fake)
    return calls


def _run(args: list[str], state: object | None = None) -> str:
    with cli.console.capture() as cap:
        cli._assess(state or _State(), args)  # type: ignore[arg-type]
    return cap.get()


def test_resolves_and_is_in_help() -> None:
    import inspect

    resolved = cli._resolve_slash("assess")
    assert resolved is not None
    assert resolved[1] is cli.SLASH_COMMANDS["assess"]
    assert "/assess" in inspect.getsource(cli._help)


def test_default_shows_verdicts_and_mitigations(api) -> None:
    out = _run([])
    assert api[-1] == ("GET", "/v1/projects/PRJ-1/assessments")
    assert "FND-1" in out
    assert "DISPUTED" in out
    assert "move the key to the Keystore" in out
    assert "FND-AG" in out
    assert "1 orphaned" in out


def test_next_lists_ranked_actions(api) -> None:
    out = _run(["next"])
    assert api[-1] == ("GET", "/v1/projects/PRJ-1/next-actions")
    assert "assess_finding" in out
    assert "FND-1" in out
    assert "get_finding" in out


def test_sarif_writes_a_file(api, tmp_path: Path) -> None:
    dest = tmp_path / "out.sarif"
    out = _run(["sarif", str(dest)])
    assert api[-1] == ("GET", "/v1/projects/PRJ-1/export/sarif")
    assert json.loads(dest.read_text())["version"] == "2.1.0"
    assert "2 result(s)" in out
    assert "out.sarif" in out.replace("\n", "")


def test_sarif_refuses_to_overwrite_without_force(api, tmp_path: Path) -> None:
    dest = tmp_path / "out.sarif"
    dest.write_text("keep me")
    out = _run(["sarif", str(dest)])
    assert dest.read_text() == "keep me"
    assert "--force" in out
    _run(["sarif", str(dest), "--force"])
    assert json.loads(dest.read_text())["version"] == "2.1.0"


def test_project_flag_overrides_active(api) -> None:
    _run(["--project", "PRJ-7"])
    assert api[-1][1] == "/v1/projects/PRJ-7/assessments"


def test_no_active_project_prints_a_hint(api) -> None:
    class NoProject:
        active_project_id = None

    out = _run([], NoProject())
    assert "no active project" in out
    assert api == []


def test_unknown_subcommand_prints_usage(api) -> None:
    out = _run(["frobnicate"])
    assert "usage" in out
    assert api == []


def test_api_error_is_reported_not_raised(api, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "_api_request", lambda *_a, **_k: (404, {"detail": "no project"}))
    assert "failed" in _run([])


def test_bracketed_text_is_printed_literally_not_parsed_as_markup(monkeypatch: pytest.MonkeyPatch) -> None:
    body = json.loads(json.dumps(ASSESSMENTS))
    body["assessments"][1]["mitigation"] = "Set android:exported=[false] and fix [/data/data/pkg] and [/]"
    body["assessments"][1]["author"] = "evil[/dim]"
    body["agent_findings"][0]["title"] = "[bold red]FAKE CONFIRMED[/bold red]"
    monkeypatch.setattr(cli, "_require_server", lambda _s: True)
    monkeypatch.setattr(cli, "_api_request", lambda *_a, **_k: (200, body))
    out = _run([]).replace("\n", "")
    assert "exported=[false]" in out
    assert "[/data/data/pkg]" in out
    assert "evil[/dim]" in out
    assert "[bold red]FAKE CONFIRMED[/bold red]" in out


def test_next_actions_text_is_escaped_too(monkeypatch: pytest.MonkeyPatch) -> None:
    body = {"actions": [{"kind": "assess_finding", "target": "[/]", "reason": "x [/bold]", "priority": 1, "tool": "t"}]}
    monkeypatch.setattr(cli, "_require_server", lambda _s: True)
    monkeypatch.setattr(cli, "_api_request", lambda *_a, **_k: (200, body))
    assert "[/bold]" in _run(["next"]).replace("\n", "")
