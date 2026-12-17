"""REPL /agent — run, status, stop, show. Hostile text prints literally."""

from __future__ import annotations

import inspect

import pytest

from mnexus import cli

SUMMARY = {"run_id": "RUN-0123456789", "status": "finished", "stop_reason": "max_steps", "steps": 40,
           "input_tokens": 1200, "output_tokens": 300, "cost_usd": 0.0123, "started_at": "2026-12-17T10:00:00Z",
           "finished_at": "2026-12-17T10:05:00Z"}
RUN = {**SUMMARY, "project_id": "PRJ-1", "provider": "ollama", "model": "gemma4:12b", "cost_note": "",
       "event_count": 3, "events": [
           {"t": "t", "kind": "assistant", "text": "[bold red]pwn[/] \x1b[31mred", "tool_calls": ["get_finding"]},
           {"t": "t", "kind": "tool_call", "name": "get_finding", "arguments": {"finding_id": "F1"}},
           {"t": "t", "kind": "tool_result", "name": "get_finding", "ok": True, "text": "{\"id\": \"F1\"}"}]}


class _State:
    def __init__(self, pid: str | None = "PRJ-1") -> None:
        self.active_project_id = pid


@pytest.fixture
def api(monkeypatch: pytest.MonkeyPatch):
    calls: list[tuple[str, str, object]] = []
    replies: dict[tuple[str, str], tuple[int, object]] = {}
    monkeypatch.setattr(cli, "_require_server", lambda _s: True)
    base = "/v1/projects/PRJ-1/agent"
    defaults: dict[tuple[str, str], tuple[int, object]] = {
        ("POST", f"{base}/run"): (202, {"run_id": "RUN-0123456789", "provider": "ollama", "model": "gemma4:12b",
                                        "privacy_group": "local", "cost_note": ""}),
        ("GET", f"{base}/runs"): (200, {"runs": [SUMMARY]}),
        ("GET", f"{base}/runs/RUN-0123456789"): (200, RUN),
        ("POST", f"{base}/runs/RUN-0123456789/cancel"): (200, {"cancelling": True}),
    }

    def fake(_state, method, path, *, body=None, form=None):  # type: ignore[no-untyped-def]
        calls.append((method, path, body))
        key = (method, path.split("?")[0])
        return replies.get(key) or defaults.get(key, (404, {"detail": "nope"}))

    monkeypatch.setattr(cli, "_api_request", fake)
    return calls, replies


def run(args: list[str], state: object | None = None) -> str:
    with cli.console.capture() as cap:
        cli._agent(state or _State(), args)  # type: ignore[arg-type]
    return cap.get().replace("\n", " ")


def test_resolves_and_is_in_help() -> None:
    assert cli._resolve_slash("agent")[1] is cli.SLASH_COMMANDS["agent"]  # type: ignore[index]
    assert "/agent" in inspect.getsource(cli._help)


def test_no_active_project_calls_nothing(api) -> None:
    calls, _ = api
    assert "no active project" in run(["run"], _State(None))
    assert calls == []


def test_run_prints_provider_model_and_run_id(api) -> None:
    out = run(["run"])
    assert "ollama" in out
    assert "gemma4:12b" in out
    assert "RUN-0123456789" in out
    assert "third party" not in out.lower()


def test_run_with_cloud_provider_says_third_party(api) -> None:
    _, replies = api
    replies[("POST", "/v1/projects/PRJ-1/agent/run")] = (202, {
        "run_id": "RUN-0123456789", "provider": "openai", "model": "gpt-4.1", "privacy_group": "third_party",
        "cost_note": "no price known for this model: only the token cap applies"})
    out = run(["run"])
    assert "third party" in out.lower()
    assert "only the token cap applies" in out


def test_run_refusal_is_printed_not_raised(api) -> None:
    _, replies = api
    replies[("POST", "/v1/projects/PRJ-1/agent/run")] = (409, {"detail": "arm the agent in #/llm first (TEST MODEL must pass)"})
    out = run(["run"])
    assert "arm the agent" in out
    assert "409" in out


def test_status_prints_steps_tokens_cost_and_reason(api) -> None:
    out = run(["status"])
    assert "40" in out
    assert "1500" in out
    assert "$0.0123" in out
    assert "max_steps" in out


def test_status_with_no_runs(api) -> None:
    _, replies = api
    replies[("GET", "/v1/projects/PRJ-1/agent/runs")] = (200, {"runs": []})
    assert "no runs" in run([])


def test_stop_cancels_the_active_run(api) -> None:
    calls, replies = api
    replies[("GET", "/v1/projects/PRJ-1/agent/runs")] = (200, {"runs": [{**SUMMARY, "status": "running", "stop_reason": None}]})
    out = run(["stop"])
    assert "cancelling" in out
    assert calls[-1][:2] == ("POST", "/v1/projects/PRJ-1/agent/runs/RUN-0123456789/cancel")


def test_stop_with_nothing_running(api) -> None:
    calls, _ = api
    assert "nothing running" in run(["stop"])
    assert all(c[0] != "POST" for c in calls)


def test_show_prints_events_literally_and_strips_escapes(api) -> None:
    out = run(["show"])
    assert "[bold red]pwn[/]" in out
    assert "\x1b" not in out
    assert "get_finding" in out


def test_unknown_subcommand_prints_usage_and_calls_nothing(api) -> None:
    calls, _ = api
    assert "usage" in run(["frobnicate"])
    assert calls == []
