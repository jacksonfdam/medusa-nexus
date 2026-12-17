"""REPL /llm — status, models, test, use, agent on/off."""

from __future__ import annotations

import inspect

import pytest

from mnexus import cli

CFG = {"config": {"provider": "ollama", "model": "gemma4:12b", "agent_enabled": False, "max_steps": 40,
                  "max_minutes": 15, "max_tokens": 200000, "tested": None, "confirmed_providers": []},
       "providers": [{"id": "ollama", "label": "Ollama", "group": "local", "privacy": "Everything stays on this machine.",
                      "key": {"set": False, "source": None, "env": None}},
                     {"id": "openai", "label": "OpenAI", "group": "third_party", "privacy": "Text leaves this machine.",
                      "key": {"set": True, "source": "env", "env": "OPENAI_API_KEY"}}],
       "ram_gb": 36.0, "recommendation": {"model": "qwen4:35b-a3b", "installed": False,
                                          "pull_command": "ollama pull qwen4:35b-a3b", "reason": "r"}}
MODELS = {"provider": "ollama", "hidden": 3, "error": None,
          "models": [{"name": "gemma4:12b", "size_bytes": 1, "fits": "fits", "tags": []},
                     {"name": "[bold red]evil[/]", "size_bytes": 1, "fits": "tight", "tags": []}],
          "recommendation": CFG["recommendation"]}


class _State:
    active_project_id = None


@pytest.fixture
def api(monkeypatch: pytest.MonkeyPatch):
    calls: list[tuple[str, str, object]] = []
    replies: dict[tuple[str, str], tuple[int, object]] = {}
    monkeypatch.setattr(cli, "_require_server", lambda _s: True)

    def fake(_state, method, path, *, body=None, form=None):  # type: ignore[no-untyped-def]
        calls.append((method, path, body))
        key = (method, path.split("?")[0])
        if key in replies:
            return replies[key]
        return {("GET", "/v1/llm/config"): (200, CFG), ("GET", "/v1/llm/models"): (200, MODELS),
                ("PUT", "/v1/llm/config"): (200, CFG),
                ("POST", "/v1/llm/test"): (200, {"ok": True, "provider": "ollama", "model": "gemma4:12b",
                                                  "latency_ms": 12, "detail": "tool call round trip ok"})}.get(key, (404, {"detail": "nope"}))

    monkeypatch.setattr(cli, "_api_request", fake)
    return calls, replies


def run(args: list[str], state: object | None = None) -> str:
    with cli.console.capture() as cap:
        cli._llm(state or _State(), args)  # type: ignore[arg-type]
    return cap.get().replace("\n", " ")


def test_resolves_and_is_in_help() -> None:
    assert cli._resolve_slash("llm")[1] is cli.SLASH_COMMANDS["llm"]  # type: ignore[index]
    assert "/llm" in inspect.getsource(cli._help)


def test_status_shows_provider_model_key_and_toggle(api) -> None:
    out = run([])
    assert "ollama" in out
    assert "gemma4:12b" in out
    assert "agent" in out.lower()
    assert "untested" in out.lower()


def test_models_lists_tags_hidden_count_and_pull_hint(api) -> None:
    out = run(["models"])
    assert "gemma4:12b" in out
    assert "fits" in out
    assert "3 hidden" in out
    assert "ollama pull qwen4:35b-a3b" in out


def test_bracketed_model_names_print_literally(api) -> None:
    assert "[bold red]evil[/]" in run(["models"])


def test_test_prints_pass_or_fail(api) -> None:
    calls, replies = api
    assert "pass" in run(["test"]).lower()
    replies[("POST", "/v1/llm/test")] = (200, {"ok": False, "provider": "ollama", "model": "m", "latency_ms": 5,
                                              "detail": "model did not call the tool"})
    assert "fail" in run(["test"]).lower()


def test_use_third_party_without_confirm_prints_privacy_and_does_not_confirm(api) -> None:
    calls, replies = api
    replies[("PUT", "/v1/llm/config")] = (409, {"detail": "confirmation required", "privacy": "Text leaves this machine."})
    out = run(["use", "openai", "gpt-4.1"])
    assert "Text leaves this machine." in out
    assert "--confirm" in out
    assert calls[-1][2]["provider"] == "openai"
    assert "confirm_third_party" not in calls[-1][2]


def test_use_with_confirm_sends_the_flag(api) -> None:
    calls, _ = api
    run(["use", "openai", "gpt-4.1", "--confirm"])
    assert calls[-1][2]["confirm_third_party"] is True


def test_agent_on_surfaces_the_api_reason(api) -> None:
    _, replies = api
    replies[("PUT", "/v1/llm/config")] = (409, {"detail": "run TEST MODEL first: the agent needs a tool-capable model"})
    assert "run TEST MODEL first" in run(["agent", "on"])


def test_agent_off_sends_false(api) -> None:
    calls, _ = api
    run(["agent", "off"])
    assert calls[-1][2] == {"agent_enabled": False}


def test_unknown_subcommand_prints_usage_and_calls_nothing(api) -> None:
    calls, _ = api
    assert "usage" in run(["frobnicate"])
    assert calls == []


def test_api_error_is_reported_not_raised(api) -> None:
    _, replies = api
    replies[("GET", "/v1/llm/config")] = (500, {"detail": "boom"})
    assert "failed" in run([])


def test_use_accepts_the_confirm_flag_anywhere(api) -> None:
    calls, _ = api
    run(["use", "openai", "--confirm", "gpt-4.1"])
    assert calls[-1][2] == {"provider": "openai", "model": "gpt-4.1", "confirm_third_party": True}
    run(["use", "--confirm", "openai", "gpt-4.1"])
    assert calls[-1][2]["model"] == "gpt-4.1"
