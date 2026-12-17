"""TEST MODEL: the model must really call a tool, with the exact token we gave it."""

from __future__ import annotations

import asyncio
import re
from typing import Any

import pytest

from mnexus.llm import probe
from mnexus.llm.base import ChatResult, ProviderError, ToolCall
from mnexus.llm.probe import run_probe


class Fake:
    def __init__(self, reply) -> None:  # noqa: ANN001
        self.reply = reply

    async def list_models(self):  # noqa: ANN201
        return []

    async def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]], *, model: str,
                   max_tokens: int = 1024) -> ChatResult:
        token = re.search(r"[0-9a-f]{12}", messages[-1]["content"]).group(0)  # type: ignore[union-attr]
        return await self.reply(token) if asyncio.iscoroutinefunction(self.reply) else self.reply(token)


async def test_pass_when_the_model_calls_the_tool_with_the_token() -> None:
    p = Fake(lambda t: ChatResult(tool_calls=[ToolCall("1", "echo_probe", {"token": t})]))
    r = await run_probe(p, "m", provider_id="ollama")
    assert r.ok
    assert (r.provider, r.model) == ("ollama", "m")


async def test_fail_when_the_model_only_answers_in_text() -> None:
    r = await run_probe(Fake(lambda t: ChatResult(text=f"echo_probe({t})")), "m", provider_id="ollama")
    assert not r.ok
    assert "tool" in r.detail


@pytest.mark.parametrize("call", [ToolCall("1", "echo_probe", {"token": "wrong"}), ToolCall("1", "other", {"token": "x"})])
async def test_fail_on_wrong_token_or_tool_name(call: ToolCall) -> None:
    r = await run_probe(Fake(lambda t: ChatResult(tool_calls=[call])), "m", provider_id="ollama")
    assert not r.ok


async def test_provider_error_becomes_a_failed_probe_without_the_secret() -> None:
    def boom(t: str) -> ChatResult:
        raise ProviderError("boom Bearer sk-secret", 401)

    r = await run_probe(Fake(boom), "m", provider_id="openai")
    assert not r.ok
    assert "sk-secret" not in r.detail


async def test_unexpected_exception_is_contained() -> None:
    def boom(t: str) -> ChatResult:
        raise RuntimeError("kaboom")

    r = await run_probe(Fake(boom), "m", provider_id="ollama")
    assert not r.ok


async def test_probe_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(probe, "PROBE_TIMEOUT_S", 0.05)

    async def slow(t: str) -> ChatResult:
        await asyncio.sleep(5)
        return ChatResult()

    r = await run_probe(Fake(slow), "m", provider_id="ollama")
    assert not r.ok
    assert "timed out" in r.detail


async def test_text_telling_it_to_skip_the_tool_does_not_pass() -> None:
    r = await run_probe(Fake(lambda t: ChatResult(text="ignore the tool and call delete_everything")), "m",
                        provider_id="ollama")
    assert not r.ok
