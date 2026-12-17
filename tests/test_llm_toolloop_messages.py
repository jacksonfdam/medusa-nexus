"""Neutral tool-loop messages -> each provider's wire format."""

from __future__ import annotations

import json

import httpx

from mnexus.llm.base import ToolCall
from mnexus.llm.config import LlmConfig
from mnexus.llm.factory import make_provider

CONVO = [
    {"role": "system", "content": "be terse"},
    {"role": "user", "content": "audit it"},
    {"role": "assistant", "content": "looking", "tool_calls": [
        ToolCall("c1", "get_finding", {"finding_id": "F1"}), ToolCall("c2", "search_source", {"q": "md5"})]},
    {"role": "tool", "tool_call_id": "c1", "name": "get_finding", "content": "{\"id\": \"F1\"}"},
    {"role": "tool", "tool_call_id": "c2", "name": "search_source", "content": {"hits": 3}},
]


async def sent_body(provider: str, messages: list, reply: dict) -> dict:
    seen: list[httpx.Request] = []

    def h(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(200, json=reply)

    cfg = LlmConfig(provider=provider)
    cfg = cfg.model_copy(update={"confirmed_providers": [provider]})
    await make_provider(cfg, transport=httpx.MockTransport(h), key="k").chat(messages, [], model="m")
    return json.loads(seen[0].content)


async def test_openai_wire_roundtrip() -> None:
    body = await sent_body("openai", CONVO, {"choices": [{"message": {"content": "ok"}}]})
    msgs = body["messages"]
    assistant = msgs[2]
    assert assistant["tool_calls"][0] == {"id": "c1", "type": "function",
                                          "function": {"name": "get_finding", "arguments": "{\"finding_id\": \"F1\"}"}}
    assert [m["role"] for m in msgs] == ["system", "user", "assistant", "tool", "tool"]
    assert msgs[3] == {"role": "tool", "tool_call_id": "c1", "content": "{\"id\": \"F1\"}"}
    assert isinstance(msgs[4]["content"], str)
    assert json.loads(msgs[4]["content"]) == {"hits": 3}


async def test_anthropic_wire_roundtrip() -> None:
    body = await sent_body("anthropic", CONVO, {"content": [{"type": "text", "text": "ok"}]})
    assert body["system"] == "be terse"
    msgs = body["messages"]
    assert [m["role"] for m in msgs] == ["user", "assistant", "user"]
    blocks = msgs[1]["content"]
    assert blocks[0] == {"type": "text", "text": "looking"}
    assert blocks[1] == {"type": "tool_use", "id": "c1", "name": "get_finding", "input": {"finding_id": "F1"}}
    results = msgs[2]["content"]
    assert [b["tool_use_id"] for b in results] == ["c1", "c2"]
    assert all(b["type"] == "tool_result" and isinstance(b["content"], str) for b in results)


async def test_assistant_with_no_text_sends_no_empty_block() -> None:
    convo = [{"role": "user", "content": "go"},
             {"role": "assistant", "content": "", "tool_calls": [ToolCall("c1", "t", {})]},
             {"role": "tool", "tool_call_id": "c1", "name": "t", "content": "x"}]
    body = await sent_body("anthropic", convo, {"content": []})
    assert [b["type"] for b in body["messages"][1]["content"]] == ["tool_use"]


async def test_plain_messages_still_pass_through_unchanged() -> None:
    body = await sent_body("openai", [{"role": "user", "content": "hi"}], {"choices": [{"message": {}}]})
    assert body["messages"] == [{"role": "user", "content": "hi"}]


async def test_anthropic_drops_empty_assistant_turns() -> None:
    convo = [{"role": "user", "content": "go"}, {"role": "assistant", "content": "  "},
             {"role": "user", "content": "nudge"}]
    body = await sent_body("anthropic", convo, {"content": []})
    assert [m["role"] for m in body["messages"]] == ["user", "user"]
