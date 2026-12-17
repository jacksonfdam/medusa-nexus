"""Anthropic Messages API adapter."""

from __future__ import annotations

from typing import Any

import httpx

from mnexus.llm.base import ChatResult, ToolCall
from mnexus.llm.http import request_json
from mnexus.llm.model_filter import ModelInfo
from mnexus.llm.providers import CURATED

API_VERSION = "2023-06-01"


class AnthropicProvider:
    def __init__(self, base_url: str, key: str | None, client: httpx.AsyncClient) -> None:
        self.base, self.key, self.client = base_url, key, client

    async def list_models(self) -> list[ModelInfo]:
        return [ModelInfo(n, "anthropic", tools=True) for n in CURATED["anthropic"]]

    async def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]], *, model: str,
                   max_tokens: int = 1024) -> ChatResult:
        system = "\n\n".join(str(m.get("content", "")) for m in messages if m.get("role") == "system")
        body: dict[str, Any] = {"model": model, "max_tokens": max_tokens,
                                "messages": [m for m in messages if m.get("role") != "system"]}
        if system:
            body["system"] = system
        if tools:
            body["tools"] = [{"name": t["function"]["name"], "description": t["function"].get("description", ""),
                              "input_schema": t["function"].get("parameters", {"type": "object"})} for t in tools]
        headers = {"x-api-key": self.key or "", "anthropic-version": API_VERSION}
        data = await request_json(self.client, "POST", f"{self.base}/v1/messages", secret=self.key,
                                  json_body=body, headers=headers)
        text, calls = [], []
        for block in data.get("content") or []:
            if block.get("type") == "text":
                text.append(str(block.get("text", "")))
            elif block.get("type") == "tool_use":
                inp = block.get("input")
                calls.append(ToolCall(str(block.get("id", "")), str(block.get("name", "")),
                                      inp if isinstance(inp, dict) else {}))
        usage = data.get("usage") or {}
        return ChatResult("".join(text), calls, int(usage.get("input_tokens") or 0),
                          int(usage.get("output_tokens") or 0), str(data.get("stop_reason") or ""))
