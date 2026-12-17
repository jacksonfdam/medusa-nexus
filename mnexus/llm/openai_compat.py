"""OpenAI-compatible adapter: Ollama, LM Studio, OpenRouter, Groq, Gemini, OpenAI, Custom."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx

from mnexus.llm.base import ChatResult, ProviderError, ToolCall, as_text
from mnexus.llm.http import request_json
from mnexus.llm.model_filter import ModelInfo
from mnexus.llm.providers import CURATED

MAX_MODELS = 2_000
SHOW_CONCURRENCY = 8
MAX_SHOW_CALLS = 200  # Ollama needs one /api/show per model; past this the rest stay tools=None (hidden)


def _join(base: str, tail: str) -> str:
    """``base`` may or may not already carry the /v1 segment (Gemini, custom endpoints)."""
    if base.endswith(("/v1", "/v1beta/openai")):
        return base + tail
    return f"{base}/v1{tail}"


def _params(details: Any) -> float | None:
    raw = str((details or {}).get("parameter_size", "")).upper().rstrip("B")
    try:
        return float(raw) if raw else None
    except ValueError:
        return None


def _to_wire(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for m in messages:
        if m.get("role") == "assistant" and m.get("tool_calls"):
            out.append({"role": "assistant", "content": m.get("content") or None, "tool_calls": [
                {"id": c.id, "type": "function",
                 "function": {"name": c.name, "arguments": json.dumps(c.arguments, ensure_ascii=False)}}
                for c in m["tool_calls"]]})
        elif m.get("role") == "tool":
            out.append({"role": "tool", "tool_call_id": m["tool_call_id"], "content": as_text(m.get("content", ""))})
        else:
            out.append(m)
    return out


class OpenAICompatProvider:
    def __init__(self, provider_id: str, base_url: str, key: str | None, client: httpx.AsyncClient) -> None:
        self.id, self.base, self.key, self.client = provider_id, base_url, key, client

    def _headers(self) -> dict[str, str]:
        return {"authorization": f"Bearer {self.key}"} if self.key else {}

    async def _get(self, url: str) -> dict[str, Any]:
        return await request_json(self.client, "GET", url, secret=self.key, headers=self._headers())

    async def list_models(self) -> list[ModelInfo]:
        if self.id in CURATED:
            return [ModelInfo(n, self.id, tools=True) for n in CURATED[self.id]]
        if self.id == "ollama":
            return await self._ollama()
        if self.id == "lmstudio":
            return await self._lmstudio()
        data = await self._get(_join(self.base, "/models"))
        out = []
        for row in list(data.get("data") or [])[:MAX_MODELS]:
            if not isinstance(row, dict) or not isinstance(row.get("id"), str):
                continue
            sp = row.get("supported_parameters")
            out.append(ModelInfo(row["id"], self.id, tools=("tools" in sp) if isinstance(sp, list) else None))
        return out

    async def _ollama(self) -> list[ModelInfo]:
        tags = await self._get(f"{self.base}/api/tags")
        rows = [r for r in list(tags.get("models") or [])[:MAX_MODELS]
                if isinstance(r, dict) and isinstance(r.get("name"), str)]
        gate = asyncio.Semaphore(SHOW_CONCURRENCY)

        async def tools_for(name: str) -> bool | None:
            async with gate:
                try:
                    show = await request_json(self.client, "POST", f"{self.base}/api/show", secret=None,
                                              json_body={"model": name})
                except ProviderError:
                    return None
            caps = show.get("capabilities")
            return ("tools" in caps) if isinstance(caps, list) else None

        caps_list = await asyncio.gather(*(tools_for(r["name"]) for r in rows[:MAX_SHOW_CALLS]))
        out: list[ModelInfo] = []
        for i, row in enumerate(rows):
            size = row.get("size")
            out.append(ModelInfo(row["name"], self.id, size_bytes=size if isinstance(size, int) else None,
                                 params_b=_params(row.get("details")), tools=caps_list[i] if i < MAX_SHOW_CALLS else None))
        return out

    async def _lmstudio(self) -> list[ModelInfo]:
        data = await self._get(f"{self.base}/api/v0/models")
        out = []
        for row in list(data.get("data") or [])[:MAX_MODELS]:
            if not isinstance(row, dict) or not isinstance(row.get("id"), str):
                continue
            caps = row.get("capabilities")
            is_llm = row.get("type", "llm") in ("llm", "vlm")
            tools = False if not is_llm else (("tool_use" in caps) if isinstance(caps, list) else None)
            out.append(ModelInfo(row["id"], self.id, tools=tools))
        return out

    async def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]], *, model: str,
                   max_tokens: int = 1024) -> ChatResult:
        body: dict[str, Any] = {"model": model, "messages": _to_wire(messages), "max_tokens": max_tokens}
        if tools:
            body["tools"] = tools
        data = await request_json(self.client, "POST", _join(self.base, "/chat/completions"),
                                  secret=self.key, json_body=body, headers=self._headers())
        choice = (data.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        calls: list[ToolCall] = []
        stop = str(choice.get("finish_reason") or "")
        for tc in msg.get("tool_calls") or []:
            fn = (tc or {}).get("function") or {}
            try:
                args = json.loads(fn.get("arguments") or "{}")
                if not isinstance(args, dict):
                    raise ValueError
            except ValueError:
                args, stop = {}, "bad_arguments"
            calls.append(ToolCall(str(tc.get("id", "")), str(fn.get("name", "")), args))
        usage = data.get("usage") or {}
        return ChatResult(str(msg.get("content") or ""), calls, int(usage.get("prompt_tokens") or 0),
                          int(usage.get("completion_tokens") or 0), stop)
