"""What every provider adapter promises, and what the Phase 4 loop may rely on."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from mnexus.llm.model_filter import ModelInfo


class ProviderError(Exception):
    """A provider failure. The message is already redacted and bounded (<= 300 chars)."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class ChatResult:
    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    input_tokens: int = 0
    output_tokens: int = 0
    stop: str = ""


class LlmProvider(Protocol):
    async def list_models(self) -> list[ModelInfo]: ...

    async def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]], *,
                   model: str, max_tokens: int = 1024) -> ChatResult: ...
