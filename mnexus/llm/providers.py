"""Provider registry. Local first; anything else sends the analysed app's text to a stranger."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

Group = Literal["local", "third_party"]

_LEAVES = (
    "Finding text, decompiled source and manifest strings of the analysed app are sent to {who}. "
    "Client app internals leave this machine. Confirm only if you are allowed to share them."
)
_STAYS = "Everything stays on this machine."


@dataclass(frozen=True)
class ProviderSpec:
    id: str
    label: str
    group: Group
    kind: Literal["openai", "anthropic"]
    default_base_url: str
    key_env: str | None
    privacy: str


def _p(id_: str, label: str, group: Group, kind: Literal["openai", "anthropic"], url: str,
       key_env: str | None, who: str = "") -> tuple[str, ProviderSpec]:
    privacy = _STAYS if group == "local" else _LEAVES.format(who=who or label)
    return id_, ProviderSpec(id_, label, group, kind, url, key_env, privacy)


PROVIDERS: dict[str, ProviderSpec] = dict([
    _p("ollama", "Ollama", "local", "openai", "http://localhost:11434", None),
    _p("lmstudio", "LM Studio", "local", "openai", "http://localhost:1234", None),
    _p("openai", "OpenAI", "third_party", "openai", "https://api.openai.com", "OPENAI_API_KEY"),
    _p("anthropic", "Anthropic", "third_party", "anthropic", "https://api.anthropic.com", "ANTHROPIC_API_KEY"),
    _p("gemini", "Google Gemini", "third_party", "openai",
       "https://generativelanguage.googleapis.com/v1beta/openai", "GEMINI_API_KEY"),
    _p("openrouter", "OpenRouter", "third_party", "openai", "https://openrouter.ai/api", "OPENROUTER_API_KEY"),
    _p("groq", "Groq", "third_party", "openai", "https://api.groq.com/openai", "GROQ_API_KEY"),
    _p("custom", "Custom (OpenAI-compatible)", "third_party", "openai", "", "MNEXUS_LLM_CUSTOM_API_KEY",
       "the endpoint you configured"),
])

# Providers whose base URL the analyst may change (self-hosted or custom endpoints).
URL_EDITABLE = frozenset({"ollama", "lmstudio", "custom"})

# Provider list endpoints do not say who can call tools, so cloud providers ship a short list.
# Easy to update: names only, every entry is a tool-capable chat model.
CURATED: dict[str, list[str]] = {
    "openai": ["gpt-4.1", "gpt-4.1-mini", "gpt-4o", "o4-mini"],
    "anthropic": ["claude-fable-5-2", "claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5"],
    "gemini": ["gemini-2.5-pro", "gemini-2.5-flash"],
    "groq": ["llama-3.3-70b-versatile", "qwen/qwen3-32b"],
}
