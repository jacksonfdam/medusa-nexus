"""The only way to get a provider. The confirmation guard lives here so no caller can skip it."""

from __future__ import annotations

import httpx

from mnexus.llm.anthropic import AnthropicProvider
from mnexus.llm.base import LlmProvider, ProviderError
from mnexus.llm.config import LlmConfig
from mnexus.llm.keys import resolve_key
from mnexus.llm.openai_compat import OpenAICompatProvider
from mnexus.llm.providers import PROVIDERS


def make_provider(cfg: LlmConfig, *, transport: httpx.AsyncBaseTransport | None = None,
                  timeout: float = 20.0, key: str | None = None) -> LlmProvider:
    spec = PROVIDERS[cfg.provider]
    if not cfg.is_confirmed():
        raise ProviderError(f"{spec.label} sends app text off this machine and is not confirmed", 409)
    secret = key or resolve_key(cfg.provider)
    if spec.key_env and cfg.provider != "custom" and not secret:
        raise ProviderError(f"no API key for {spec.label}: set {spec.key_env}", 401)
    client = httpx.AsyncClient(timeout=timeout, follow_redirects=False, transport=transport)
    base = cfg.effective_base_url()
    if spec.kind == "anthropic":
        return AnthropicProvider(base, secret, client)
    return OpenAICompatProvider(cfg.provider, base, secret, client)
