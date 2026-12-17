"""Curated USD prices per million tokens. A guess is worse than a gap: unknown means token cap only."""

from __future__ import annotations

PRICES: dict[tuple[str, str], tuple[float, float]] = {
    ("openai", "gpt-4.1"): (2.0, 8.0),
    ("openai", "gpt-4.1-mini"): (0.4, 1.6),
    ("openai", "gpt-4o"): (2.5, 10.0),
    ("openai", "o4-mini"): (1.1, 4.4),
    ("gemini", "gemini-2.5-pro"): (1.25, 10.0),
    ("gemini", "gemini-2.5-flash"): (0.30, 2.50),
    ("groq", "llama-3.3-70b-versatile"): (0.59, 0.79),
}

# Curated models whose price this table does not know (yet). Add a row above and drop the gap.
KNOWN_GAPS: frozenset[tuple[str, str]] = frozenset({
    ("anthropic", "claude-fable-5-2"), ("anthropic", "claude-opus-5-5"),
    ("anthropic", "claude-sonnet-5-5"), ("anthropic", "claude-haiku-5-5"),
    ("groq", "qwen/qwen3-32b"),
})

_LOCAL = frozenset({"ollama", "lmstudio"})


def price_for(provider: str, model: str) -> tuple[float, float] | None:
    if provider in _LOCAL:
        return (0.0, 0.0)
    return PRICES.get((provider, model))


def cost_usd(provider: str, model: str, input_tokens: int, output_tokens: int) -> float | None:
    p = price_for(provider, model)
    if p is None:
        return None
    return round((input_tokens * p[0] + output_tokens * p[1]) / 1_000_000, 6)
