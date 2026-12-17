"""Price table + optional cost cap."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from mnexus.agent.prices import cost_usd, price_for
from mnexus.llm.config import LlmConfig
from mnexus.llm.providers import CURATED


def test_local_models_cost_zero() -> None:
    assert price_for("ollama", "gemma4:12b") == (0.0, 0.0)
    assert cost_usd("lmstudio", "anything", 10**6, 10**6) == 0.0


def test_known_cloud_model_priced_and_rounded() -> None:
    assert price_for("openai", "gpt-4.1") == (2.0, 8.0)
    assert cost_usd("openai", "gpt-4.1", 1_000, 500) == pytest.approx(0.006, abs=1e-9)


def test_unknown_model_has_no_price() -> None:
    assert price_for("openai", "gpt-future") is None
    assert cost_usd("openai", "gpt-future", 1, 1) is None
    assert cost_usd("custom", "whatever", 1, 1) is None


def test_every_curated_cloud_model_is_priced_or_an_explicit_gap() -> None:
    from mnexus.agent.prices import KNOWN_GAPS

    for provider, models in CURATED.items():
        for m in models:
            assert price_for(provider, m) is not None or (provider, m) in KNOWN_GAPS, (provider, m)


def test_config_cost_cap_is_optional_and_positive() -> None:
    assert LlmConfig().max_cost_usd is None
    assert LlmConfig(max_cost_usd=1.5).max_cost_usd == 1.5
    for bad in (0, -1, 10_001):
        with pytest.raises(ValidationError):
            LlmConfig(max_cost_usd=bad)
