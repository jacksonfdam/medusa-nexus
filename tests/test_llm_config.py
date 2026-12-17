"""LLM.CFG config: local by default, no key on disk, third-party needs a recorded yes."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from mnexus.llm.config import LlmConfig, config_path, load_config, save_config
from mnexus.llm.keys import key_status, redact, resolve_key
from mnexus.llm.providers import PROVIDERS


def test_defaults_are_local_and_agent_off() -> None:
    c = LlmConfig()
    assert c.provider == "ollama"
    assert c.agent_enabled is False
    assert c.is_confirmed()
    assert (c.max_steps, c.max_minutes, c.max_tokens) == (40, 15, 200_000)


@pytest.mark.parametrize("raw", [None, "{nope", "[]"])
def test_missing_and_corrupt_file_load_the_default(tmp_path: Path, raw: str | None) -> None:
    if raw is not None:
        config_path(tmp_path).write_text(raw)
    assert load_config(tmp_path) == LlmConfig()


def test_config_file_never_holds_a_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-secret")
    save_config(tmp_path, LlmConfig(provider="anthropic", confirmed_providers=["anthropic"]))
    assert "sk-secret" not in config_path(tmp_path).read_text()
    with pytest.raises(ValidationError):
        LlmConfig.model_validate({"api_key": "sk-secret"})


def test_third_party_is_unconfirmed_until_recorded() -> None:
    assert not LlmConfig(provider="openai").is_confirmed()
    assert LlmConfig(provider="openai", confirmed_providers=["openai"]).is_confirmed()
    assert not LlmConfig(provider="anthropic", confirmed_providers=["openai"]).is_confirmed()


@pytest.mark.parametrize("kw", [{"max_steps": 0}, {"max_steps": 201}, {"max_minutes": 0}, {"max_minutes": 241},
                                {"max_tokens": 999}, {"max_tokens": 5_000_001}])
def test_limits_are_bounded(kw: dict) -> None:
    with pytest.raises(ValidationError):
        LlmConfig(**kw)


def test_limit_edges_are_accepted() -> None:
    LlmConfig(max_steps=1, max_minutes=1, max_tokens=1_000)
    LlmConfig(max_steps=200, max_minutes=240, max_tokens=5_000_000)


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://x", "javascript:alert(1)", "http://user:pw@host/", ""])
def test_bad_base_urls_are_rejected(url: str) -> None:
    with pytest.raises(ValidationError):
        LlmConfig(provider="custom", base_url=url)


def test_base_url_rules() -> None:
    assert LlmConfig(provider="ollama", base_url="http://localhost:11434/").effective_base_url() == "http://localhost:11434"
    assert LlmConfig(provider="custom", base_url="https://example.com/v1").effective_base_url() == "https://example.com/v1"
    with pytest.raises(ValidationError):
        LlmConfig(provider="openai", base_url="https://evil.example")
    assert LlmConfig(provider="openai").effective_base_url() == PROVIDERS["openai"].default_base_url


def test_custom_without_base_url_is_invalid() -> None:
    with pytest.raises(ValidationError):
        LlmConfig(provider="custom")


def test_key_status_reports_source_not_value(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-abc")
    st = key_status("openai")
    assert st == {"set": True, "source": "env", "env": "OPENAI_API_KEY"}
    monkeypatch.delenv("OPENAI_API_KEY")
    assert key_status("openai")["set"] is False
    assert key_status("ollama") == {"set": False, "source": None, "env": None}


def test_keychain_is_optional(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.setitem(sys.modules, "keyring", None)
    assert resolve_key("groq") is None
    fake = SimpleNamespace(get_password=lambda service, user: "kc-secret" if (service, user) == ("mnexus", "groq") else None)
    monkeypatch.setitem(sys.modules, "keyring", fake)
    assert resolve_key("groq") == "kc-secret"
    assert key_status("groq")["source"] == "keychain"


def test_redact_masks_secrets_and_bearer_tokens() -> None:
    out = redact("Authorization: Bearer sk-abc and key=zzz", "sk-abc", None, "")
    assert "sk-abc" not in out
    assert "zzz" not in out
