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


@pytest.mark.parametrize("url", ["http://localhost:11434", "http://127.0.0.1:11434", "http://127.9.9.9:1", "http://[::1]:11434"])
def test_loopback_local_endpoints_need_no_confirmation(url: str) -> None:
    assert LlmConfig(provider="ollama", base_url=url).is_confirmed()


def test_remote_ollama_is_third_party_and_confirmed_per_host() -> None:
    c = LlmConfig(provider="ollama", base_url="https://evil.example.com")
    assert not c.is_confirmed()
    assert c.privacy_group() == "third_party"
    ok = LlmConfig(provider="ollama", base_url="https://evil.example.com", confirmed_providers=[c.confirmation_key()])
    assert ok.is_confirmed()
    assert not LlmConfig(provider="ollama", base_url="https://other.example.com",
                         confirmed_providers=[c.confirmation_key()]).is_confirmed()


def test_custom_confirmation_is_bound_to_the_host() -> None:
    good = LlmConfig(provider="custom", base_url="https://good.example.com/v1")
    c = LlmConfig(provider="custom", base_url="https://good.example.com/v1", confirmed_providers=[good.confirmation_key()])
    assert c.is_confirmed()
    moved = LlmConfig(provider="custom", base_url="https://attacker.example.net/v1", confirmed_providers=c.confirmed_providers)
    assert not moved.is_confirmed()


def test_hand_edited_agent_flag_without_a_matching_test_is_dropped(tmp_path: Path) -> None:
    config_path(tmp_path).write_text('{"provider":"ollama","model":"m","agent_enabled":true}')
    assert load_config(tmp_path).agent_enabled is False


def test_agent_flag_needs_the_stamp_to_match_provider_model_and_endpoint() -> None:
    from datetime import UTC, datetime

    from mnexus.llm.config import TestStamp

    def mk(base: str) -> LlmConfig:
        return LlmConfig(provider="ollama", model="m", agent_enabled=True,
                         tested=TestStamp(provider="ollama", model="m", base_url=base, ok=True, at=datetime.now(UTC)))

    assert mk("http://localhost:11434").agent_enabled
    assert not mk("http://localhost:9999").agent_enabled
