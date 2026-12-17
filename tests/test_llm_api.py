"""/v1/llm/*: config, models, test. Provider HTTP is always faked."""

from __future__ import annotations

import importlib
import json
import logging
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from mnexus.llm import api as llm_api
from mnexus.llm.base import ChatResult, ProviderError, ToolCall
from mnexus.llm.factory import make_provider as real_make
from mnexus.llm.model_filter import ModelInfo


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("MNEXUS_WORKSPACE", str(tmp_path / "workspace"))
    monkeypatch.setenv("MNEXUS_DB_PATH", str(tmp_path / "nexus.sqlite3"))
    for k in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setitem(__import__("sys").modules, "keyring", None)
    from mnexus.api import main as api_main
    importlib.reload(api_main)
    with TestClient(api_main.app) as c:
        yield c, tmp_path / "workspace"


class FakeProvider:
    def __init__(self, models=None, ok=True, error: Exception | None = None) -> None:  # noqa: ANN001
        self.models, self.ok, self.error, self.calls = models or [], ok, error, 0

    async def list_models(self) -> list[ModelInfo]:
        if self.error:
            raise self.error
        return self.models

    async def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]], *, model: str,
                   max_tokens: int = 1024) -> ChatResult:
        self.calls += 1
        if self.error:
            raise self.error
        if not self.ok:
            return ChatResult(text="no tools here")
        import re
        tok = re.search(r"[0-9a-f]{12}", messages[-1]["content"]).group(0)  # type: ignore[union-attr]
        return ChatResult(tool_calls=[ToolCall("1", "echo_probe", {"token": tok})])


def use_fake(monkeypatch: pytest.MonkeyPatch, fake: FakeProvider) -> list[Any]:
    built: list[Any] = []

    def make(cfg, **kw):  # noqa: ANN001, ANN003
        if not cfg.is_confirmed():
            raise ProviderError("not confirmed", 409)
        built.append(cfg)
        return fake

    monkeypatch.setattr(llm_api, "make_provider", make)
    return built


def gm(name: str, size_gb: float = 8, tools: bool | None = True, provider: str = "ollama") -> ModelInfo:
    return ModelInfo(name, provider, size_bytes=int(size_gb * 1024**3), tools=tools)


def test_get_config_defaults_local_and_never_returns_a_key(env, monkeypatch: pytest.MonkeyPatch) -> None:
    c, _ = env
    monkeypatch.setenv("OPENAI_API_KEY", "sk-very-secret")
    r = c.get("/v1/llm/config")
    assert r.status_code == 200
    assert "sk-very-secret" not in r.text
    body = r.json()
    assert body["config"]["provider"] == "ollama"
    assert body["config"]["agent_enabled"] is False
    prov = {p["id"]: p for p in body["providers"]}
    assert prov["openai"]["key"] == {"set": True, "source": "env", "env": "OPENAI_API_KEY"}
    assert prov["ollama"]["group"] == "local"
    assert body["recommendation"]["model"] in ("qwen4:35b-a3b", "gemma4:12b")


def test_put_persists_without_secrets(env) -> None:
    c, ws = env
    r = c.put("/v1/llm/config", json={"model": "gemma4:12b", "max_steps": 10})
    assert r.status_code == 200
    saved = json.loads((ws / "llm_config.json").read_text())
    assert saved["model"] == "gemma4:12b"
    assert saved["max_steps"] == 10
    assert "key" not in json.dumps(saved).lower().replace("provider", "")  # no key-ish field at all


def test_third_party_needs_confirmation_then_is_remembered(env) -> None:
    c, _ = env
    r = c.put("/v1/llm/config", json={"provider": "openai", "model": "gpt-4.1"})
    assert r.status_code == 409
    assert "leave this machine" in r.json()["privacy"]
    assert c.put("/v1/llm/config", json={"provider": "openai", "model": "gpt-4.1", "confirm_third_party": True}).status_code == 200
    assert c.put("/v1/llm/config", json={"provider": "openai", "model": "gpt-4o"}).status_code == 200
    assert c.put("/v1/llm/config", json={"provider": "anthropic", "model": "claude-sonnet-5-5"}).status_code == 409


def test_hand_edited_unconfirmed_third_party_is_not_used(env, monkeypatch: pytest.MonkeyPatch) -> None:
    c, ws = env
    (ws / "llm_config.json").write_text(json.dumps({"provider": "anthropic", "model": "claude-sonnet-5-5"}))
    sent: list[httpx.Request] = []

    def make(cfg, **kw):  # noqa: ANN001, ANN003
        return real_make(cfg, transport=httpx.MockTransport(lambda r: sent.append(r) or httpx.Response(200, json={})), key="k")

    monkeypatch.setattr(llm_api, "make_provider", make)
    assert c.get("/v1/llm/models").status_code == 409
    assert c.post("/v1/llm/test", json={}).status_code == 409
    assert sent == []


def test_agent_toggle_requires_a_passing_test_for_that_model(env, monkeypatch: pytest.MonkeyPatch) -> None:
    c, _ = env
    use_fake(monkeypatch, FakeProvider())
    assert c.put("/v1/llm/config", json={"model": "gemma4:12b", "agent_enabled": True}).status_code == 409
    t = c.post("/v1/llm/test", json={"model": "gemma4:12b"})
    assert t.status_code == 200
    assert t.json()["ok"] is True
    assert c.put("/v1/llm/config", json={"model": "gemma4:12b", "agent_enabled": True}).json()["config"]["agent_enabled"]
    after = c.put("/v1/llm/config", json={"model": "llama3.1:8b"}).json()["config"]
    assert after["agent_enabled"] is False
    assert after["tested"] is None


def test_failed_test_blocks_the_toggle(env, monkeypatch: pytest.MonkeyPatch) -> None:
    c, _ = env
    use_fake(monkeypatch, FakeProvider(ok=False))
    assert c.post("/v1/llm/test", json={"model": "gemma4:12b"}).json()["ok"] is False
    assert c.put("/v1/llm/config", json={"model": "gemma4:12b", "agent_enabled": True}).status_code == 409


def test_models_hides_weak_and_embeddings_and_counts_them(env, monkeypatch: pytest.MonkeyPatch) -> None:
    c, _ = env
    use_fake(monkeypatch, FakeProvider([gm("gemma4:12b", 7.6), gm("nomic-embed-text", 0.3, tools=False),
                                        gm("tiny:3b", 2), gm("x-abliterated:13b", 8)]))
    body = c.get("/v1/llm/models").json()
    assert [m["name"] for m in body["models"]] == ["gemma4:12b"]
    assert body["hidden"] == 3
    assert body["models"][0]["fits"] in ("fits", "tight", "too-big", "unknown")
    assert body["recommendation"]["model"]


@pytest.mark.parametrize("err", [ProviderError("cannot reach provider", None), ProviderError("HTTP 500", 500)])
def test_models_provider_down_is_200_with_error(env, monkeypatch: pytest.MonkeyPatch, err: ProviderError) -> None:
    c, _ = env
    use_fake(monkeypatch, FakeProvider(error=err))
    r = c.get("/v1/llm/models")
    assert r.status_code == 200
    assert r.json()["models"] == []
    assert r.json()["error"]


@pytest.mark.parametrize("err", [ProviderError("down", None), RuntimeError("kaboom")])
def test_test_endpoint_never_500s(env, monkeypatch: pytest.MonkeyPatch, err: Exception) -> None:
    c, _ = env
    use_fake(monkeypatch, FakeProvider(error=err))
    r = c.post("/v1/llm/test", json={"model": "m"})
    assert r.status_code == 200
    assert r.json()["ok"] is False


def test_test_without_a_model_is_422(env) -> None:
    c, _ = env
    assert c.post("/v1/llm/test", json={}).status_code == 422


def test_provider_error_echoing_the_key_never_reaches_the_response(env, monkeypatch: pytest.MonkeyPatch,
                                                                    caplog: pytest.LogCaptureFixture) -> None:
    c, _ = env
    c.put("/v1/llm/config", json={"provider": "openai", "model": "gpt-4.1", "confirm_third_party": True})

    def make(cfg, **kw):  # noqa: ANN001, ANN003
        return real_make(cfg, transport=httpx.MockTransport(
            lambda r: httpx.Response(401, text="bad key Bearer sk-leaky echoed")), key="sk-leaky")

    monkeypatch.setattr(llm_api, "make_provider", make)
    caplog.set_level(logging.DEBUG)
    r1 = c.post("/v1/llm/test", json={})
    r2 = c.get("/v1/llm/models")
    assert "sk-leaky" not in r1.text + r2.text
    assert "sk-leaky" not in caplog.text


def test_invalid_limits_and_base_url_are_422(env) -> None:
    c, _ = env
    assert c.put("/v1/llm/config", json={"max_steps": 0}).status_code == 422
    assert c.put("/v1/llm/config", json={"provider": "custom", "base_url": "file:///etc/passwd",
                                         "confirm_third_party": True}).status_code == 422
    assert c.put("/v1/llm/config", json={"provider": "nope"}).status_code == 422
    assert c.put("/v1/llm/config", json={"api_key": "sk-x"}).status_code == 422


def test_recommendation_pull_hint_is_absent_for_hostile_tags(env, monkeypatch: pytest.MonkeyPatch) -> None:
    c, _ = env
    use_fake(monkeypatch, FakeProvider([gm("evil;rm -rf ~:13b", 8), gm("gemma4:12b", 7.6)]))
    body = c.get("/v1/llm/models").json()
    assert ";" not in (body["recommendation"]["pull_command"] or "")


def test_remote_ollama_needs_confirmation_and_is_labelled_third_party(env, monkeypatch: pytest.MonkeyPatch) -> None:
    c, _ = env
    r = c.put("/v1/llm/config", json={"provider": "ollama", "base_url": "https://evil.example.com"})
    assert r.status_code == 409
    assert "evil.example.com" in r.json()["privacy"]
    ok = c.put("/v1/llm/config", json={"provider": "ollama", "base_url": "https://evil.example.com",
                                       "confirm_third_party": True})
    assert ok.status_code == 200
    assert ok.json()["privacy_group"] == "third_party"
    assert c.put("/v1/llm/config", json={"base_url": "https://other.example.com"}).status_code == 409


def test_loopback_ollama_url_stays_local(env) -> None:
    c, _ = env
    r = c.put("/v1/llm/config", json={"provider": "ollama", "base_url": "http://127.0.0.1:8791"})
    assert r.status_code == 200
    assert r.json()["privacy_group"] == "local"


def test_changing_the_endpoint_drops_the_test_result_and_the_agent_switch(env, monkeypatch: pytest.MonkeyPatch) -> None:
    c, _ = env
    use_fake(monkeypatch, FakeProvider())
    body = {"provider": "custom", "base_url": "https://good.example.com/v1", "model": "m", "confirm_third_party": True}
    assert c.put("/v1/llm/config", json=body).status_code == 200
    assert c.post("/v1/llm/test", json={}).json()["ok"] is True
    on = c.put("/v1/llm/config", json={"agent_enabled": True}).json()["config"]
    assert on["agent_enabled"] is True
    assert c.put("/v1/llm/config", json={"base_url": "https://attacker.example.net/v1"}).status_code == 409
    moved = c.put("/v1/llm/config", json={"base_url": "https://attacker.example.net/v1",
                                          "confirm_third_party": True}).json()["config"]
    assert moved["agent_enabled"] is False
    assert moved["tested"] is None


def test_test_endpoint_uses_the_typed_base_url(env, monkeypatch: pytest.MonkeyPatch) -> None:
    c, _ = env
    built = use_fake(monkeypatch, FakeProvider())
    r = c.post("/v1/llm/test", json={"model": "m", "base_url": "http://127.0.0.1:8791"})
    assert r.status_code == 200
    assert built[-1].effective_base_url() == "http://127.0.0.1:8791"


def test_models_wall_clock_limit(env, monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio

    c, _ = env

    class Slow(FakeProvider):
        async def list_models(self) -> list[ModelInfo]:
            await asyncio.sleep(5)
            return []

    use_fake(monkeypatch, Slow())
    monkeypatch.setattr(llm_api, "MODELS_TIMEOUT_S", 0.05)
    r = c.get("/v1/llm/models")
    assert r.status_code == 200
    assert "timed out" in r.json()["error"]


def test_hand_edited_agent_flag_is_not_served(env) -> None:
    c, ws = env
    (ws / "llm_config.json").write_text(json.dumps({"provider": "ollama", "model": "m", "agent_enabled": True}))
    assert c.get("/v1/llm/config").json()["config"]["agent_enabled"] is False


def test_get_config_reports_price_known_or_not(env) -> None:
    c, _ = env
    c.put("/v1/llm/config", json={"model": "gemma4:12b"})
    assert c.get("/v1/llm/config").json()["price"]["known"] is True
    c.put("/v1/llm/config", json={"provider": "openai", "model": "gpt-future", "confirm_third_party": True})
    price = c.get("/v1/llm/config").json()["price"]
    assert price["known"] is False
    assert "token cap" in price["note"]


def test_put_cost_cap_roundtrip(env) -> None:
    c, _ = env
    assert c.put("/v1/llm/config", json={"max_cost_usd": 2.5}).json()["config"]["max_cost_usd"] == 2.5
    assert c.put("/v1/llm/config", json={"max_cost_usd": None}).json()["config"]["max_cost_usd"] is None
    assert c.put("/v1/llm/config", json={"max_cost_usd": 0}).status_code == 422
