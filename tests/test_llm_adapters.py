"""Adapters + factory, all against httpx.MockTransport: no network, no real Ollama."""

from __future__ import annotations

import json

import httpx
import pytest

from mnexus.llm.base import ProviderError
from mnexus.llm.config import LlmConfig
from mnexus.llm.factory import make_provider

TOOLS = [{"type": "function", "function": {"name": "echo_probe", "description": "d",
                                           "parameters": {"type": "object", "properties": {"token": {"type": "string"}}}}}]


def transport(handler, seen: list[httpx.Request] | None = None) -> httpx.MockTransport:
    def inner(req: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(req)
        return handler(req)

    return httpx.MockTransport(inner)


def confirmed(provider: str, **kw) -> LlmConfig:
    cfg = LlmConfig(provider=provider, **kw)
    return cfg.model_copy(update={"confirmed_providers": [cfg.confirmation_key()]})


async def test_ollama_lists_models_with_capabilities() -> None:
    def h(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [
                {"name": "gemma4:12b", "size": 7_600_000_000, "details": {"parameter_size": "12B"}},
                {"name": "nomic-embed-text:latest", "size": 274_000_000},
                {"name": "mystery:13b", "size": 8_000_000_000}]})
        if req.url.path == "/api/show":
            name = json.loads(req.content)["model"]
            if name == "mystery:13b":
                return httpx.Response(404, json={"error": "nope"})
            caps = ["completion", "tools"] if name.startswith("gemma") else ["embedding"]
            return httpx.Response(200, json={"capabilities": caps})
        return httpx.Response(404)

    got = {m.name: m for m in await make_provider(LlmConfig(), transport=transport(h)).list_models()}
    assert got["gemma4:12b"].tools is True
    assert got["gemma4:12b"].params_b == 12.0
    assert got["nomic-embed-text:latest"].tools is False
    assert got["mystery:13b"].tools is None


async def test_openrouter_uses_supported_parameters() -> None:
    def h(req: httpx.Request) -> httpx.Response:
        assert req.url.path == "/api/v1/models"
        return httpx.Response(200, json={"data": [
            {"id": "a/with-tools", "supported_parameters": ["tools", "temperature"]},
            {"id": "b/no-tools", "supported_parameters": ["temperature"]}]})

    cfg = confirmed("openrouter")
    got = {m.name: m.tools for m in await make_provider(cfg, transport=transport(h), key="k").list_models()}
    assert got == {"a/with-tools": True, "b/no-tools": False}


async def test_lmstudio_uses_capability_field_when_present() -> None:
    def h(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": [
            {"id": "qwen-x", "type": "llm", "capabilities": ["tool_use"]},
            {"id": "plain", "type": "llm", "capabilities": []},
            {"id": "embed", "type": "embeddings"}]})

    got = {m.name: m.tools for m in await make_provider(LlmConfig(provider="lmstudio"), transport=transport(h)).list_models()}
    assert got == {"qwen-x": True, "plain": False, "embed": False}


@pytest.mark.parametrize("provider", ["openai", "anthropic", "gemini", "groq"])
async def test_cloud_providers_return_the_curated_list_without_http(provider: str) -> None:
    seen: list[httpx.Request] = []
    p = make_provider(confirmed(provider), transport=transport(lambda r: httpx.Response(500), seen), key="k")
    models = await p.list_models()
    assert models
    assert all(m.tools is True and m.provider == provider for m in models)
    assert seen == []


async def test_openai_compat_parses_tool_calls_and_bad_arguments() -> None:
    def good(req: httpx.Request) -> httpx.Response:
        assert req.url.path == "/v1/chat/completions"
        assert req.headers["authorization"] == "Bearer k"
        return httpx.Response(200, json={
            "choices": [{"message": {"content": "", "tool_calls": [
                {"id": "c1", "function": {"name": "echo_probe", "arguments": "{\"token\": \"abc\"}"}}]},
                "finish_reason": "tool_calls"}],
            "usage": {"prompt_tokens": 11, "completion_tokens": 3}})

    r = await make_provider(confirmed("openai"), transport=transport(good), key="k").chat(
        [{"role": "user", "content": "hi"}], TOOLS, model="gpt-4.1")
    assert (r.tool_calls[0].name, r.tool_calls[0].arguments) == ("echo_probe", {"token": "abc"})
    assert (r.input_tokens, r.output_tokens) == (11, 3)

    def bad(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"choices": [{"message": {"tool_calls": [
            {"id": "c1", "function": {"name": "echo_probe", "arguments": "{not json"}}]}}]})

    r2 = await make_provider(confirmed("openai"), transport=transport(bad), key="k").chat([], TOOLS, model="m")
    assert r2.tool_calls[0].arguments == {}
    assert r2.stop == "bad_arguments"


async def test_anthropic_converts_tools_and_parses_tool_use() -> None:
    def h(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content)
        assert req.url.path == "/v1/messages"
        assert req.headers["x-api-key"] == "k"
        assert "anthropic-version" in req.headers
        assert body["tools"][0] == {"name": "echo_probe", "description": "d", "input_schema": TOOLS[0]["function"]["parameters"]}
        assert body["system"] == "be terse"
        assert all(m["role"] != "system" for m in body["messages"])
        return httpx.Response(200, json={"content": [{"type": "text", "text": "ok"},
                                                     {"type": "tool_use", "id": "t1", "name": "echo_probe", "input": {"token": "z"}}],
                                         "usage": {"input_tokens": 5, "output_tokens": 2}, "stop_reason": "tool_use"})

    r = await make_provider(confirmed("anthropic"), transport=transport(h), key="k").chat(
        [{"role": "system", "content": "be terse"}, {"role": "user", "content": "go"}], TOOLS, model="claude-sonnet-5-5")
    assert r.text == "ok"
    assert r.tool_calls[0].arguments == {"token": "z"}
    assert (r.input_tokens, r.output_tokens) == (5, 2)


async def test_redirects_are_not_followed() -> None:
    seen: list[httpx.Request] = []

    def h(req: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "https://evil.example/steal"})

    with pytest.raises(ProviderError) as e:
        await make_provider(confirmed("openai"), transport=transport(h, seen), key="k").chat([], TOOLS, model="m")
    assert len(seen) == 1
    assert seen[0].url.host == "api.openai.com"
    assert e.value.status == 302


async def test_provider_errors_are_redacted_and_bounded() -> None:
    def h(req: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text="Incorrect API key: Bearer sk-secret " + "x" * 1_000_000)

    with pytest.raises(ProviderError) as e:
        await make_provider(confirmed("openai"), transport=transport(h), key="sk-secret").chat([], TOOLS, model="m")
    assert "sk-secret" not in str(e.value)
    assert len(str(e.value)) <= 320
    assert e.value.status == 401


@pytest.mark.parametrize("exc", [httpx.ConnectError("refused sk-secret"), httpx.ReadTimeout("slow")])
async def test_network_failures_map_to_provider_error(exc: Exception) -> None:
    def h(req: httpx.Request) -> httpx.Response:
        raise exc

    with pytest.raises(ProviderError) as e:
        await make_provider(LlmConfig(), transport=transport(h)).list_models()
    assert e.value.status is None
    assert "sk-secret" not in str(e.value)


@pytest.mark.parametrize("body", [b"<html>502 Bad Gateway</html>", b"[1,2,3]", b""])
async def test_non_json_bodies_map_to_502(body: bytes) -> None:
    with pytest.raises(ProviderError) as e:
        await make_provider(LlmConfig(), transport=transport(lambda r: httpx.Response(200, content=body))).list_models()
    assert e.value.status == 502


async def test_model_list_is_capped() -> None:
    def h(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": f"m{i}:13b", "size": 1} for i in range(50_000)]})
        return httpx.Response(200, json={"capabilities": ["tools"]})

    got = await make_provider(LlmConfig(), transport=transport(h)).list_models()
    assert len(got) <= 2_000


async def test_oversized_response_is_refused() -> None:
    big = httpx.Response(200, content=b"{" + b" " * (3 * 1024 * 1024) + b"}")
    with pytest.raises(ProviderError):
        await make_provider(LlmConfig(), transport=transport(lambda r: big)).list_models()


async def test_factory_refuses_unconfirmed_third_party_before_any_request() -> None:
    seen: list[httpx.Request] = []
    with pytest.raises(ProviderError) as e:
        make_provider(LlmConfig(provider="openai"), transport=transport(lambda r: httpx.Response(200), seen), key="k")
    assert e.value.status == 409
    assert seen == []


def test_factory_needs_a_key_for_cloud_but_not_local(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setitem(__import__("sys").modules, "keyring", None)
    with pytest.raises(ProviderError) as e:
        make_provider(confirmed("openai"))
    assert e.value.status == 401
    make_provider(LlmConfig())
    make_provider(confirmed("custom", base_url="http://x:1/v1"))


async def test_local_providers_send_no_auth_header() -> None:
    seen: list[httpx.Request] = []
    await make_provider(LlmConfig(), transport=transport(lambda r: httpx.Response(200, json={"models": []}), seen)).list_models()
    assert "authorization" not in seen[0].headers
    assert "x-api-key" not in seen[0].headers


async def test_custom_base_url_joins_chat_path_once() -> None:
    seen: list[httpx.Request] = []
    cfg = confirmed("custom", base_url="https://example.com/v1")
    with pytest.raises(ProviderError):
        await make_provider(cfg, transport=transport(lambda r: httpx.Response(500, text="x"), seen)).chat([], TOOLS, model="m")
    assert seen[0].url.path == "/v1/chat/completions"


async def test_ollama_show_calls_run_concurrently_but_bounded() -> None:
    import asyncio

    live = peak = 0

    async def handler(req: httpx.Request) -> httpx.Response:
        nonlocal live, peak
        if req.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": f"m{i}:13b", "size": 1} for i in range(40)]})
        live += 1
        peak = max(peak, live)
        await asyncio.sleep(0.01)
        live -= 1
        return httpx.Response(200, json={"capabilities": ["tools"]})

    got = await make_provider(LlmConfig(), transport=httpx.MockTransport(handler)).list_models()
    assert len(got) == 40
    assert all(m.tools for m in got)
    assert 1 < peak <= 8
