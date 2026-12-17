"""Model filter: tool-capable, not weak, fits-in-RAM tagged, local-first recommendation."""

from __future__ import annotations

from mnexus.llm.model_filter import (
    ModelInfo,
    fits_tag,
    is_weak,
    pull_command,
    recommend,
    usable,
)

GB = 1024**3


def m(name: str, size_gb: float | None = None, tools: bool | None = True, provider: str = "ollama",
      params_b: float | None = None) -> ModelInfo:
    return ModelInfo(name=name, provider=provider, size_bytes=int(size_gb * GB) if size_gb else None,
                     tools=tools, params_b=params_b)


def test_embedding_and_no_tools_models_are_hidden() -> None:
    got = usable([m("nomic-embed-text", 0.3, tools=False), m("qwen2.5-coder:1.5b-base", 1, tools=False),
                  m("gemma4:12b", 7.6)])
    assert [x.name for x in got] == ["gemma4:12b"]


def test_tools_unknown_is_hidden_for_local_but_curated_cloud_stays() -> None:
    assert usable([m("mystery:13b", 8, tools=None)]) == []
    assert [x.name for x in usable([m("claude-x", tools=None, provider="anthropic")])] == ["claude-x"]


def test_weak_heuristic() -> None:
    assert is_weak(m("tiny:4b", 2.5))
    assert not is_weak(m("llama3.1:8b", 4.9))
    assert is_weak(m("huihui_ai/qwen3-abliterated:32b", 20))
    assert is_weak(m("foo-uncensored:70b", 40))


def test_hints_override_the_size_rule() -> None:
    from mnexus.llm import model_filter
    model_filter.HINTS["tiny:4b"] = "ok"
    model_filter.HINTS["big:70b"] = "weak"
    try:
        assert not is_weak(m("tiny:4b", 2.5))
        assert is_weak(m("big:70b", 40))
    finally:
        del model_filter.HINTS["tiny:4b"], model_filter.HINTS["big:70b"]


def test_fits_tag() -> None:
    assert fits_tag(m("a", 7.6), 16) == "fits"
    assert fits_tag(m("a", 20), 16) == "too-big"
    assert fits_tag(m("a", 13), 16) == "tight"
    assert fits_tag(m("a", 7.6), 0) == "unknown"
    assert fits_tag(m("a", None), 16) == "unknown"


def test_recommend_prefers_qwen4_at_32gb_and_gemma_below() -> None:
    assert recommend([], 32).model == "qwen4:35b-a3b"
    assert recommend([], 64).model == "qwen4:35b-a3b"
    assert recommend([], 16).model == "gemma4:12b"


def test_recommend_never_picks_cloud() -> None:
    r = recommend([m("gpt-x", provider="openai")], 16)
    assert r.model == "gemma4:12b"
    assert r.installed is False


def test_recommend_installed_wins_and_pull_hint_otherwise() -> None:
    r = recommend([m("gemma4:12b", 7.6)], 16)
    assert r.installed
    assert r.pull_command is None
    r2 = recommend([m("llama3.1:8b", 4.9), m("big:70b", 40)], 16)
    assert not r2.installed
    assert r2.pull_command == "ollama pull gemma4:12b"
    assert "llama3.1:8b" in r2.reason  # largest installed usable that fits


def test_pull_command_rejects_hostile_tags() -> None:
    for bad in ("x; rm -rf ~", "a b", "a" * 4096, "$(id)", "`id`", "", "a\nb"):
        assert pull_command(bad) is None
    assert pull_command("qwen4:35b-a3b") == "ollama pull qwen4:35b-a3b"


def test_usable_is_capped() -> None:
    assert len(usable([m(f"model-{i}:13b", 8) for i in range(50_000)])) == 200
