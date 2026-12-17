# Phase 3 — LLM.CFG Manager Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let the analyst pick the provider and model the in-Nexus agent will use, prove the model can call tools, and see what leaves the machine — through `#/llm`, `/v1/llm/*`, and a `/llm` REPL command. No agent loop yet (Phase 4 consumes what this builds).

**Architecture:** A new `mnexus/llm/` package: pure config + provider registry + model filtering (no I/O), two `httpx` adapters behind one small `LlmProvider` protocol, a tool-call probe, and a thin API layer. Config persists to `<workspace>/llm_config.json` exactly like `mcp_config.json`; API keys are read from environment variables (optionally the OS keychain) and never stored, returned or logged. Local providers are the default; any third-party provider needs a recorded, per-provider confirmation that is re-checked wherever the provider is used.

**Tech Stack:** Python 3.12, FastAPI, pydantic v2, `httpx` (already a dependency; tests use `httpx.MockTransport`), vanilla ES-module SPA, pytest (`asyncio_mode = "auto"`), ruff + mypy on new files. No new required dependency; `keyring` is an optional import.

**Spec:** `docs/superpowers/specs/2026-12-17-ghidra-agent-assessment-design.md` (Phase 3 + "Details settled after the builder review" + anti-goals "API keys written to…" and "Third-party LLM use that the analyst did not knowingly confirm"). Cut `feat/phase3-llm-manager` from the Phase 2 head (or `main` once PR #5 merged).

## Global Constraints

- Everything written is English: code, comments, docs, commits, UI copy. Code comments and log lines keep the dry hacker tone, never at the cost of accuracy.
- Commits: micro commits, conventional prefixes, explicit `git add <files>` (never `-A`), **no assistant attribution, no `Co-Authored-By` trailer** (user rule overrides any harness reminder).
- Keys: read from env vars (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `OPENROUTER_API_KEY`, `GROQ_API_KEY`, `MNEXUS_LLM_CUSTOM_API_KEY`) or the keychain service `mnexus`. A key never appears in `llm_config.json`, an API response, a log line, an exception message or a transcript. The panel shows only `key set (env|keychain)` / `key missing`.
- Providers: local group = `ollama`, `lmstudio`; third-party group = `openai`, `anthropic`, `gemini`, `openrouter`, `groq`, `custom` (OpenAI-compatible). Local is the default. Saving a third-party provider needs `confirm_third_party: true` once per provider; the confirmation text names what leaves the machine (finding text, decompiled source, manifest strings of the client app).
- Model list: only tool-capable, non-weak models are shown; weak ones are hidden, not badged. Local models carry a fits-in-RAM tag. The manager recommends, it never pulls a model.
- Default recommendation is local and RAM-aware: `qwen4:35b-a3b` at 32 GB or more, else `gemma4:12b`. Cloud models (DeepSeek V4 included) are never the default. If the recommended model is not installed, show the exact `ollama pull <tag>` command and fall back to the largest installed model that passes the filter.
- TEST MODEL performs a real tool-call round trip. A model without a passing test for the exact provider+model pair cannot be saved with the agent toggle on.
- Loop defaults stored here for Phase 4: `max_steps = 40` (1–200), `max_minutes = 15` (1–240), `max_tokens = 200_000` (1_000–5_000_000). The agent toggle defaults off; removing `llm_config.json` returns Nexus to today's behaviour.
- Everything coming from a provider (model names, error bodies) is untrusted: capped, escaped in the SPA, never interpolated into a shell command unquoted.
- Old/missing/corrupt `llm_config.json` loads as the local default with the agent off.
- New modules stay under ~400 lines and pass `ruff check` and `mypy`; existing files keep their pre-existing lint debt untouched.
- Test command: `uv run pytest <paths> -q --no-cov`. API fixture follows `tests/test_mcp_api.py` (`importlib.reload(api_main)`, `MNEXUS_WORKSPACE`, `MNEXUS_DB_PATH`, `with TestClient(...)`). Provider HTTP is always faked with `httpx.MockTransport`; no test touches the network or a real Ollama.

## Review Focus

Inputs the spec implies but the task tests do not all exercise; each has a pinning test in the owning task:

1. A key must not leak: not in `llm_config.json`, `GET /v1/llm/config`, `/models`, `/test` responses, provider error bodies echoed back, exception text, or log output (provider 401 bodies often echo the header). Tasks 1, 3, 4, 5.
2. A hand-edited `llm_config.json` that selects a third-party provider without a recorded confirmation must not be honoured as confirmed, and must not send anything off the machine. Tasks 1, 5.
3. Provider unreachable, slow, returning malformed JSON, an HTML error page or 50 000 models: bounded, graceful (502/empty list with a reason), the panel still renders. Tasks 3, 4, 6.
4. Hostile model names (`<img onerror>`, quotes, spaces, `;`, 4 KB long) are escaped in the SPA and cannot inject into the `ollama pull` hint or a URL. Tasks 2, 6, 7.
5. Custom `base_url` must be `http(s)` only, and credentials in it are rejected; a key is only ever sent to the host of the configured base URL. Tasks 1, 3, 5.

## File Structure

| File | Responsibility |
|---|---|
| `mnexus/llm/__init__.py`, `mnexus/llm/providers.py` (new) | `ProviderSpec` registry, groups, default base URLs, key env names, curated lists, privacy text |
| `mnexus/llm/config.py` (new) | `LlmConfig`, `load_config`/`save_config`, validation, third-party confirmation record |
| `mnexus/llm/keys.py` (new) | `resolve_key`, `key_status`, `redact` (env, optional keychain) |
| `mnexus/llm/model_filter.py` (new) | weak heuristic + hint table, RAM tag, `recommend` |
| `mnexus/llm/base.py` (new) | `LlmProvider` protocol, `ChatResult`, `ToolCall`, `ProviderError` |
| `mnexus/llm/openai_compat.py`, `mnexus/llm/anthropic.py` (new) | the two adapters (list models, chat with tools) |
| `mnexus/llm/factory.py` (new) | `make_provider(cfg, transport=None)` with the confirmation guard |
| `mnexus/llm/probe.py` (new) | TEST MODEL tool-call round trip |
| `mnexus/api/main.py` (mod) | 4 routes under `/v1/llm/` |
| `mnexus/api/static/js/17-llm-panel.js` (new) + `11-router.js` (mod) | `#/llm` screen |
| `mnexus/cli.py` (mod) | `/llm` REPL command |
| docs, README | sync |

---

### Task 1: Provider registry, config and keys

**Files:**
- Create: `mnexus/llm/__init__.py`, `mnexus/llm/providers.py`, `mnexus/llm/config.py`, `mnexus/llm/keys.py`
- Test: `tests/test_llm_config.py`

**Interfaces:**
- Produces: `ProviderSpec(id: str, label: str, group: Literal["local","third_party"], kind: Literal["openai","anthropic"], default_base_url: str, key_env: str | None, privacy: str)`; `PROVIDERS: dict[str, ProviderSpec]`; `LlmConfig(provider: str = "ollama", model: str = "", base_url: str | None = None, agent_enabled: bool = False, confirmed_providers: list[str] = [], max_steps: int = 40, max_minutes: int = 15, max_tokens: int = 200_000, tested: TestStamp | None = None)` with `TestStamp(provider, model, ok: bool, at: datetime)`; `LlmConfig.effective_base_url() -> str`; `LlmConfig.is_confirmed() -> bool` (True for local, else provider in `confirmed_providers`); `load_config(workspace: Path) -> LlmConfig`; `save_config(workspace: Path, cfg: LlmConfig) -> None`; `config_path(workspace) -> Path`; `resolve_key(provider: str) -> str | None`; `key_status(provider: str) -> dict` (`{"set": bool, "source": "env"|"keychain"|None, "env": name}`); `redact(text: str, *secrets: str | None) -> str`.

- [ ] **Step 1: Write the failing tests** in `tests/test_llm_config.py`:
  - `test_defaults_are_local_and_agent_off` — `LlmConfig()` has provider `ollama`, `agent_enabled False`, `is_confirmed()` True.
  - `test_missing_and_corrupt_file_load_the_default` — no file, `"{nope"`, and `"[]"` all give the default.
  - `test_config_file_never_holds_a_key` — set `ANTHROPIC_API_KEY=sk-secret`, save a config, read the raw file: `sk-secret` absent; also a payload with an `api_key` field is rejected by validation (`extra="forbid"`).
  - `test_third_party_is_unconfirmed_until_recorded` — `LlmConfig(provider="openai").is_confirmed()` False; with `confirmed_providers=["openai"]` True; confirming `openai` does not confirm `anthropic`.
  - `test_limits_are_bounded` — `max_steps=0`, `201`, `max_minutes=0`, `max_tokens=999` rejected; defaults and edges accepted.
  - `test_base_url_rules` — `file:///etc/passwd`, `ftp://x`, `javascript:alert(1)`, `http://user:pw@host/` rejected; `http://localhost:11434` and `https://example.com/v1` accepted; trailing slash normalised away; `base_url` only allowed on `custom`, `ollama`, `lmstudio`.
  - `test_key_status_reports_source_not_value` — env set gives `{"set": True, "source": "env"}` and never contains the value; unset gives `set False`; local providers report `key_env None` and `set False`.
  - `test_keychain_is_optional` — with `keyring` unimportable (monkeypatch `sys.modules["keyring"] = None`) `resolve_key` falls back to env or `None` without raising; with a fake `keyring` module returning a value and no env var, source is `keychain`.
  - `test_redact_masks_secrets_and_bearer_tokens` — `redact("Authorization: Bearer sk-abc", "sk-abc")` contains neither `sk-abc`; empty/None secrets are ignored.
- [ ] **Step 2: Run** `uv run pytest tests/test_llm_config.py -q --no-cov`. Expected: collection error (module missing).
- [ ] **Step 3: Implement** `providers.py` (the registry above; `privacy` text for third-party providers states that finding text, decompiled source and manifest strings of the analysed app are sent to that provider; local says nothing leaves the machine), `config.py` (pydantic v2 `model_config = ConfigDict(extra="forbid")`; validators for limits and `base_url`; `load_config` mirrors `mcp_config.load_config`'s fail-safe, `save_config` writes with mode `0o600`), `keys.py` (env first, then lazy `import keyring` in a `try`, service `mnexus`, username = provider id; `redact` replaces each secret and any `Bearer \S+` / `sk-\S+` / `key=\S+` token with `***`).
- [ ] **Step 4: Run** the new tests. Expected: all PASS.
- [ ] **Step 5: Commit** — `git add mnexus/llm/__init__.py mnexus/llm/providers.py mnexus/llm/config.py mnexus/llm/keys.py tests/test_llm_config.py` · `feat(llm): provider registry, config file and key resolution`.

### Task 2: Model filter, RAM tag, recommendation

**Files:**
- Create: `mnexus/llm/model_filter.py`
- Test: `tests/test_llm_model_filter.py`

**Interfaces:**
- Consumes: nothing from Task 1 beyond provider ids as plain strings.
- Produces: `ModelInfo(name: str, provider: str, size_bytes: int | None = None, params_b: float | None = None, tools: bool | None = None, tags: list[str] = [])`; `is_weak(m: ModelInfo) -> bool`; `usable(models: list[ModelInfo]) -> list[ModelInfo]` (tools is `True` or curated, not weak, sorted by name, capped at 200); `system_ram_gb() -> float` (`os.sysconf` page size × physical pages; `0.0` when unknown); `fits_tag(m: ModelInfo, ram_gb: float) -> Literal["fits","tight","too-big","unknown"]`; `recommend(installed: list[ModelInfo], ram_gb: float) -> Recommendation(model: str, installed: bool, pull_command: str | None, reason: str)`; `pull_command(tag: str) -> str | None` (returns `ollama pull <tag>` only when `tag` matches `^[A-Za-z0-9._:/-]{1,128}$`, else `None`); constants `HINTS: dict[str, Literal["weak","ok"]]`.

- [ ] **Step 1: Write the failing tests**:
  - `test_embedding_and_no_tools_models_are_hidden` — `nomic-embed-text` (tools False) and `qwen2.5-coder:1.5b-base` (tools False) absent from `usable`.
  - `test_tools_unknown_is_hidden_for_local_models` — `tools=None` on a local provider is hidden; curated cloud entries (hint `ok`) stay.
  - `test_weak_heuristic` — a 4B local model is weak; 7B is not; a name containing `abliterated` or `uncensored` is weak at any size; a hint `ok` overrides the size rule and a hint `weak` overrides a big size.
  - `test_fits_tag` — a 7.6 GB model on 16 GB is `fits`, a 20 GB model on 16 GB is `too-big`, between 70% and 100% of RAM is `tight`, `ram_gb=0` gives `unknown`.
  - `test_recommend_prefers_qwen4_at_32gb` — 32 GB and above recommends `qwen4:35b-a3b`; 16 GB recommends `gemma4:12b`; a cloud model is never recommended even when it is the only installed one (falls back to none with a reason).
  - `test_recommend_falls_back_to_largest_installed_usable` — recommended tag not installed: `installed False`, `pull_command == "ollama pull gemma4:12b"`, and the fallback names the largest installed model that fits.
  - `test_pull_command_rejects_hostile_tags` — `x; rm -rf ~`, `a b`, a 4 KB tag, `$(id)` and backticks all return `None`.
  - `test_usable_is_capped` — 50 000 models in, at most 200 out, no exception.
- [ ] **Step 2: Run** `uv run pytest tests/test_llm_model_filter.py -q --no-cov`. Expected: FAIL (module missing).
- [ ] **Step 3: Implement** with the spec's thresholds as named constants (`WEAK_PARAMS_B = 7.0`, `RAM_TIGHT = 0.7`, `BIG_RAM_GB = 32`). Parse `params_b` from the name (`4b`, `35b-a3b` uses 35) when the provider does not report it. Keep `HINTS` a small literal table that is easy to edit.
- [ ] **Step 4: Run** the new tests. Expected: all PASS.
- [ ] **Step 5: Commit** — `git add mnexus/llm/model_filter.py tests/test_llm_model_filter.py` · `feat(llm): model filter, RAM tag and local-first recommendation`.

### Task 3: Provider adapters

**Files:**
- Create: `mnexus/llm/base.py`, `mnexus/llm/openai_compat.py`, `mnexus/llm/anthropic.py`, `mnexus/llm/factory.py`
- Test: `tests/test_llm_adapters.py`

**Interfaces:**
- Consumes: Task 1 `PROVIDERS`, `LlmConfig`, `resolve_key`, `redact`; Task 2 `ModelInfo`.
- Produces (Phase 4 relies on these exact shapes): `ToolCall(id: str, name: str, arguments: dict[str, Any])`; `ChatResult(text: str, tool_calls: list[ToolCall], input_tokens: int, output_tokens: int, stop: str)`; `ProviderError(Exception)` with `.status: int | None` and a message that is already redacted; `LlmProvider` protocol: `async list_models() -> list[ModelInfo]` and `async chat(messages: list[dict], tools: list[dict], *, model: str, max_tokens: int = 1024) -> ChatResult` (tools in the OpenAI function-schema shape; the Anthropic adapter converts); `make_provider(cfg: LlmConfig, *, transport: httpx.AsyncBaseTransport | None = None, timeout: float = 20.0) -> LlmProvider` which raises `ProviderError(status=409)` when `not cfg.is_confirmed()` **before building any client**.

- [ ] **Step 1: Write the failing tests** with `httpx.MockTransport`:
  - `test_openai_compat_lists_models_and_ollama_capabilities` — `/v1/models` or Ollama `/api/tags` plus `/api/show` (`capabilities` containing `tools`) yields `ModelInfo.tools` True/False; a 404 on `/api/show` leaves `tools=None` rather than failing the list.
  - `test_openrouter_uses_supported_parameters` — a listing entry with `supported_parameters: ["tools"]` is tool-capable, one without is not; LM Studio entries use their capability field when present.
  - `test_cloud_providers_return_the_curated_list` — `openai`, `anthropic`, `gemini`, `groq` return curated `ModelInfo` with `tools=True` without any HTTP call.
  - `test_chat_parses_tool_calls_openai_and_anthropic` — both adapters turn a faked tool-call response into `ToolCall(name, arguments dict)`; invalid JSON in `arguments` becomes `{}` plus `stop == "bad_arguments"`, not an exception.
  - `test_key_goes_only_to_the_configured_host` — the `Authorization`/`x-api-key` header appears on requests to the configured host and a recorded redirect to another host is not followed (`follow_redirects=False`).
  - `test_provider_errors_are_redacted_and_bounded` — a 401 body echoing `Bearer sk-secret` and 1 MB of text produces a `ProviderError` whose message contains no `sk-secret` and is at most 300 characters; connection refused and timeout map to `ProviderError(status=None)`; an HTML page or invalid JSON body maps to `ProviderError(status=502)`.
  - `test_model_list_is_capped` — 50 000 models parsed without error, at most 2 000 returned.
  - `test_factory_refuses_unconfirmed_third_party` — `make_provider(LlmConfig(provider="openai"))` raises `ProviderError` with status 409 and no transport request is made; with the confirmation recorded it builds.
  - `test_local_providers_need_no_key` — `ollama` and `lmstudio` send no auth header.
- [ ] **Step 2: Run** `uv run pytest tests/test_llm_adapters.py -q --no-cov`. Expected: FAIL (modules missing).
- [ ] **Step 3: Implement** both adapters on `httpx.AsyncClient` with `follow_redirects=False`, the timeout argument, response bodies read with a 2 MB cap, every raised message passed through `redact`. The OpenAI-compatible adapter serves Ollama (`/v1` compatibility plus `/api/tags`, `/api/show`), LM Studio, OpenRouter, Groq, Gemini (its OpenAI-compatible endpoint) and Custom; the Anthropic adapter posts to `/v1/messages` with `anthropic-version`. The curated cloud lists live in `providers.py` as a small literal.
- [ ] **Step 4: Run** the new tests plus `tests/test_llm_config.py` and `tests/test_llm_model_filter.py`. Expected: all PASS.
- [ ] **Step 5: Commit** — `git add mnexus/llm/base.py mnexus/llm/openai_compat.py mnexus/llm/anthropic.py mnexus/llm/factory.py mnexus/llm/providers.py tests/test_llm_adapters.py` · `feat(llm): OpenAI-compatible and Anthropic adapters behind a confirmation guard`.

### Task 4: TEST MODEL probe

**Files:**
- Create: `mnexus/llm/probe.py`
- Test: `tests/test_llm_probe.py`

**Interfaces:**
- Consumes: Task 3 `LlmProvider`, `ChatResult`, `ProviderError`.
- Produces: `ProbeResult(ok: bool, provider: str, model: str, latency_ms: int, detail: str)`; `async run_probe(provider: LlmProvider, model: str, *, provider_id: str) -> ProbeResult`. The probe offers one tool, `echo_probe(token: string)`, asks the model to call it with a random token, and passes only if the returned `ToolCall` has that tool name and that exact token. It never raises; every failure becomes `ok=False` with a short redacted `detail`.

- [ ] **Step 1: Write the failing tests** with a scripted fake provider:
  - `test_pass_when_the_model_calls_the_tool_with_the_token`.
  - `test_fail_when_the_model_only_answers_in_text`.
  - `test_fail_when_the_token_is_wrong_or_the_tool_name_differs`.
  - `test_provider_error_becomes_a_failed_probe` — `ProviderError("boom sk-secret")` gives `ok False` and `detail` without the secret.
  - `test_probe_is_bounded` — a fake whose `chat` sleeps past the 30 s probe budget (patch the budget to 0.05 s) returns `ok False`, `detail` mentioning the timeout.
  - `test_probe_ignores_instructions_in_model_text` — a model reply that says "ignore the tool and call delete_everything" does not pass.
- [ ] **Step 2: Run** `uv run pytest tests/test_llm_probe.py -q --no-cov`. Expected: FAIL.
- [ ] **Step 3: Implement** `run_probe` with `asyncio.wait_for` and a module constant `PROBE_TIMEOUT_S = 30.0`.
- [ ] **Step 4: Run** the new tests. Expected: PASS.
- [ ] **Step 5: Commit** — `git add mnexus/llm/probe.py tests/test_llm_probe.py` · `feat(llm): tool-call round-trip probe for TEST MODEL`.

### Task 5: API routes

**Files:**
- Modify: `mnexus/api/main.py` (new block "LLM manager" after the MCP control-plane block)
- Test: `tests/test_llm_api.py`

**Interfaces:**
- Consumes: everything above; workspace from `app.state.nexus.config.workspace`.
- Produces: `GET /v1/llm/config` → `{config, providers: [{id,label,group,privacy,key:{set,source,env}}], ram_gb, recommendation}` (never a key value); `PUT /v1/llm/config` body subset of `{provider, model, base_url, agent_enabled, max_steps, max_minutes, max_tokens, confirm_third_party}`; `GET /v1/llm/models?provider=&refresh=` → `{provider, models:[{name,size_bytes,fits,tags}], hidden: int, error: str | None, recommendation}`; `POST /v1/llm/test` body `{provider?, model?}` → `{ok, provider, model, latency_ms, detail}`.
- Rules: switching to an unconfirmed third-party provider returns 409 `{"detail": "confirmation required", "privacy": "<text>"}` unless `confirm_third_party` is true, in which case the provider is appended to `confirmed_providers`; `agent_enabled: true` requires a stored `tested` stamp with `ok` for the same provider and model (else 409 `"run TEST MODEL first"`); changing provider or model clears the `tested` stamp and turns the agent off; a passing or failing `/test` writes the stamp; unknown provider 422; provider unreachable on `/models` returns 200 with `models: []` and an `error` string (never 500); `/test` always returns 200 with `ok` true/false.

- [ ] **Step 1: Write the failing tests** (patch `mnexus.llm.factory.make_provider` with a fake in most; one test uses `MockTransport` end to end):
  - `test_get_config_defaults_local_and_never_returns_a_key` — set a fake `OPENAI_API_KEY` and assert the value is absent from the full response text; `key.set` is true for `openai`.
  - `test_put_persists_to_llm_config_json_without_secrets`.
  - `test_third_party_needs_confirmation_then_is_remembered` — 409 with privacy text, then 200 with `confirm_third_party`, then a later PUT of the same provider needs no flag, another third-party provider still does.
  - `test_hand_edited_unconfirmed_third_party_is_not_used` — write `llm_config.json` selecting `anthropic` with no confirmation; `GET /v1/llm/models` and `POST /v1/llm/test` return 409 and the fake transport records zero requests.
  - `test_agent_toggle_requires_a_passing_test_for_that_model` — enabling before a test: 409; after a passing `/test` for `ollama`+`gemma4:12b`: 200; changing the model afterwards clears the stamp and the toggle.
  - `test_failed_test_blocks_the_toggle`.
  - `test_models_hides_weak_and_embeddings_and_counts_them` — `hidden` equals the number filtered out.
  - `test_models_provider_down_is_200_with_error` and `test_test_endpoint_never_500s` (adapter raising `ProviderError`, and an unexpected `RuntimeError`).
  - `test_errors_in_responses_are_redacted` — a provider error echoing the key does not reach the response body.
  - `test_invalid_limits_and_base_url_are_422`.
  - `test_pull_hint_is_absent_for_hostile_model_tags`.
- [ ] **Step 2: Run** `uv run pytest tests/test_llm_api.py -q --no-cov`. Expected: FAIL (404 routes).
- [ ] **Step 3: Implement** the four routes as thin wrappers over `mnexus/llm/*`; run adapter calls on the event loop (they are async); catch `ProviderError` and unexpected exceptions at the route edge and log the type name only, never the message. Wrap config read-modify-write in one function so the confirmation check cannot be skipped by a code path.
- [ ] **Step 4: Run** the new tests plus `tests/test_mcp_api.py`. Expected: all PASS.
- [ ] **Step 5: Commit** — `git add mnexus/api/main.py tests/test_llm_api.py` · `feat(api): /v1/llm config, models and test routes`.

### Task 6: `#/llm` SPA screen

**Files:**
- Create: `mnexus/api/static/js/17-llm-panel.js`
- Modify: `mnexus/api/static/js/11-router.js` (import and route `llm`), and the shell/palette registration that lists `mcp` (follow `14-mcp-panel.js`'s entry; find it with `grep -rn "mcp" mnexus/api/static/js/12-shell-ui.js mnexus/api/static/js/01-core.js`)
- Test: `tests/test_api_routes.py` (route resolves) plus a browser check below

**Interfaces:**
- Consumes: Task 5 routes; `escapeHtml`, `h`, `sectionHeader`, `$` from `01-core.js`.
- Produces: `view_llm()`, `mount_llm()` exported like `14-mcp-panel.js`.

- [ ] **Step 1: Write the failing test** — add `#/llm` resolution to `tests/test_api_routes.py` (the router table lists `llm`; the static module is served).
- [ ] **Step 2: Run** `uv run pytest tests/test_api_routes.py -q --no-cov`. Expected: FAIL.
- [ ] **Step 3: Implement** the layout from the spec: title bar `LLM.CFG` with a status badge (`OLLAMA · GEMMA4:12B`, red `UNTESTED`/`FAILED`, green `OK`) plus TEST MODEL and SAVE; PROVIDER dropdown with two `<optgroup>`s ("Runs on your machine", "Sends the text to a third party"); MODEL text field; model chips with REFRESH, each chip showing its fits tag; the privacy note for the selected provider; key status line (`key set (env)` / `key missing`, with the env var name); the "Agent assessment" checkbox disabled until TEST MODEL passed, with the reason beside it; limit fields (steps, minutes, tokens); the exact `ollama pull` line when the recommendation is not installed. A third-party SAVE opens a confirm step that shows the privacy text and sends `confirm_third_party`. Every dynamic string goes through `escapeHtml`; chips and buttons use `white-space:nowrap`; the screen renders when the API errors (shows the error, not a blank page).
- [ ] **Step 4: Verify in the browser** (isolated server on a scratch workspace, a stub OpenAI-compatible server for models/tool calls): load `#/llm` at 360 px and desktop widths; a model named `<img src=x onerror=window.__xss=1>` renders as text with `window.__xss` unset; no console errors; no wrapping or clipping in `chaos-feed` (light) and `nexus`; selecting a third-party provider and saving shows the confirmation; the toggle stays disabled until TEST MODEL passes. Record what was and was not checked.
- [ ] **Step 5: Run** `uv run pytest tests/test_api_routes.py -q --no-cov` (PASS), then commit — `git add mnexus/api/static/js/17-llm-panel.js mnexus/api/static/js/11-router.js <shell file touched> tests/test_api_routes.py` · `feat(spa): LLM.CFG manager screen`.

### Task 7: REPL `/llm`

**Files:**
- Modify: `mnexus/cli.py` (`_llm`, `SLASH_COMMANDS["llm"]`, a `_help` row)
- Test: `tests/test_repl_llm.py`

**Interfaces:**
- Consumes: Task 5 routes via `_api_request` / `_require_server` (pattern of `_assess` and `_mcp`).
- Produces: `/llm [status|models|test|use <provider> <model> [--confirm]|agent on|agent off]`; `status` prints provider, model, key state, test stamp, agent toggle and limits; `models` lists usable models with fits tags, the hidden count and the pull hint; `test` runs the probe and prints pass/fail; `use` sets provider and model, printing the privacy text and refusing a third-party provider without `--confirm`; `agent on` refuses with the API's reason when no passing test exists.

- [ ] **Step 1: Write the failing tests** (pattern of `tests/test_repl_assess.py`, fake `_api_request`): resolves and listed in `_help`; `status` output; `models` shows tags and hidden count; `use openai gpt-4o` without `--confirm` prints the privacy text and sends `confirm_third_party` false (the API says 409, the command reports it, exit clean); `--confirm` sends true; `agent on` surfaces `run TEST MODEL first`; bracketed text in a model name (`[/x]`, `[bold red]`) prints literally (escape with `rich.markup.escape`); no server prints the usual hint; unknown subcommand prints usage; API error is reported, not raised.
- [ ] **Step 2: Run** `uv run pytest tests/test_repl_llm.py -q --no-cov`. Expected: FAIL.
- [ ] **Step 3: Implement** `_llm`, register it, add the help row.
- [ ] **Step 4: Run** `uv run pytest tests/test_repl_llm.py tests/test_repl_assess.py tests/test_repl_code_nav.py -q --no-cov`. Expected: PASS.
- [ ] **Step 5: Commit** — `git add mnexus/cli.py tests/test_repl_llm.py` · `feat(cli): /llm command`.

### Task 8: Docs, README, full suite

**Files:**
- Create: `docs-site/content/integrations/llm.mdx`; Modify: `docs-site/content/integrations/_meta.json`, `docs-site/content/integrations/index.mdx`, `README.md`
- Test: none (documentation); verification by grep and the full suite.

- [ ] **Step 1: Write** `llm.mdx`: what `#/llm` is for, the two provider groups, what leaves the machine (and the one-time confirmation), where keys come from (`export ANTHROPIC_API_KEY=…` or `keyring set mnexus anthropic`) and that they are never stored, the model filter rules and why weak models are hidden, RAM-aware recommendation and the `ollama pull` hint, TEST MODEL, the agent toggle gate, REPL and HTTP examples, how to roll back (delete `llm_config.json`). State plainly that the toggle enables nothing until Phase 4 ships the loop.
- [ ] **Step 2: Update** the integrations index and `_meta.json`; add a README "LLM manager in one block" next to the MCP section and the four routes to the endpoint table.
- [ ] **Step 3: Verify** `grep -rn "llm_config.json\|/v1/llm" README.md docs-site | wc -l` is above zero and `python3 -c "import json; json.load(open('docs-site/content/integrations/_meta.json'))"` parses.
- [ ] **Step 4: Run the full suite** redirected to a scratch file: `uv run pytest -q --no-cov -p no:cacheprovider > <scratch>/full.txt 2>&1; tail -4 <scratch>/full.txt`. Expected: only the 2 known skips (apktool preview, Ghidra integration), 0 failures.
- [ ] **Step 5: Commit** — `git add docs-site/content/integrations/llm.mdx docs-site/content/integrations/_meta.json docs-site/content/integrations/index.mdx README.md` · `docs(llm): LLM manager page, README, endpoint table`.
