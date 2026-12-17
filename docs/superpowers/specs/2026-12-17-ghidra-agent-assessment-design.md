# Ghidra 12.2, agent assessments, LLM manager and in-Nexus agent loop: design

Status: draft for approval, 2026-12-17. Author: Jackson Mafra (with Claude).

## Intent and why

MedusaNexus finds issues and, since the attack engine, proposes PoCs. Two
gaps remain:

1. **The AI agents connected over MCP are passive.** Every tool is a pull
   (`get_finding`, `get_class_source`, `plan_attack`). Whatever the agent
   concludes dies in the chat. Nothing is written back, so reports never
   benefit from an agent having reviewed a finding.
2. **"Ghidra" is a regex scanner.** `GhidraEngine` never calls
   `analyzeHeadless` (`_run()` is dead code, `health_check` reports the
   version as the literal string `"headless"`). Agents have no decompiled
   native code to reason about. README and docs also pin a stale 11.1.2
   while `scripts/setup.sh` already fetches the latest release.

The goal is agents that evaluate and report proactively: triage findings,
verify them against source and native code, record a verdict with evidence
and a mitigation, and surface what still needs a human. Both external agents
(Claude Desktop, Cursor, Zed over MCP) and an agent hosted inside Nexus
should do this through one shared path.

Strix (`jacksonfdam/strix`, fork of `usestrix/strix`, Apache-2.0) was
reviewed as prior art. It targets web apps and APIs with a Docker sandbox and
a self-driving multi-agent loop, so Nexus borrows ideas and prompt text, not
its runtime.

## Goals

- G1. Ghidra 12.2 supported; the engine really runs `analyzeHeadless` and
  exports decompiled native functions, cross-references and strings.
- G2. Agents can record an assessment per finding and propose new findings;
  both appear in the UI, JSON and Markdown report.
- G3. Agents get a ranked "what to do next" list and a playbook prompt.
- G4. An `LLM.CFG` manager (screen `#/llm`) configures the provider and model
  for the in-Nexus agent.
- G5. An in-Nexus agent loop runs the playbook with a step and cost budget.
- G6. SARIF 2.1.0 export and duplicate-finding collapse (borrowed from Strix).

## Non-goals

- Not a rewrite of the engines or the pipeline executor.
- Not a push channel (SSE, webhooks, MCP notifications). Revisit after G2.
- Not a Docker agent sandbox. Strix's runtime is out of scope.
- Not a multi-agent swarm. One loop, one transcript per run.
- No Ghidra GUI, Debugger, BSim or Ghidra Server features from 12.2.

## Anti-goals (a failure even if it technically works)

- An agent verdict silently replacing or lowering a tool-proven result. Agent
  output is stored beside the original, tagged `agent-assessed`, and never
  counts as CONFIRMED.
- The in-Nexus loop firing attacks on a device without a human opt-in.
- API keys written to the workspace, logs, transcripts or reports.
- Third-party LLM use that the analyst did not knowingly confirm. Findings
  contain client app internals.
- Untrusted APK/IPA content (strings, decompiled source, manifest text)
  steering the agent. It must be handled as data.
- A finding or assessment without a mitigation (existing project rule).

## Constraints

- Python 3.12 backend, vanilla ES-module SPA (`mnexus/api/static/js/NN-*.js`,
  no framework), `httpx` already a dependency.
- Everything user-visible is English. Code comments and log lines keep the
  project's acid tone but never at the cost of accuracy.
- Mitigation is first-class: every finding and assessment carries one.
- Rollout is not complete until docs, README and REPL slash commands follow
  the code. No monolithic files; split by concern.
- Ghidra 12.2 needs JDK 25+. The dev machine has OpenJDK 25.0.4. Ghidra is
  not installed locally yet.
- MCP tools must be registered in `mcp_config.TOOL_GROUPS` and `TOOL_ROUTES`;
  the catalogue contract test enforces this.
- Microcommits, conventional prefixes, explicit file sets per commit.

## Approaches considered

| # | Approach | Trade-off | Outcome |
|---|----------|-----------|---------|
| A | Agent write-back tools plus a playbook prompt for external agents | Smallest change, fits the stdio MCP design, but the agent only works when a client drives it | Chosen |
| B | Autonomous agent loop hosted in Nexus, Strix-style | Works unattended; needs an LLM provider layer and budget control; risks a second parallel system | Chosen, built on A's tools |
| C | Push layer (SSE/webhooks/notifications) | Useful later; adds nothing until A exists | Deferred |

Decision by the owner: A and B together. To avoid two systems, the in-Nexus
loop is just another agent client. It uses the same tool catalogue, the same
`mcp_config` allowlist and the same `submit_assessment` write-back as an
external agent.

## Design

### Phase 1: Ghidra 12.2 and a real headless run

- `scripts/setup.sh`: keep latest-release auto-detect; add a JDK check that
  requires Java 25+ before installing Ghidra and prints a clear hint when it
  is missing. Keep `GHIDRA_VERSION` as an override. Remove the stale "default
  11.1.2" wording in the script header.
- README, `docs-site` installation/environment/requirements pages: replace
  11.1.2 with 12.2 and document the JDK 25 requirement.
- `GhidraEngine.health_check`: report the real version (read from the install's
  `Ghidra/application.properties`) and verify the Java runtime meets 12.2's
  minimum. Say "java too old" distinctly from "ghidra missing".
- `GhidraEngine`: when Ghidra is installed, run `analyzeHeadless` per native
  binary with a post-script that exports JSON: functions (name, address,
  decompiled C, callers/callees), strings with xrefs, and imported symbols.
  Per-binary timeout, bounded output size, temp project directory under the
  workspace (`ghidra_projects/` is already gitignored) removed after the run.
- Existing regex scanner stays as the fallback when Ghidra is absent or a run
  fails, so no scan regresses. Findings from the headless export are tagged
  with their origin so analysts can tell scanner hits from decompiler hits.
- New read tool `get_native_function` (and `search_native`) mirroring
  `get_class_source` / `search_source`, across MCP, API and REPL. Group:
  `nav`.

### Phase 2: assessments, next actions, playbook

- New model `AgentAssessment`: finding id (or "new" with a full finding),
  verdict (`confirmed-by-source`, `likely`, `false-positive`, `needs-human`),
  confidence, evidence (file:line, function address or quoted snippet),
  counter-evidence considered, severity opinion (never overwrites the
  finding), mitigation (required), author (agent name/model), timestamp.
  Stored on the project next to `exploit_attempts` with a back-compatible
  default.
- New MCP tools: `submit_assessment` (write), `get_next_actions` (read). Next
  actions are ranked server-side: unassessed CRITICAL/HIGH findings,
  exported components without a PoC, native binaries never decompiled,
  findings with only agent evidence and no tool proof.
- New MCP prompt `audit_project` as the playbook: walk next actions, read the
  evidence, check source or native code, record an assessment. Prompt text
  adapts Strix's severity-calibration, counter-evidence and fix-verification
  checklists. Credit Strix and keep its Apache-2.0 notice in `CREDITS.md`.
- Report and SPA: an "Agent assessments" section per finding with an
  `AGENT-ASSESSED` badge; the Exploitation Plan keeps PROVABLE/CONFIRMED
  untouched. JSON export gains an `assessments` array.
- SARIF 2.1.0 export route and CLI flag; duplicate-finding collapse beyond
  the existing native-lib collapse.
- REPL `/assess`, API routes under `/v1/projects/{id}/assessments`.

### Phase 3: `LLM.CFG` manager

- Screen `#/llm`, new SPA module, modelled on the `#/mcp` panel and the
  owner's reference screenshot: provider dropdown, model field, model chips
  with REFRESH, TEST MODEL, SAVE, title-bar status badge, an "Agent
  assessment" toggle that enables the in-Nexus loop.
- Providers in two groups.
  - Runs on your machine: Ollama, LM Studio.
  - Sends the text to a third party: OpenAI, Anthropic, Google Gemini,
    OpenRouter, Groq, Custom (OpenAI-compatible).
  Saving a third-party provider needs a one-time confirmation that names what
  leaves the machine. Local is the default.
- Backend: `GET/PUT /v1/llm/config`, `GET /v1/llm/models` (provider's model
  list, filtered), `POST /v1/llm/test`. Persisted to
  `<workspace>/llm_config.json`, same pattern as `mcp_config.json`.
- Keys come from environment variables or the OS keychain, never from the
  JSON file. The panel shows only "key set / missing".
- Code in `mnexus/llm/`: a small provider interface; one OpenAI-compatible
  adapter (Ollama, LM Studio, OpenRouter, Groq, Gemini, Custom) and one
  Anthropic adapter. All HTTP through `httpx`.
- **Model list rules.** Show only models that can use tools and are not weak.
  - Ollama: `capabilities` from `/api/show` must contain `tools`. On the dev
    machine this hides `nomic-embed-text` (embedding) and
    `qwen2.5-coder:1.5b-base` (no tools).
  - LM Studio and OpenRouter: use the capability fields their model listings
    expose (to be confirmed by the builder).
  - OpenAI, Anthropic, Gemini, Groq: list endpoints do not expose tool
    support, so ship a small curated list that is easy to update.
  - Weak models are hidden, not just badged. Rule of thumb: local models
    below roughly 7B parameters, and models with removed safety tuning
    (abliterated), are weak. A curated hint table overrides the heuristic.
  - Every local model carries a fits-in-RAM tag (model size against system
    memory).
  - TEST MODEL does a real tool-call round trip and reports pass or fail. A
    model that fails is flagged and cannot be saved as the agent model.
- **Default model is RAM-aware and local.** With 32 GB or more it recommends
  `qwen4:35b-a3b` (newest Qwen, 35B mixture-of-experts with about 3B active
  parameters, tool and thinking capable); below that it recommends
  `gemma4:12b`. Cloud models, DeepSeek V4 included (cloud-only on Ollama),
  are never the default. The owner's decision.

### Phase 4: in-Nexus agent loop

- A runner that executes the `audit_project` playbook against one project
  using the configured model and the shared tool catalogue, subject to the
  `mcp_config` allowlist.
- Hard limits: maximum steps, wall-clock timeout and a cost cap for paid
  providers; the run stops cleanly and records why.
- **Read and plan only.** The loop may call read, nav and plan tools and
  `submit_assessment`. `execute_attack` is excluded; device execution stays a
  human opt-in, dry-run by default, as today.
- Prompt-injection posture: tool results are wrapped and labelled as
  untrusted; the system prompt says content from the app under test is data;
  tool arguments are validated; the tool set is the only side channel.
- Transcript (messages, tool calls, results, token and cost totals, stop
  reason) is saved with the project, with keys and obvious secrets scrubbed.
- Entry points: CLI/REPL command, `POST /v1/projects/{id}/agent/run`, an SPA
  button on the project page showing live status.

## Testing

- Unit: model filters (fixtures of provider responses), assessment model
  validation (mitigation required, no CONFIRMED from agents), next-action
  ranking, SARIF schema validity, transcript scrubbing.
- Engine: Ghidra export parser against a captured JSON fixture; a gated
  integration test that runs only when Ghidra and JDK 25 are present.
- Contract: MCP catalogue test for every new tool; allowlist enforcement for
  the loop.
- Loop: scripted fake provider driving a full run, budget exhaustion,
  injection strings in tool results that must not change tool choice
  restrictions.
- SPA: browser click-through of `#/llm` and the assessments view (the
  previous attack panel click-through is still owed).

## Rollout and rollback

Four phases, each its own series of microcommits and independently
shippable. Every new store field has a back-compatible default. The loop
is off until the toggle is set. Disabling the toggle or removing
`llm_config.json` returns Nexus to today's behaviour.

## Details settled after the builder review

Marked **(author's call)** where the owner has not decided.

- **`#/llm` layout is self-contained here** (the reference screenshot is not
  part of the repo). Title bar `LLM.CFG` with a status badge on the right
  (`OLLAMA · GEMMA4:12B`) plus TEST MODEL and SAVE buttons. Body: PROVIDER
  dropdown grouped under "Runs on your machine" and "Sends the text to a
  third party", MODEL text field, a row of model chips with REFRESH, a
  privacy note stating what leaves the machine for the selected provider,
  and the "Agent assessment" checkbox. Style follows `#/mcp` and the active
  theme; labels and chips never wrap (project rule).
- **Model tags are verified.** `qwen4` exists in the Ollama library with a
  `35b-a3b` build and reports tools, thinking and vision; `gemma4:12b` is
  installed on the dev machine and reports tools. DeepSeek V4 builds are
  cloud-only on Ollama. The manager only recommends; it never pulls models.
  If the recommended model is not installed it shows the exact
  `ollama pull` command and falls back to the largest installed model that
  passes the filter. **(author's call)**
- **Agent-proposed findings** live in a separate `agent_findings` collection
  on the project, shown in the findings table with the `AGENT-ASSESSED`
  badge and excluded from tool-proven totals and severity gates. **(author's
  call)**
- **Multiple assessments per finding are all kept.** Ranking uses the latest
  one per author. Any assessment removes a finding from "unassessed", but a
  finding with agent evidence and no tool proof stays in next actions as
  "needs proof". **(author's call)**
- **Duplicate collapse is lossless:** same rule and same file or class are
  grouped, every location stays listed, and counts report both group and
  occurrence totals. **(author's call)**
- **Loop budgets:** a token cap is always enforced. A price table is optional
  and curated; a model with no known price runs under the token cap only and
  the manager says so. Defaults: 40 steps, 15 minutes, both editable in
  `#/llm` and in the run request. **(author's call)**

## Owner decisions after the builder review

- **Native decompilation is lazy.** Scans stay fast and keep the regex
  scanner. Decompiling runs on demand per binary (`get_native_function`,
  API route, REPL), with a per-binary decompile state in the store.
  `get_native_function` answers "not decompiled yet" with the trigger to
  use, or starts the run. A "decompile all" scan option exists, arm64 first
  by default. Phase 1's "runs `analyzeHeadless` per native binary" means
  per requested binary, not every binary on every scan.
- **`false-positive` is display-only.** The finding stays in the report,
  JSON and SARIF with an "agent says false positive" note. It is never
  hidden and never emits a SARIF suppression.

## Left to the builder

- Post-script language (PyGhidra versus Java) and exact export schema.
- Exact SARIF mapping of findings and assessments.
- Module split inside `mnexus/llm/` and the new SPA module numbering.
- Keychain library choice, provided env-var keys always work.
- The heuristic thresholds for "weak", provided hidden-by-default holds.
- Where assessments are persisted (project file versus separate store).

## Calls made by the author (not yet agreed with the owner)

- Hide weak models instead of badging them (owner asked to remove weak
  ones; hiding in the manager is the interpretation).
- Agent verdicts never count as CONFIRMED and never override tool results.
- `execute_attack` is excluded from the in-Nexus loop.
- Keys never touch `llm_config.json`.
- Phase order 1, 2, 3, 4, with the manager before the loop it feeds.
