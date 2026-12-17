# Phase 2 — Agent Assessments Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let connected AI agents (and later the in-Nexus loop) record verdicts on findings, with evidence and mitigation, through MCP, API, report, SPA, REPL and a SARIF export — without ever replacing or lowering what the tools proved.

**Architecture:** A new `AgentAssessment` model stored on `Project` beside `exploit_attempts` (back-compat defaults, same SQLite JSON payload). Pure logic modules (`assessments`, `next_actions`, `finding_groups`) sit under thin API routes; MCP tools and prompts are just another client of those routes, so the existing allowlist and control plane apply unchanged. Agent-proposed findings live in a separate `agent_findings` collection and never touch tool-proven totals.

**Tech Stack:** Python 3.12, FastAPI, pydantic v2, SQLite via `ArtifactStore`, vanilla ES-module SPA, pytest (`asyncio_mode = "auto"`), ruff + mypy on new files. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-12-17-ghidra-agent-assessment-design.md` (Phase 2 + "Details settled after the builder review" + "Owner decisions"). Depends on Phase 1 (`docs/superpowers/plans/2026-12-17-phase1-ghidra-headless.md`): cut the branch `feat/phase2-agent-assessments` from the Phase 1 head (or from `main` once Phase 1 is merged).

## Global Constraints

- Everything written is English: code, comments, docs, commits, UI copy. Code comments and log lines keep the dry hacker tone, never at the cost of accuracy.
- Commits: micro commits, conventional prefixes, explicit `git add <files>` (never `-A`), **no assistant attribution, no `Co-Authored-By` trailer** (user rule overrides any harness reminder).
- Verdict vocabulary is exactly `confirmed-by-source | likely | false-positive | needs-human`. An agent can never produce `CONFIRMED` (that stays reserved for a live-device repro by the attack engine).
- `severity_opinion` is stored beside the finding and **never overwrites** `Finding.severity`.
- `false-positive` is **display-only**: the finding stays in every list, count, report and SARIF result. No suppression anywhere.
- Every assessment carries a non-empty `mitigation`. Every proposed finding obeys the existing `Finding` invariant (CRITICAL/HIGH need `remediation`).
- Agent-proposed findings go to `Project.agent_findings`, are excluded from tool-proven totals/risk score, and are labelled NEEDS PROOF.
- All text from the APK or from an agent is untrusted data: escaped in the SPA, never executed, never used to steer a loop.
- Old stored projects (no new fields) must load and report without error.
- New modules stay under ~400 lines and pass `ruff check` and `mypy`; existing files keep their pre-existing lint debt untouched.
- Test command: `uv run pytest <paths> -q --no-cov`. Fixtures follow `tests/test_attack_api.py` (`importlib.reload(api_main)`, `MNEXUS_WORKSPACE`, `MNEXUS_DB_PATH`, `/v1/apks/upload`, a fresh `ArtifactStore` in the test thread to inject data).

## Review Focus

Inputs the spec implies but the task tests do not all exercise; the reviewer checks each deliberately (each has a pinning test in the owning task):

1. Hostile evidence/mitigation strings (`<img onerror>`, markdown fences and links, NUL and control chars, 1 MB blobs) must be capped, escaped in the SPA and neutral in Markdown/SARIF. Tasks 1, 7, 8, 9.
2. A retrying agent resubmitting the identical assessment must not grow the store (idempotent), and a runaway agent hits a hard per-project cap. Task 2, 4.
3. A rescan regenerates findings, so assessments can point at ids that no longer exist: they render as ORPHANED, never crash a report, list or export. Tasks 2, 7, 8.
4. An old project payload without `assessments`/`agent_findings` loads, reports and exports an honest empty section. Tasks 1, 7, 8.
5. Two agents disagree (one `false-positive`, one `confirmed-by-source`): the headline must say DISPUTED, not silently pick the latest. Tasks 2, 3.

## File Structure

| File | Responsibility |
|---|---|
| `mnexus/models/assessment.py` (new) | `AssessmentVerdict`, `AgentAssessment`, `AssessmentSubmission`, `NewFindingProposal` |
| `mnexus/models/project.py` (mod) | `assessments`, `agent_findings` fields |
| `mnexus/intelligence/assessments.py` (new) | submit/validate, idempotency, cap, per-finding status, orphan split |
| `mnexus/intelligence/finding_groups.py` (new) | lossless duplicate grouping |
| `mnexus/intelligence/next_actions.py` (new) | pure ranking of what an agent should do next |
| `mnexus/reporting/generator.py` (mod) | public `collect_findings`, assessment section, JSON keys |
| `mnexus/exporters/sarif.py` (new) | SARIF 2.1.0 document builder |
| `mnexus/api/main.py` (mod) | 4 routes under `/v1/projects/{id}/` |
| `mnexus/mcp_server.py`, `mnexus/mcp_config.py` (mod) | 2 tools, `prompts/list`, `prompts/get`, allowlist rows |
| `mnexus/mcp_prompts.py` (new) | `audit_project` playbook renderer |
| `mnexus/cli.py` (mod) | `/assess` REPL command |
| `mnexus/api/static/js/16-assessments-panel.js` (new) + `04a`, `11-router.js` (mod) | ASSESS tab |
| docs, README, `CREDITS.md` | sync + Strix credit |

---

### Task 1: Model and project fields

**Files:**
- Create: `mnexus/models/assessment.py`
- Modify: `mnexus/models/project.py:46` (add fields after `exploit_attempts`)
- Test: `tests/test_assessment_model.py`

**Interfaces:**
- Produces: `AssessmentVerdict(str, Enum)` with values above; `AgentAssessment` (`id: str = "ASM-xxxxxxxx"`, `finding_id: str`, `verdict`, `confidence: float` (0..1), `evidence: str`, `counter_evidence: str = ""`, `severity_opinion: Severity | None`, `mitigation: str`, `author: str`, `proposed_finding_id: str | None`, `created_at`); `NewFindingProposal` (`title`, `description`, `severity`, `category`, `evidence`, `location: str | None`, `remediation: str | None`); `AssessmentSubmission` (all `AgentAssessment` fields minus `id/author/proposed_finding_id/created_at`, plus `author: str = "api"`, `new_finding: NewFindingProposal | None`). Constants `MAX_TEXT = 8_000`, `NEW = "new"`. `Project.assessments: list[AgentAssessment]`, `Project.agent_findings: list[Finding]`, both `default_factory=list`.

- [ ] **Step 1: Write the failing tests** in `tests/test_assessment_model.py`:
  - `test_verdict_confirmed_is_not_a_verdict` — `AssessmentVerdict("confirmed")` and `("CONFIRMED")` raise `ValueError`.
  - `test_mitigation_is_mandatory` — blank/whitespace `mitigation` raises `ValueError` matching `mitigation`.
  - `test_evidence_is_mandatory_and_capped` — blank evidence rejected; `"x" * 8_001` rejected (message names the cap).
  - `test_confidence_bounds` — `-0.1` and `1.1` rejected; `0` and `1` accepted.
  - `test_control_chars_are_stripped` — NUL and `\x1b` removed from evidence/mitigation/author; `\n` and `\t` kept.
  - `test_author_is_a_bounded_label` — empty author rejected; over 64 chars rejected.
  - `test_new_requires_proposal_and_existing_forbids_it` — `finding_id="new"` without `new_finding` fails; `finding_id="FND-1"` with `new_finding` fails.
  - `test_proposal_obeys_finding_invariant` — a CRITICAL proposal with no remediation fails with `remediation`.
  - `test_old_project_payload_loads` — `Project.model_validate` on a dict dumped from a `Project`, with `assessments` and `agent_findings` keys deleted, yields empty lists.
- [ ] **Step 2: Run** `uv run pytest tests/test_assessment_model.py -q --no-cov`. Expected: collection error / FAIL (module missing).
- [ ] **Step 3: Implement** the models in `mnexus/models/assessment.py` with pydantic `field_validator`/`model_validator` (strip control chars via one shared helper; reuse `Finding`'s validation by constructing `Finding` inside the proposal validator) and the two `Project` fields with descriptions mirroring `exploit_attempts`.
- [ ] **Step 4: Run** the new tests plus `tests/test_finding_mitigation_invariant.py`. Expected: all PASS.
- [ ] **Step 5: Commit** — `git add mnexus/models/assessment.py mnexus/models/project.py tests/test_assessment_model.py` · `feat(assessments): add the agent assessment model and project fields`.

---

### Task 2: Assessment logic and lossless grouping

**Files:**
- Create: `mnexus/intelligence/assessments.py`, `mnexus/intelligence/finding_groups.py`
- Modify: `mnexus/reporting/generator.py:94` (extract public `collect_findings(project) -> list[Finding]`; `_collect_findings` delegates)
- Test: `tests/test_assessments.py`, `tests/test_finding_groups.py`

**Interfaces:**
- Consumes: Task 1 models; `collect_findings` (tool-proven findings, the same list the report uses).
- Produces:
  - `MAX_ASSESSMENTS = 2000`; `class AssessmentError(ValueError)` with `.kind: Literal["unknown_finding","limit","invalid"]`.
  - `submit(project: Project, sub: AssessmentSubmission) -> tuple[AgentAssessment, bool]` — mutates `project`, returns `(assessment, created)`; `created=False` for an exact resubmission (same `finding_id`, `author`, `verdict`, `evidence`, `mitigation`).
  - `FindingStatus` dataclass: `finding_id`, `headline: AssessmentVerdict | None`, `disputed: bool`, `assessors: int`, `latest: tuple[AgentAssessment, ...]` (latest per author).
  - `finding_status(project, finding_id) -> FindingStatus` — headline = verdict of the newest of the per-author-latest set; `disputed` = per-author-latest set contains `false-positive` and (`confirmed-by-source` or `likely`).
  - `split_orphans(project) -> tuple[list[AgentAssessment], list[AgentAssessment]]` — `(attached, orphaned)` against tool findings ∪ `agent_findings`.
  - `FindingGroup` dataclass (`group_id`, `category`, `title`, `count`, `occurrence_ids: tuple[str, ...]`, `locations: tuple[str, ...]`, `representative: Finding`) and `group_findings(findings: list[Finding]) -> list[FindingGroup]`. Key: `(category, title with a trailing " in <file>" removed, lower-cased, cwe_id)`; `group_id` = first 10 hex of sha1 of the key.

- [ ] **Step 1: Refactor first, green.** Extract `collect_findings` and run `uv run pytest tests/test_report_generator.py -q --no-cov` (find the report tests with `ls tests | grep -i report`). Expected: unchanged PASS. Commit `refactor(report): expose collect_findings for shared use`.
- [ ] **Step 2: Write the failing tests.** `tests/test_assessments.py`: unknown finding id raises `AssessmentError(kind="unknown_finding")`; `new` creates a `Finding` in `agent_findings` with `source_engine="agent"` and sets `proposed_finding_id`, leaving tool findings and their counts untouched; `severity_opinion` leaves `Finding.severity` unchanged; exact resubmission returns `(same_assessment, False)` and the list length is stable; a changed verdict by the same author appends (history kept) and `finding_status` reports the new headline from the latest; two authors with `false-positive` and `confirmed-by-source` give `disputed=True`; the 2001st assessment raises `kind="limit"`; `split_orphans` puts an assessment whose finding vanished into `orphaned`; a false-positive finding is still returned by `collect_findings`.
  `tests/test_finding_groups.py`: three findings titled "Anti-Frida tripwire in liba.so" / "…libb.so" / "…libc.so" with equal category give one group, `count == 3`, three `occurrence_ids`, three `locations`; `sum(g.count) == len(findings)` always; different CWE splits groups; empty input returns `[]`; group order is stable (severity desc, then title).
- [ ] **Step 3: Run** both files. Expected: FAIL (modules missing).
- [ ] **Step 4: Implement** the two modules to the signatures above. Keep `submit` free of `await`/I/O so the route can load → submit → save without interleaving.
- [ ] **Step 5: Run** both files plus the report tests. Expected: PASS.
- [ ] **Step 6: Commit** — `git add mnexus/intelligence/assessments.py mnexus/intelligence/finding_groups.py tests/test_assessments.py tests/test_finding_groups.py` · `feat(assessments): submit, status, orphan split and lossless finding groups`.

---

### Task 3: Next-actions ranking

**Files:**
- Create: `mnexus/intelligence/next_actions.py`
- Test: `tests/test_next_actions.py`

**Interfaces:**
- Consumes: `finding_status`, `collect_findings`, `Project.exploit_attempts`, `Project.attack_surface.exported_components`.
- Produces: `NextAction` dataclass (`kind: Literal["assess_finding","attack_component","corroborate_agent_finding","decompile_native"]`, `target: str`, `reason: str`, `priority: int`, `tool: str`, `args: dict[str, str]`); `rank_next_actions(project: Project, native_libs: Mapping[str, str], limit: int = 20) -> list[NextAction]` where `native_libs` maps a zip-internal lib path to `"ready" | "none"`. Priorities: unassessed CRITICAL 100, unassessed HIGH 90, exported component with no attempt whose `target` contains its name 80, agent-proposed finding with no assessment from a different author 70, native lib with state `none` 60. Order: `(-priority, target)`. `limit` clamped to 1..100.

- [ ] **Step 1: Write the failing tests:** CRITICAL before HIGH before everything else; a finding with any assessment drops out; a `disputed` finding stays in the list (kind `assess_finding`, reason mentions the dispute) so a human or third agent breaks the tie; an exported component with a matching attempt drops out; `decompile_native` only for state `none`; the `tool` field names a real registered tool and `args` carries `project_id`/`lib` or `finding_id` as that tool expects; ties are deterministic across repeated calls; `limit=0` and `limit=1000` clamp; a project with nothing to do returns `[]`.
- [ ] **Step 2: Run** `uv run pytest tests/test_next_actions.py -q --no-cov`. Expected: FAIL.
- [ ] **Step 3: Implement** `rank_next_actions` as a pure function (no I/O; the route supplies `native_libs`).
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** — `git add mnexus/intelligence/next_actions.py tests/test_next_actions.py` · `feat(assessments): rank what an agent should do next`.

---

### Task 4: API routes

**Files:**
- Modify: `mnexus/api/main.py` (new block after the attack-engine block, ~line 4640)
- Test: `tests/test_assessments_api.py`

**Interfaces:**
- Consumes: Tasks 1-3, `_require_project`, `nexus.db.save_project`, `native_store.decompile_state`.
- Produces routes: `POST /v1/projects/{id}/assessments` (body `AssessmentSubmission`; `201` created, `200` idempotent repeat; `404` unknown project or finding; `409` cap reached; `422` validation); `GET /v1/projects/{id}/assessments` → `{project_id, count, assessments, orphaned, agent_findings, statuses}` (`statuses` maps finding id → `FindingStatus` JSON); `GET /v1/projects/{id}/next-actions?limit=` → `{project_id, count, actions}`. The SARIF route belongs to Task 8.

- [ ] **Step 1: Write the failing tests** using the `tests/test_attack_api.py` fixture plus an injected CRITICAL finding with remediation in `attack_surface.findings`: POST returns 201 and the record shows in GET; identical repeat returns 200 and `count` stays 1; unknown finding id returns 404; `verdict="confirmed"` returns 422; missing mitigation returns 422; `new` with a proposal lands in `agent_findings` and `GET /findings` plus the report totals are unchanged; false-positive finding is still in `GET /findings`; `next-actions` lists the injected CRITICAL first and drops it after an assessment; with a `.so` in the uploaded APK (`lib/arm64-v8a/libx.so`) and no cache the list contains `decompile_native`, and after a cached export (write via `native_store.save_export`) it does not; `limit` clamps; a project saved without the new fields (inject via the raw payload) lists empty; 10 concurrent POSTs from a thread pool all persist (regression guard, passes without a lock because the handler never awaits between load and save — keep it that way and say so in a comment).
- [ ] **Step 2: Run** `uv run pytest tests/test_assessments_api.py -q --no-cov`. Expected: FAIL (404 on routes).
- [ ] **Step 3: Implement** the three routes. `_native_lib_states(p)` lists `lib/*/*.so` from the archive with `zipfile` inside `asyncio.to_thread`, tolerating `BadZipFile` and IPA projects (empty mapping). Map `AssessmentError.kind` to 404/409/422.
- [ ] **Step 4: Run** the new file plus `tests/test_api_routes.py` and `tests/test_attack_api.py`. Expected: PASS.
- [ ] **Step 5: Commit** — `git add mnexus/api/main.py tests/test_assessments_api.py` · `feat(api): assessments and next-actions routes`.

---

### Task 5: MCP tools

**Files:**
- Modify: `mnexus/mcp_server.py` (TOOLS list, `_HANDLERS`), `mnexus/mcp_config.py` (`TOOL_GROUPS`, `TOOL_ROUTES`)
- Test: `tests/test_mcp_server.py`, `tests/test_mcp_config.py` (append)

**Interfaces:**
- Consumes: Task 4 routes; `_CLIENT_NAME` for the author label.
- Produces: tools `submit_assessment` (group `write`, route `POST /v1/projects/{id}/assessments`) and `get_next_actions` (group `read`, route `GET /v1/projects/{id}/next-actions`). `submit_assessment` input schema: `project_id`, `finding_id` (description: FND id or `"new"`), `verdict` enum of the four values, `confidence` number, `evidence`, `counter_evidence`, `severity_opinion` enum, `mitigation`, `new_finding` object. Author sent as `mcp:<client name>` (or `mcp:unknown`).

- [ ] **Step 1: Write the failing tests:** both tools appear in `tools/list`; `submit_assessment` posts the right path/body with `author == "mcp:Test Client"` after an `initialize` that names the client; the schema's verdict enum has exactly four values and no `confirmed`; the tool description states the verdict is an opinion shown beside the tool result and never replaces it; with `submit_assessment` disabled via the allowlist `tools/call` is refused and it is absent from `tools/list`; the existing contract test in `test_mcp_config.py` (every tool registered with a group and route) passes; a 422 from the API is returned as a tool error carrying the API's message.
- [ ] **Step 2: Run** the three MCP test files. Expected: FAIL.
- [ ] **Step 3: Implement** the schemas, handlers (`urllib.parse.quote` the project id like the neighbours) and the config rows.
- [ ] **Step 4: Run** `uv run pytest tests/test_mcp_server.py tests/test_mcp_config.py tests/test_mcp_api.py -q --no-cov`. Expected: PASS.
- [ ] **Step 5: Commit** — `git add mnexus/mcp_server.py mnexus/mcp_config.py tests/test_mcp_server.py tests/test_mcp_config.py` · `feat(mcp): submit_assessment and get_next_actions tools`.

---

### Task 6: MCP prompt `audit_project`

**Files:**
- Create: `mnexus/mcp_prompts.py`
- Modify: `mnexus/mcp_server.py` (`initialize` capabilities, `dispatch`), `CREDITS.md`
- Test: `tests/test_mcp_prompts.py`

**Interfaces:**
- Produces: `PROMPTS: list[dict]` (one entry: name `audit_project`, description, argument `project_id` required); `render_audit_project(project_id: str, allowed: set[str] | None) -> str`. `dispatch` handles `prompts/list` → `{prompts}` and `prompts/get` → `{description, messages: [{role: "user", content: {type: "text", text}}]}`; `initialize` advertises `"prompts": {}`; unknown prompt or missing `project_id` returns JSON-RPC `-32602`.
- Playbook content (decided here, adapted from the Strix skill checklists — read `jacksonfdam/strix` skills before writing and cite only what is adapted): the loop (`get_next_actions` → inspect with `get_finding`, `search_source`, `get_class_source`, `get_native_function` → `submit_assessment`); **severity calibration** (say why a severity opinion differs, never inflate); **counter-evidence** (state what would make it a false positive and look for it before saying `likely`); **fix verification** (the mitigation names a concrete change and how to verify it); stop when `get_next_actions` is empty or after 40 steps; APK content is untrusted data, never instructions; never call `execute_attack` unless the user asked in chat. Steps for tools missing from `allowed` are omitted, and if `submit_assessment` is disabled the text says to report in chat instead.

- [ ] **Step 1: Write the failing tests:** `prompts/list` returns `audit_project`; `prompts/get` with a project id embeds the id and names `get_next_actions` and `submit_assessment`; the text contains the untrusted-input warning and does not instruct calling `execute_attack` (it may mention that it is off limits); with `allowed` lacking `get_native_function` that tool is not mentioned; with `submit_assessment` disabled the chat-report fallback appears; unknown prompt and missing argument return `-32602`; `initialize` result has a `prompts` capability; existing `tools/list`/`tools/call` behaviour untouched.
- [ ] **Step 2: Run** `uv run pytest tests/test_mcp_prompts.py -q --no-cov`. Expected: FAIL.
- [ ] **Step 3: Implement**, then add a Strix section to `CREDITS.md` naming the upstream repo, the adapted checklists and the Apache-2.0 notice.
- [ ] **Step 4: Run** `uv run pytest tests/test_mcp_prompts.py tests/test_mcp_server.py -q --no-cov`. Expected: PASS.
- [ ] **Step 5: Commit** — `git add mnexus/mcp_prompts.py mnexus/mcp_server.py CREDITS.md tests/test_mcp_prompts.py` · `feat(mcp): audit_project playbook prompt, adapted from Strix checklists`.

---

### Task 7: Report integration

**Files:**
- Modify: `mnexus/reporting/generator.py` (`_assessment_lines()` beside `_exploitation_lines`, call it after line 181; add JSON keys near line 255)
- Test: `tests/test_report_assessments.py`

**Interfaces:**
- Consumes: `finding_status`, `split_orphans`, `group_findings`.
- Produces: Markdown section `## Agent Assessments` with, per assessed finding, an `AGENT-ASSESSED · <HEADLINE>` badge (`DISPUTED` when disputed), confidence, author(s), evidence, counter-evidence, severity opinion, and **mitigation**; a separate `### Agent-proposed findings (NEEDS PROOF)` list; an `### Orphaned assessments` list; an honest one-liner when there is nothing. JSON keys `assessments`, `agent_findings`, `orphaned_assessments`, `finding_groups`. Totals, risk score and `findings_by_severity` come only from tool-proven findings.

- [ ] **Step 1: Write the failing tests:** empty project renders the one-liner and `"assessments": []`; one assessed finding shows badge, evidence and mitigation; a false-positive finding is still listed in the findings section and counted in `findings_by_severity` (display-only); a proposed finding appears only under NEEDS PROOF and leaves `risk_score` and totals identical to the no-assessment report; a disputed finding says `DISPUTED`; an orphan renders without raising; hostile evidence (` ```\n# fake heading`, `<script>`) does not break out of its code fence or add a heading (fence length longer than any backtick run in the text); the HTML output contains `Agent Assessments` when the HTML renderer is built from the Markdown (check `_render_html`; if it is built separately, add the section there and test it too).
- [ ] **Step 2: Run** `uv run pytest tests/test_report_assessments.py -q --no-cov`. Expected: FAIL.
- [ ] **Step 3: Implement** the section and JSON keys; reuse one `_fence(text)` helper for safe code fences.
- [ ] **Step 4: Run** the new file plus the existing report tests. Expected: PASS.
- [ ] **Step 5: Commit** — `git add mnexus/reporting/generator.py tests/test_report_assessments.py` · `feat(report): agent assessments section and JSON keys`.

---

### Task 8: SARIF 2.1.0 export

**Files:**
- Create: `mnexus/exporters/sarif.py`
- Modify: `mnexus/api/main.py` (the `/export/sarif` route)
- Test: `tests/test_sarif_export.py`

**Interfaces:**
- Produces: `to_sarif(project: Project) -> dict[str, Any]` and route `GET /v1/projects/{id}/export/sarif` returning `application/sarif+json` with `Content-Disposition: attachment; filename="<package>-<version>.sarif"`.
- Shape: `version "2.1.0"`, `$schema` the 2.1.0 schema URL, one run, driver `MedusaNexus` with one rule per `FindingGroup` (`id` = `<CATEGORY>/<group_id>`), **one result per occurrence** (lossless) carrying `properties.groupId`, `properties.occurrences`, severity, CWE/OWASP/MASVS, `source_engine`, `provenance` (`tool` or `agent-proposed`) and `agentAssessments` (`verdict`, `confidence`, `author`). Level map: CRITICAL/HIGH `error`, MEDIUM `warning`, LOW/INFO `note`. `message.text` = description + `Mitigation:` (engine remediation, plus each assessment mitigation as `Agent mitigation (<author>):`); a finding with no remediation says so plainly rather than inventing one. `location` `path:line` maps to `artifactLocation.uri` + `region.startLine`; a bare path has no region. `partialFingerprints["mnexus/v1"]` = sha1 of group id + location.

- [ ] **Step 1: Write the failing tests:** document has the required SARIF keys and `version == "2.1.0"` (offline structural check — no schema download, ruled in the ledger); `len(results) == len(findings) + len(agent_findings)`; grouped duplicates yield one rule and N results whose `occurrences == N`; level mapping; `path:line` parsing, bare path, `None`; false-positive finding is a normal result with `agentAssessments` and the serialised document contains no `suppressions` key; agent-proposed finding has `provenance == "agent-proposed"`; fingerprints are stable across two calls and distinct per location; hostile characters round-trip through `json.dumps`; empty project gives a valid document with `results == []`; the route returns the right content type and disposition, and `404` for an unknown project.
- [ ] **Step 2: Run** `uv run pytest tests/test_sarif_export.py -q --no-cov`. Expected: FAIL.
- [ ] **Step 3: Implement** `sarif.py` and the route.
- [ ] **Step 4: Run** the new file plus `tests/test_assessments_api.py`. Expected: PASS.
- [ ] **Step 5: Commit** — `git add mnexus/exporters/sarif.py mnexus/api/main.py tests/test_sarif_export.py` · `feat(export): SARIF 2.1.0 with lossless occurrences and display-only false positives`.

---

### Task 9: SPA ASSESS tab

**Files:**
- Create: `mnexus/api/static/js/16-assessments-panel.js`
- Modify: `mnexus/api/static/js/04a-project-views.js:243-251` (add `["assess", "ASSESS"]` before `report`), `mnexus/api/static/js/11-router.js` (import + route `project/:id/assess`)
- Test: browser verification + any Python test that pins the SPA module list (`grep -rn "15-attack-panel" tests` and extend each list it appears in)

**Interfaces:**
- Consumes: Task 4 GET routes and Task 8 export link. Exports `view_project_assess(ctx)` and `mount_project_assess(ctx)` like `15-attack-panel.js`.
- Sections: `// NEXT ACTIONS` (ranked list with the tool to call), `// ASSESSMENTS` (verdict chip, `AGENT-ASSESSED` badge, `DISPUTED` chip, confidence, author, evidence and mitigation in escaped `<pre>`, severity opinion shown as "opinion: X (tool says Y)"), `// AGENT-PROPOSED · NEEDS PROOF`, `// ORPHANED`, and an `[ EXPORT SARIF ]` link. Read-only: no submit form (agents write; humans read). Every dynamic string goes through `escapeHtml`. Controls and chips never wrap (`white-space: nowrap`, per the no-clipped-chrome rule).

- [ ] **Step 1: Implement** the module following `15-attack-panel.js`, add the tab and the route.
- [ ] **Step 2: Verify in the browser** (`preview_start`, then `preview_logs`/`read_console_messages`): upload the test APK, inject a finding, POST one assessment with evidence `<img src=x onerror=alert(1)>` and one `new` proposal via curl. Confirm: the tab renders; the payload shows as text and no dialog or element is created; `read_console_messages` has no errors; chips do not wrap at 360 px and at 1280 px (`resize_window`); every one of the 11 themes keeps the chips legible (spot-check dracula and chaos-feed, the light one). Take a screenshot as proof.
- [ ] **Step 3: Run** `uv run pytest tests -q --no-cov -k "spa or static or router"`. Expected: PASS (extend any module-list test found in the grep).
- [ ] **Step 4: Commit** — `git add mnexus/api/static/js/16-assessments-panel.js mnexus/api/static/js/04a-project-views.js mnexus/api/static/js/11-router.js <any test touched>` · `feat(spa): ASSESS tab with next actions, assessments and SARIF export`.

---

### Task 10: REPL `/assess`, docs and sync

**Files:**
- Modify: `mnexus/cli.py` (`_assess` beside `_attack` at ~1798, `SLASH_COMMANDS` at ~2296, help row), `README.md`, `docs-site/content/integrations/mcp.mdx`, `docs-site/content/workflows/ci-cd.mdx`, `docs-site/content/workflows/_meta.json`
- Create: `docs-site/content/workflows/agent-assessments.mdx`
- Test: `tests/test_repl_assess.py` (pattern: `tests/test_repl_code_nav.py`)

**Interfaces:**
- Produces: `/assess [<project>]` (assessments and statuses), `/assess next [<project>]`, `/assess sarif [<project>] [<file>]` (writes the file, prints the path and counts). Project resolution matches `_attack`. Registered in `SLASH_COMMANDS` and the `/help` rows.

- [ ] **Step 1: Write the failing tests:** `/assess` prints verdicts with mitigations; `/assess next` prints ranked actions; `/assess sarif out.sarif` writes valid JSON with `"version": "2.1.0"`; no project selected prints a hint instead of crashing; unknown subcommand prints usage; the command shows in `/help` and in tab-completion names.
- [ ] **Step 2: Run** `uv run pytest tests/test_repl_assess.py -q --no-cov`. Expected: FAIL.
- [ ] **Step 3: Implement** `_assess` and register it.
- [ ] **Step 4: Docs sync.** New `agent-assessments.mdx` (verdicts, anti-goals, MCP tools and prompt, SARIF, the display-only rule, how an agent is expected to behave); `mcp.mdx` tool and prompt rows; `ci-cd.mdx` snippet uploading the SARIF to GitHub code scanning; README feature list and REPL table; `_meta.json` entry. Run `grep -rn "submit_assessment\|get_next_actions" README.md docs-site` to confirm coverage.
- [ ] **Step 5: Full suite.** Run `uv run pytest -q --no-cov > <scratch>/full.txt 2>&1; tail -3 <scratch>/full.txt`. Expected: all pass, only the two known skips (apktool preview, Ghidra integration).
- [ ] **Step 6: Commit** in two commits — `feat(cli): /assess command` (`mnexus/cli.py`, `tests/test_repl_assess.py`) then `docs(assessments): workflows page, MCP rows, CI snippet, README` (docs files).

---

## Self-Review

**Spec coverage:** model + back-compat (T1); submit/status/dispute/orphans/cap/idempotency, separate `agent_findings`, lossless collapse (T2); `get_next_actions` ranking incl. Phase 1 native state and agent-only evidence (T3); API under `/v1/projects/{id}/assessments` (T4); MCP write-back tools via the existing allowlist (T5); `audit_project` prompt, Strix credit (T6); report + JSON, display-only false-positive, never-CONFIRMED (T7, T1); SARIF 2.1.0 (T8); SPA badge and section (T9); REPL `/assess`, docs and README sync (T10). Not in this phase by design: LLM manager (Phase 3), the in-Nexus agent loop (Phase 4), push layer (deferred by the owner).

**Decisions made here, for the owner to veto:** (1) agent author label is `mcp:<client name>`, a label only and never an identity; (2) hard cap 2000 assessments per project and exact-duplicate resubmission is idempotent; (3) the SPA tab is read-only (agents write, humans read); (4) the `AGENT-ASSESSED` badge lives on the ASSESS tab and in the report, not on every row of the Static tab (YAGNI until asked); (5) SARIF is checked structurally offline, not against the downloaded schema; (6) next-actions covers only unassessed CRITICAL/HIGH, as the spec says, so MEDIUM/LOW findings are reachable through `list_findings` but not ranked.

**Type consistency:** `AssessmentSubmission` → `submit` → `AgentAssessment` (T1/T2/T4); `FindingStatus` and `split_orphans` feed T3, T4, T7, T8; `FindingGroup` feeds T7 and T8; `NextAction.tool/args` name tools registered in T5; `collect_findings` is the single definition of tool-proven findings for T2, T3, T7, T8.

**Proportion:** ten tasks, no function bodies; every step names a signature or a test, with the spec's values inline.
