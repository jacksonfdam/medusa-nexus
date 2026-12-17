# Phase 1: Ghidra 12.2 and Lazy Headless Decompilation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Support Ghidra 12.2 and let agents decompile one native binary on demand and read its functions and strings through MCP, API and REPL.

**Architecture:** A small install-inspection module reports the real Ghidra and Java versions. A post-script run by `analyzeHeadless` exports one binary's functions, strings and imports to JSON. A pure parser and a per-project cache turn that JSON into `NativeExport` objects. Three MCP tools and three API routes expose it lazily. The regex scanner stays as the fallback and still runs on every scan.

**Tech Stack:** Python 3.12, FastAPI, pydantic, httpx-free (subprocess only), pytest with `asyncio_mode = "auto"`, Ghidra 12.2 headless, JDK 25.

**Spec:** `docs/superpowers/specs/2026-12-17-ghidra-agent-assessment-design.md` (Phase 1, plus "Owner decisions after the builder review": native decompilation is lazy).

## Global Constraints

- Ghidra 12.2 requires JDK 25 or later; the dev machine has OpenJDK 25.0.4. Ghidra is not installed locally, so every automated test runs without it.
- Native decompilation is lazy: scans stay fast, `analyzeHeadless` runs only for a requested binary. A "decompile all" option is not part of this phase.
- The regex scanner stays as the fallback when Ghidra is absent or a run fails; no scan regresses.
- Every new MCP tool is registered in `mcp_config.TOOL_GROUPS` and `TOOL_ROUTES`; the catalogue contract test in `tests/test_mcp_config.py` enforces it.
- Everything user-visible is English. Comments and log lines keep the project's acid tone, never at the cost of accuracy.
- No monolithic files: each new module has one responsibility.
- Rollout is not complete until docs, README and REPL follow the code.
- Microcommits, conventional prefixes, explicit `git add` file sets, no assistant attribution in commit messages.

## Review Focus

- A stripped or packed binary with zero functions: return an empty export with a note, never an error.
- `lib` path traversal (`../../etc/passwd`, absolute paths) on every new route and tool: reject before touching disk.
- The same library name under two ABIs: the cache key is the zip-internal path, so `lib/arm64-v8a/libx.so` and `lib/armeabi-v7a/libx.so` never collide.
- Ghidra hits the timeout partway: the run is killed, the temp project is removed, the caller gets a clear error and no half-written cache entry.
- Two concurrent decompile requests for the same binary: one run happens, the second waits or reuses the result.

---

## File Structure

- Create `mnexus/engines/ghidra_install.py`: Ghidra version and Java major-version detection. No I/O beyond reading one properties file and running `java -version`.
- Create `mnexus/engines/ghidra_export.py`: `NativeExport` dataclasses, `parse_export`, `search_functions`. Pure, no I/O.
- Create `mnexus/engines/ghidra_scripts/export_native.py`: the post-script run inside Ghidra.
- Modify `mnexus/engines/ghidra_engine.py`: real `health_check`, new `decompile_native_lib`. Keep it under control by importing from the two new modules.
- Create `mnexus/intelligence/native_store.py`: per-project cache of exports plus per-key locks.
- Modify `mnexus/api/main.py`: three routes next to `project_native_analyze`.
- Modify `mnexus/mcp_server.py`, `mnexus/mcp_config.py`: three tools.
- Modify `mnexus/cli.py`: `/native` REPL command.
- Modify `scripts/setup.sh`, `README.md`, `docs-site/content/getting-started/{installation,requirements,environment}.mdx`, `docs-site/content/workflows/android-static.mdx`, `docs-site/content/integrations/mcp.mdx`.
- Tests: `tests/test_ghidra_install.py`, `tests/test_ghidra_export.py`, `tests/test_native_store.py`, `tests/test_ghidra_decompile.py`, `tests/test_native_decompile_api.py`, plus additions to `tests/test_mcp_server.py` and `tests/test_mcp_config.py`.

---

### Task 1: Detect the real Ghidra and Java versions

**Files:**
- Create: `mnexus/engines/ghidra_install.py`
- Modify: `mnexus/engines/ghidra_engine.py:84-108` (`health_check`)
- Test: `tests/test_ghidra_install.py`

**Interfaces:**
- Produces: `GHIDRA_MIN_JAVA: int = 25`; `ghidra_version(install: Path) -> str | None`; `async def java_major(java_bin: str = "java") -> int | None`; `parse_java_major(text: str) -> int | None`.

- [ ] **Step 1: Write the failing tests**

```python
def test_ghidra_version_reads_application_properties(tmp_path):
    props = tmp_path / "Ghidra" / "application.properties"
    props.parent.mkdir(parents=True)
    props.write_text("application.name=Ghidra\napplication.version=12.2\n")
    assert ghidra_version(tmp_path) == "12.2"

def test_ghidra_version_missing_file_is_none(tmp_path):
    assert ghidra_version(tmp_path) is None

@pytest.mark.parametrize("text,major", [
    ('openjdk version "25.0.4" 2026-07-21 LTS', 25),
    ('openjdk version "17.0.9" 2023-10-17', 17),
    ('java version "1.8.0_391"', 8),
    ("garbage", None),
])
def test_parse_java_major(text, major):
    assert parse_java_major(text) == major

async def test_health_check_reports_real_version_and_old_java(tmp_path, monkeypatch):
    # fake install with analyzeHeadless + properties; java_major patched to 17
    status = await GhidraEngine(NexusConfig(ghidra_path=install)).health_check()
    assert status.installed is False and status.version == "12.2"
    assert "java" in status.message.lower() and "25" in status.message
```

- [ ] **Step 2: Run to verify failure**

Run: `uv run pytest tests/test_ghidra_install.py -v`
Expected: FAIL with `ModuleNotFoundError: mnexus.engines.ghidra_install`.

- [ ] **Step 3: Implement `ghidra_install.py` and update `health_check`**

`ghidra_version` parses the `application.version=` line. `java_major` runs `java -version` (it prints to stderr) with a 10 s timeout and returns `None` when Java is absent. `health_check` keeps its two existing "missing" messages, then reports `installed=False` with a message that names the required Java 25 when `java_major` is below `GHIDRA_MIN_JAVA`, otherwise `installed=True` with the real version string.

- [ ] **Step 4: Run to verify pass**

Run: `uv run pytest tests/test_ghidra_install.py tests/test_native_analyze.py -v`
Expected: PASS (existing native tests untouched).

- [ ] **Step 5: Commit**

```bash
git add mnexus/engines/ghidra_install.py mnexus/engines/ghidra_engine.py tests/test_ghidra_install.py
git commit -m "feat(ghidra): report real version and require JDK 25 in health check"
```

---

### Task 2: Export schema, parser and search

**Files:**
- Create: `mnexus/engines/ghidra_export.py`
- Test: `tests/test_ghidra_export.py`

**Interfaces:**
- Produces:
  - `@dataclass(frozen=True) NativeFunction(name: str, address: str, decompiled: str, callers: tuple[str, ...], callees: tuple[str, ...])`
  - `@dataclass(frozen=True) NativeString(value: str, address: str, xrefs: tuple[str, ...])`
  - `@dataclass(frozen=True) NativeExport(lib: str, ghidra_version: str, functions: tuple[NativeFunction, ...], strings: tuple[NativeString, ...], imports: tuple[str, ...], note: str = "")`
  - `MAX_FUNCTIONS = 2000`, `MAX_DECOMPILED_CHARS = 20_000`
  - `parse_export(raw: dict) -> NativeExport` (raises `ValueError` on a missing or wrongly typed required key; truncates over-long decompiled text and extra functions, adding a note)
  - `search_functions(export: NativeExport, query: str, limit: int = 50) -> list[NativeFunction]` (case-insensitive match on name or decompiled text)
  - `export_to_dict(export: NativeExport) -> dict` and `export_from_dict(d: dict) -> NativeExport` for the cache.

- [ ] **Step 1: Write the failing tests**

```python
RAW = {"lib": "lib/arm64-v8a/libx.so", "ghidra_version": "12.2",
       "functions": [{"name": "Java_com_a_B_enc", "address": "00101000",
                      "decompiled": "void f(){}", "callers": [], "callees": ["AES_encrypt"]}],
       "strings": [{"value": "https://x.test", "address": "00102000", "xrefs": ["00101010"]}],
       "imports": ["AES_encrypt"]}

def test_parse_export_roundtrip():
    e = parse_export(RAW)
    assert e.functions[0].callees == ("AES_encrypt",)
    assert export_from_dict(export_to_dict(e)) == e

def test_parse_export_rejects_missing_key():
    with pytest.raises(ValueError):
        parse_export({"lib": "x"})

def test_parse_export_caps_function_count_and_text():
    raw = dict(RAW, functions=[dict(RAW["functions"][0], name=f"f{i}") for i in range(MAX_FUNCTIONS + 5)])
    raw["functions"][0]["decompiled"] = "x" * (MAX_DECOMPILED_CHARS + 10)
    e = parse_export(raw)
    assert len(e.functions) == MAX_FUNCTIONS
    assert len(e.functions[0].decompiled) <= MAX_DECOMPILED_CHARS + 40
    assert "truncated" in e.note

def test_empty_functions_is_valid_with_note():
    e = parse_export(dict(RAW, functions=[]))
    assert e.functions == () and e.note

def test_search_functions_matches_name_and_body():
    e = parse_export(RAW)
    assert search_functions(e, "aes_encrypt")[0].name == "Java_com_a_B_enc"
    assert search_functions(e, "nothing-here") == []
```

- [ ] **Step 2: Run to verify failure**

Run: `uv run pytest tests/test_ghidra_export.py -v`
Expected: FAIL with `ModuleNotFoundError`.

- [ ] **Step 3: Implement the module**

Pure standard library. An empty function list sets `note` to a line saying the binary looks stripped or packed.

- [ ] **Step 4: Run to verify pass**

Run: `uv run pytest tests/test_ghidra_export.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add mnexus/engines/ghidra_export.py tests/test_ghidra_export.py
git commit -m "feat(ghidra): add native export schema, parser and search"
```

---

### Task 3: Headless run and the post-script

**Files:**
- Create: `mnexus/engines/ghidra_scripts/export_native.py`
- Modify: `mnexus/engines/ghidra_engine.py` (new method, new exception)
- Test: `tests/test_ghidra_decompile.py`

**Interfaces:**
- Consumes: `parse_export`, `NativeExport` (Task 2); `ghidra_version`, `java_major`, `GHIDRA_MIN_JAVA` (Task 1).
- Produces:
  - `class GhidraRunError(RuntimeError)` in `ghidra_engine.py`.
  - `async def GhidraEngine.decompile_native_lib(self, binary: Path, *, lib_name: str, work_dir: Path, timeout_s: int = 600) -> NativeExport` (raises `GhidraRunError` for: Ghidra not healthy, nonzero exit, timeout, missing or invalid export JSON). On every exit path the temp Ghidra project under `work_dir` is removed.
  - `def build_headless_command(self, binary: Path, project_dir: Path, out_json: Path) -> list[str]`.

- [ ] **Step 1: Write the failing tests**

```python
def test_build_headless_command_shape(tmp_path):
    cmd = engine_with_fake_install(tmp_path).build_headless_command(Path("/b/libx.so"), tmp_path/"p", tmp_path/"o.json")
    assert cmd[0].endswith("support/analyzeHeadless")
    assert "-import" in cmd and "-postScript" in cmd and "-deleteProject" in cmd
    assert str(tmp_path/"o.json") in cmd

async def test_decompile_parses_script_output(tmp_path, monkeypatch):
    # patch GhidraEngine._run_headless to write RAW JSON to out_json and return 0
    export = await engine.decompile_native_lib(binary, lib_name="lib/arm64-v8a/libx.so", work_dir=tmp_path)
    assert export.lib == "lib/arm64-v8a/libx.so" and export.functions

async def test_decompile_timeout_cleans_up_and_raises(tmp_path, monkeypatch):
    # patch _run_headless to sleep past timeout_s=0.05
    with pytest.raises(GhidraRunError, match="timed out"):
        await engine.decompile_native_lib(binary, lib_name="x", work_dir=tmp_path, timeout_s=0.05)
    assert list(tmp_path.iterdir()) == []

async def test_decompile_requires_healthy_ghidra(tmp_path):
    with pytest.raises(GhidraRunError, match="not ready"):
        await GhidraEngine(NexusConfig(ghidra_path=None)).decompile_native_lib(binary, lib_name="x", work_dir=tmp_path)
```

- [ ] **Step 2: Run to verify failure**

Run: `uv run pytest tests/test_ghidra_decompile.py -v`
Expected: FAIL with `AttributeError: decompile_native_lib`.

- [ ] **Step 3: Implement**

`_run_headless(cmd, timeout_s) -> int` wraps `asyncio.create_subprocess_exec` and kills the process on `asyncio.TimeoutError`; tests patch it. The post-script is a PyGhidra script (Ghidra 12 default scripting); it iterates `currentProgram` functions, runs the decompiler per function with a per-function timeout, and writes the JSON shape from Task 2 to the path passed as its first script argument. If PyGhidra proves unavailable in the 12.2 headless install, switch the script to Java and keep the command builder's `-postScript` contract unchanged; record the choice in a comment at the top of the script.

- [ ] **Step 4: Run to verify pass**

Run: `uv run pytest tests/test_ghidra_decompile.py tests/test_native_analyze.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add mnexus/engines/ghidra_engine.py mnexus/engines/ghidra_scripts/export_native.py tests/test_ghidra_decompile.py
git commit -m "feat(ghidra): decompile one native binary via analyzeHeadless"
```

---

### Task 4: Per-project cache and concurrency guard

**Files:**
- Create: `mnexus/intelligence/native_store.py`
- Test: `tests/test_native_store.py`

**Interfaces:**
- Consumes: `NativeExport`, `export_to_dict`, `export_from_dict` (Task 2).
- Produces:
  - `safe_lib_path(lib: str) -> str` (raises `ValueError` for empty, absolute, `..`, backslash or NUL paths; returns the normalised zip-internal path).
  - `cache_path(workspace: Path, project_id: str, lib: str) -> Path` (`<workspace>/<pid>/ghidra/<sha256(lib)[:16]>.json`; calls `safe_lib_path`).
  - `load_export(workspace, project_id, lib) -> NativeExport | None`
  - `save_export(workspace, project_id, lib, export) -> None` (writes to a temp file then renames, so no half-written entry survives).
  - `decompile_state(workspace, project_id, lib) -> Literal["ready", "none"]`
  - `def lock_for(project_id: str, lib: str) -> asyncio.Lock` (one lock per key, process-wide).

- [ ] **Step 1: Write the failing tests**

```python
@pytest.mark.parametrize("bad", ["", "/etc/passwd", "../../x", "lib/../../x", "a\\b", "a\x00b"])
def test_safe_lib_path_rejects(bad):
    with pytest.raises(ValueError):
        safe_lib_path(bad)

def test_abis_do_not_collide(tmp_path):
    a = cache_path(tmp_path, "PRJ-1", "lib/arm64-v8a/libx.so")
    b = cache_path(tmp_path, "PRJ-1", "lib/armeabi-v7a/libx.so")
    assert a != b

def test_save_then_load_roundtrip_and_state(tmp_path):
    assert decompile_state(tmp_path, "PRJ-1", "lib/a/x.so") == "none"
    save_export(tmp_path, "PRJ-1", "lib/a/x.so", EXPORT)
    assert load_export(tmp_path, "PRJ-1", "lib/a/x.so") == EXPORT
    assert decompile_state(tmp_path, "PRJ-1", "lib/a/x.so") == "ready"

def test_corrupt_cache_reads_as_none(tmp_path):
    cache_path(tmp_path, "PRJ-1", "lib/a/x.so").parent.mkdir(parents=True)
    cache_path(tmp_path, "PRJ-1", "lib/a/x.so").write_text("{not json")
    assert load_export(tmp_path, "PRJ-1", "lib/a/x.so") is None

def test_lock_for_same_key_is_same_lock():
    assert lock_for("P", "l") is lock_for("P", "l") and lock_for("P", "l") is not lock_for("P", "m")
```

- [ ] **Step 2: Run to verify failure**

Run: `uv run pytest tests/test_native_store.py -v`
Expected: FAIL with `ModuleNotFoundError`.

- [ ] **Step 3: Implement**

Standard library only. A corrupt or schema-mismatched cache file returns `None` rather than raising.

- [ ] **Step 4: Run to verify pass**

Run: `uv run pytest tests/test_native_store.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add mnexus/intelligence/native_store.py tests/test_native_store.py
git commit -m "feat(ghidra): cache native exports per project with path safety"
```

---

### Task 5: API routes

**Files:**
- Modify: `mnexus/api/main.py` (after `project_native_analyze`, around line 3823)
- Test: `tests/test_native_decompile_api.py`

**Interfaces:**
- Consumes: `safe_lib_path`, `load_export`, `save_export`, `decompile_state`, `lock_for` (Task 4); `GhidraEngine.decompile_native_lib`, `GhidraRunError` (Task 3); `search_functions`, `export_to_dict` (Task 2).
- Produces (all keyed by `lib`, the zip-internal path, as `/native/analyze` is):
  - `POST /v1/projects/{id}/native/decompile?lib=` returns `{"state": "ready", "functions": N, "strings": N, "note": str}`. Takes the lock, reuses a cached export, otherwise extracts the binary from the APK/IPA to a temp file and runs Ghidra. 400 for a bad `lib`, 404 binary not in archive, 503 Ghidra not ready, 504 timeout, 502 other Ghidra failure.
  - `GET /v1/projects/{id}/native/function?lib=&name=` returns `{"state": "ready", "function": {...}}`, or `{"state": "none", "hint": "POST /v1/projects/{id}/native/decompile?lib=..."}` when not decompiled; 404 when ready but the function is absent.
  - `GET /v1/projects/{id}/native/search?lib=&q=&limit=` returns `{"state": ..., "hits": [{"name","address"}...]}`; hits omit decompiled bodies.

- [ ] **Step 1: Write the failing tests**

```python
def test_function_before_decompile_returns_none_state_and_hint(client, project_with_apk):
    r = client.get(f"/v1/projects/{pid}/native/function", params={"lib": LIB, "name": "f"})
    assert r.status_code == 200 and r.json()["state"] == "none" and "decompile" in r.json()["hint"]

def test_decompile_then_function_and_search(client, project_with_apk, fake_ghidra):
    assert client.post(f"/v1/projects/{pid}/native/decompile", params={"lib": LIB}).json()["state"] == "ready"
    f = client.get(f"/v1/projects/{pid}/native/function", params={"lib": LIB, "name": "Java_com_a_B_enc"}).json()
    assert "decompiled" in f["function"]
    hits = client.get(f"/v1/projects/{pid}/native/search", params={"lib": LIB, "q": "aes"}).json()["hits"]
    assert hits and "decompiled" not in hits[0]

def test_traversal_is_400_on_all_three(client, project_with_apk):
    for method, path in [("post", "decompile"), ("get", "function"), ("get", "search")]:
        r = getattr(client, method)(f"/v1/projects/{pid}/native/{path}", params={"lib": "../../x", "name": "f", "q": "f"})
        assert r.status_code == 400

def test_decompile_unknown_binary_is_404(client, project_with_apk, fake_ghidra): ...
def test_decompile_ghidra_missing_is_503(client, project_with_apk): ...
def test_second_decompile_reuses_cache(client, project_with_apk, fake_ghidra):
    # fake_ghidra counts invocations; two POSTs -> one run
```

- [ ] **Step 2: Run to verify failure**

Run: `uv run pytest tests/test_native_decompile_api.py -v`
Expected: FAIL (404 on the new routes).

- [ ] **Step 3: Implement the three routes**

Reuse the extract-to-temp-file approach in `project_native_analyze`; factor the zip read into a small helper in `main.py` rather than copying it. `fake_ghidra` is a fixture that monkeypatches `GhidraEngine.decompile_native_lib` with a counter.

- [ ] **Step 4: Run to verify pass**

Run: `uv run pytest tests/test_native_decompile_api.py tests/test_api_routes.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add mnexus/api/main.py tests/test_native_decompile_api.py
git commit -m "feat(api): add lazy native decompile, function and search routes"
```

---

### Task 6: MCP tools and REPL command

**Files:**
- Modify: `mnexus/mcp_server.py` (TOOLS list and handlers), `mnexus/mcp_config.py` (`TOOL_GROUPS`, `TOOL_ROUTES`), `mnexus/cli.py`
- Test: `tests/test_mcp_server.py`, `tests/test_mcp_config.py`, `tests/test_repl_code_nav.py`

**Interfaces:**
- Consumes: the three routes of Task 5.
- Produces: MCP tools `decompile_native` (group `write`, route `POST /v1/projects/{id}/native/decompile`), `get_native_function` (group `nav`, route `GET /v1/projects/{id}/native/function`), `search_native` (group `nav`, route `GET /v1/projects/{id}/native/search`); each takes `project_id` and `lib`; the last two also take `name` or `query` and an optional `limit`. REPL: `/native decompile <lib>`, `/native fn <lib> <name>`, `/native find <lib> <query>`.

- [ ] **Step 1: Write the failing tests**

```python
def test_new_tools_are_in_catalogue_and_grouped():
    names = {t["name"] for t in TOOLS}
    assert {"decompile_native", "get_native_function", "search_native"} <= names
    assert TOOL_GROUPS["decompile_native"] == "write"
    assert TOOL_GROUPS["get_native_function"] == TOOL_GROUPS["search_native"] == "nav"

def test_get_native_function_forwards_lib_and_name(monkeypatch):
    calls = []
    monkeypatch.setattr(mcp_server, "_api", lambda m, p, **k: (calls.append((m, p)) or (200, {"state": "none"})))
    mcp_server._handle_get_native_function({"project_id": "PRJ-1", "lib": "lib/a/x.so", "name": "f"})
    assert calls[0][0] == "GET" and "/native/function" in calls[0][1] and "name=f" in calls[0][1]

def test_decompile_native_disabled_by_allowlist_is_refused(...):
    # an allowlist without decompile_native makes the dispatcher return the existing "tool disabled" error

def test_repl_native_find_prints_hits(...): ...
```

- [ ] **Step 2: Run to verify failure**

Run: `uv run pytest tests/test_mcp_server.py tests/test_mcp_config.py tests/test_repl_code_nav.py -v`
Expected: FAIL (tools absent; the contract test also fails until both maps are updated).

- [ ] **Step 3: Implement**

Follow the `get_class_source` / `search_classes` handler pattern, URL-quoting every parameter. Tool descriptions state that `get_native_function` returns `state: none` plus the trigger when a binary has not been decompiled.

- [ ] **Step 4: Run to verify pass**

Run: `uv run pytest tests/test_mcp_server.py tests/test_mcp_config.py tests/test_repl_code_nav.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add mnexus/mcp_server.py mnexus/mcp_config.py mnexus/cli.py tests/test_mcp_server.py tests/test_mcp_config.py tests/test_repl_code_nav.py
git commit -m "feat(mcp): expose lazy native decompilation as nav and write tools"
```

---

### Task 7: Setup script, docs and gated integration test

**Files:**
- Modify: `scripts/setup.sh` (header comment near line 18, Ghidra install function near line 215)
- Modify: `README.md:121`, `docs-site/content/getting-started/installation.mdx:117,176`, `requirements.mdx`, `environment.mdx`, `docs-site/content/workflows/android-static.mdx`, `docs-site/content/integrations/mcp.mdx`
- Test: `tests/test_ghidra_integration.py`

**Interfaces:**
- Consumes: `GhidraEngine.decompile_native_lib` (Task 3).

- [ ] **Step 1: Write the gated integration test**

```python
@pytest.mark.skipif(not os.environ.get("MNEXUS_GHIDRA_PATH") or shutil.which("java") is None,
                    reason="needs a Ghidra install and JDK 25")
async def test_real_headless_run_on_system_library():
    export = await engine.decompile_native_lib(Path("/usr/lib/libz.dylib"), lib_name="libz", work_dir=tmp_path, timeout_s=300)
    assert export.ghidra_version.startswith("12.") and export.functions
```

- [ ] **Step 2: Run to verify it skips**

Run: `uv run pytest tests/test_ghidra_integration.py -v`
Expected: SKIPPED when Ghidra is not configured.

- [ ] **Step 3: Update `setup.sh` and docs**

In `setup.sh`: remove the "default 11.1.2" header text and say "default: latest release"; add a `require_java 25` step before the Ghidra download that prints `warn` plus a `hint` with the install command and skips Ghidra when Java is below 25 or missing. Docs: replace 11.1.2 with 12.2 everywhere, document the JDK 25 requirement, the lazy model, the three new tools (mcp.mdx write and nav tables) and the REPL commands.

- [ ] **Step 4: Verify**

Run: `grep -rn "11\.1\.2" README.md docs-site scripts && uv run pytest -q`
Expected: grep prints nothing; the full suite passes (previous baseline: 738 passed, 1 skipped, plus this phase's new tests).

- [ ] **Step 5: Real run, only when Ghidra 12.2 is installed**

Run: `MNEXUS_GHIDRA_PATH=$HOME/.mnexus/tools/ghidra uv run pytest tests/test_ghidra_integration.py -v`
Expected: PASS. This is the only step that proves the post-script works inside Ghidra; report honestly if it could not be run.

- [ ] **Step 6: Commit**

```bash
git add scripts/setup.sh README.md docs-site tests/test_ghidra_integration.py
git commit -m "docs(ghidra): move to 12.2, require JDK 25, document lazy decompilation"
```

---

## Self-review

- **Spec coverage (Phase 1):** setup and JDK check (Task 7), docs and README (Task 7), real `health_check` (Task 1), headless run with export (Tasks 2, 3), lazy per-binary trigger and state (Tasks 4, 5), `get_native_function` / `search_native` across MCP, API, REPL in the `nav` group (Tasks 5, 6), regex fallback kept (no task removes it; Task 3 leaves `execute` untouched), origin tagging of decompiler hits is not implemented in this phase because no decompiler-derived findings are produced yet. That follows from the lazy decision and is the one deliberate gap.
- **Type consistency:** `NativeExport`, `NativeFunction`, `parse_export`, `export_to_dict`, `export_from_dict`, `safe_lib_path`, `cache_path`, `load_export`, `save_export`, `decompile_state`, `lock_for`, `GhidraRunError`, `decompile_native_lib` are named identically wherever used.
- **Open item for the executor:** the post-script language (PyGhidra versus Java) is verified only by Task 7 Step 5, because Ghidra is not installed on the dev machine.
