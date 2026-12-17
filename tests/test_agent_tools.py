"""LoopTools: the only side channel the in-Nexus agent has."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any

import pytest

from mnexus import mcp_config, mcp_server
from mnexus.agent.tools import LOOP_TOOLS, LoopTools

NEVER = {"execute_attack", "scan_apk", "run_pipeline", "analyze_native_lib", "firebase_probe"}


def tools(tmp_path: Path, pid: str = "PRJ-1") -> LoopTools:
    return LoopTools(pid, tmp_path, "http://127.0.0.1:1", "agent:ollama/gemma4:12b")


def schema_names(t: LoopTools) -> set[str]:
    return {s["function"]["name"] for s in t.schemas()}


def test_catalogue_is_the_loop_set_intersected_with_the_allowlist(tmp_path: Path) -> None:
    assert schema_names(tools(tmp_path)) == set(LOOP_TOOLS)
    mcp_config.save_config(tmp_path, mcp_config.McpConfig(allowed_tools=["get_finding", "execute_attack"]))
    assert schema_names(tools(tmp_path)) == {"get_finding"}
    mcp_config.save_config(tmp_path, mcp_config.McpConfig(enabled=False))
    assert schema_names(tools(tmp_path)) == set()


def test_never_offers_execute_attack_or_scan(tmp_path: Path) -> None:
    mcp_config.save_config(tmp_path, mcp_config.McpConfig(allowed_tools=sorted(NEVER)))
    assert schema_names(tools(tmp_path)) == set()
    assert not NEVER & set(LOOP_TOOLS)


def test_schemas_hide_project_id(tmp_path: Path) -> None:
    for s in tools(tmp_path).schemas():
        params = s["function"]["parameters"]
        assert "project_id" not in params.get("properties", {})
        assert "project_id" not in params.get("required", [])


class Spy:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.thread: str | None = None

    def __call__(self, args: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(dict(args))
        self.thread = threading.current_thread().name
        return {"status": 200, "ok": True}


@pytest.fixture
def spy(monkeypatch: pytest.MonkeyPatch) -> Spy:
    s = Spy()
    monkeypatch.setitem(mcp_server._HANDLERS, "get_finding", s)
    return s


async def test_project_id_is_pinned(tmp_path: Path, spy: Spy) -> None:
    t = tools(tmp_path)
    bad = await t.call("get_finding", {"project_id": "PRJ-OTHER", "finding_id": "F1"}, timeout_s=5)
    assert not bad.ok
    assert bad.refused
    assert "PRJ-1" in bad.refused
    assert spy.calls == []
    good = await t.call("get_finding", {"finding_id": "F1"}, timeout_s=5)
    assert good.ok
    assert spy.calls == [{"finding_id": "F1", "project_id": "PRJ-1"}]


async def test_unknown_and_disallowed_tools_never_reach_a_handler(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    called = []
    monkeypatch.setitem(mcp_server._HANDLERS, "execute_attack", lambda a: called.append(a) or {"status": 200})
    t = tools(tmp_path)
    for name in ("execute_attack", "scan_apk", "does_not_exist", ""):
        out = await t.call(name, {}, timeout_s=5)
        assert out.refused
    mcp_config.save_config(tmp_path, mcp_config.McpConfig(allowed_tools=["get_finding"]))
    assert (await t.call("search_source", {"q": "x"}, timeout_s=5)).refused
    assert called == []


@pytest.mark.parametrize("args", [{"finding_id": 5}, {"finding_id": "F", "evil": 1}, {}, {"finding_id": "x" * 33_000}, "str"])
async def test_invalid_args_are_refused(tmp_path: Path, spy: Spy, args: object) -> None:
    out = await tools(tmp_path).call("get_finding", args, timeout_s=5)
    assert out.refused
    assert spy.calls == []


async def test_author_is_stamped_and_not_overridable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    posted: list[dict] = []
    monkeypatch.setattr(mcp_server, "_api", lambda m, p, **kw: (posted.append(kw.get("body")) or (201, {"ok": 1})))
    args = {"finding_id": "F1", "verdict": "likely", "confidence": 0.5, "evidence": "e", "mitigation": "m"}
    out = await tools(tmp_path).call("submit_assessment", args, timeout_s=5)
    assert out.ok
    assert posted[0]["author"] == "agent:ollama/gemma4:12b"
    out2 = await tools(tmp_path).call("submit_assessment", {**args, "author": "mcp:claude"}, timeout_s=5)
    assert out2.refused  # unknown argument, never forwarded
    assert len(posted) == 1


async def test_api_base_override_is_scoped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []
    monkeypatch.setitem(mcp_server._HANDLERS, "get_finding", lambda a: seen.append(mcp_server._api_base()) or {"status": 200})
    before = mcp_server._api_base()
    await tools(tmp_path).call("get_finding", {"finding_id": "F"}, timeout_s=5)
    assert seen == ["http://127.0.0.1:1"]
    assert mcp_server._api_base() == before


async def test_errors_and_http_failures_become_readable_outcomes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(mcp_server._HANDLERS, "get_finding", lambda a: {"status": 404, "finding": {"detail": "no such finding"}})
    out = await tools(tmp_path).call("get_finding", {"finding_id": "F"}, timeout_s=5)
    assert not out.ok
    assert out.refused is None
    assert "no such finding" in out.text

    def boom(a: dict) -> dict:
        raise RuntimeError("kaboom Bearer sk-secretvalue")

    monkeypatch.setitem(mcp_server._HANDLERS, "get_finding", boom)
    out2 = await tools(tmp_path).call("get_finding", {"finding_id": "F"}, timeout_s=5)
    assert not out2.ok
    assert "sk-secretvalue" not in out2.text


async def test_result_is_capped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(mcp_server._HANDLERS, "get_finding", lambda a: {"status": 200, "blob": "x" * 5_000_000})
    out = await tools(tmp_path).call("get_finding", {"finding_id": "F"}, timeout_s=5)
    assert len(out.text) < 24_100
    assert "truncated" in out.text


async def test_slow_handler_times_out(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(mcp_server._HANDLERS, "get_finding", lambda a: time.sleep(1.0) or {"status": 200})
    out = await tools(tmp_path).call("get_finding", {"finding_id": "F"}, timeout_s=0.05)
    assert not out.ok
    assert "timed out" in out.text


async def test_runs_off_the_event_loop(tmp_path: Path, spy: Spy) -> None:
    await tools(tmp_path).call("get_finding", {"finding_id": "F"}, timeout_s=5)
    assert spy.thread != threading.main_thread().name
    assert spy.thread is not None
    assert spy.thread.startswith("asyncio_")


async def test_get_finding_of_another_project_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(mcp_server._HANDLERS, "get_finding", lambda a: {
        "status": 200, "finding": {"project_id": "PRJ-OTHER", "id": "FND-1", "title": "secret of another app"}})
    out = await tools(tmp_path).call("get_finding", {"finding_id": "FND-1"}, timeout_s=5)
    assert not out.ok
    assert "another app" not in out.text
    monkeypatch.setitem(mcp_server._HANDLERS, "get_finding", lambda a: {
        "status": 200, "finding": {"project_id": "PRJ-1", "id": "FND-1", "title": "mine"}})
    assert (await tools(tmp_path).call("get_finding", {"finding_id": "FND-1"}, timeout_s=5)).ok


async def test_native_timeout_is_clamped_and_force_is_not_offered(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[dict] = []
    monkeypatch.setitem(mcp_server._HANDLERS, "decompile_native", lambda a: seen.append(dict(a)) or {"status": 200})
    t = tools(tmp_path)
    await t.call("decompile_native", {"lib": "lib/x.so", "timeout_s": 3600}, timeout_s=100)
    assert seen[0]["timeout_s"] <= 100
    await t.call("decompile_native", {"lib": "lib/x.so"}, timeout_s=100)
    assert seen[1]["timeout_s"] <= 100
    out = await t.call("decompile_project", {"force": True}, timeout_s=100)
    assert out.refused


async def test_closed_tools_do_not_start_new_handlers(tmp_path: Path, spy: Spy) -> None:
    t = tools(tmp_path)
    t.close()
    out = await t.call("get_finding", {"finding_id": "F"}, timeout_s=5)
    assert out.refused
    assert spy.calls == []
