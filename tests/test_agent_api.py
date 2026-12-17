"""POST/GET /v1/projects/{id}/agent/*: start, watch, cancel. The model is always a script."""

from __future__ import annotations

import asyncio
import importlib
import time
import zipfile
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from mnexus import mcp_config, mcp_server
from mnexus.agent import api as agent_api
from mnexus.llm.base import ChatResult, ToolCall
from mnexus.llm.config import LlmConfig, TestStamp, save_config

from .assessment_helpers import make_finding
from .test_assessments_api import _inject

MODEL = "gemma4:12b"


def _apk() -> bytes:
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"")
        zf.writestr("classes.dex", b"dex\n035\x00")
    return buf.getvalue()


class Script:
    def __init__(self, items: list[Any]) -> None:
        self.items = list(items)

    async def list_models(self) -> list:
        return []

    async def chat(self, messages, tools, *, model, max_tokens=1024) -> ChatResult:  # noqa: ANN001
        item = self.items.pop(0) if self.items else ChatResult(text="done")
        if callable(item):
            return await item()
        return item


def tc(name: str, **args: Any) -> ToolCall:
    return ToolCall(f"c{time.monotonic_ns()}", name, args)


def turn(*calls: ToolCall, text: str = "") -> ChatResult:
    return ChatResult(text=text, tool_calls=list(calls), input_tokens=10, output_tokens=5)


def arm(ws: Path, **over: Any) -> LlmConfig:
    data: dict[str, Any] = {"provider": "ollama", "model": MODEL, "agent_enabled": True}
    data.update(over)
    if "tested" not in over:
        data["tested"] = None
        probe = LlmConfig(**{k: v for k, v in data.items() if k != "agent_enabled"})
        data["tested"] = TestStamp(provider=probe.provider, model=probe.model, base_url=probe.effective_base_url(),
                                   ok=True, at=datetime.now(UTC))
    cfg = LlmConfig(**data)
    save_config(ws, cfg)
    return cfg


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_path = tmp_path / "nexus.sqlite3"
    ws = tmp_path / "workspace"
    monkeypatch.setenv("MNEXUS_WORKSPACE", str(ws))
    monkeypatch.setenv("MNEXUS_DB_PATH", str(db_path))
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    from mnexus.api import main as api_main

    importlib.reload(api_main)
    with TestClient(api_main.app) as c:
        r = c.post("/v1/apks/upload", files={"file": ("t.apk", BytesIO(_apk()), "application/vnd.android.package-archive")},
                   data={"package": "com.target.app", "version": "1.0"})
        pid = r.json()["project_id"]
        _inject(db_path, pid, make_finding("FND-1"))

        def route(method: str, path: str, *, body: Any = None, form: Any = None, timeout: float = 0) -> tuple[int, Any]:
            resp = c.request(method, path, json=body)
            return resp.status_code, resp.json()

        monkeypatch.setattr(mcp_server, "_api", route)  # the loop's handlers talk to the test app
        arm(ws)
        yield c, pid, ws, monkeypatch


def provider(monkeypatch: pytest.MonkeyPatch, items: list[Any]) -> Script:
    s = Script(items)
    monkeypatch.setattr(agent_api, "make_provider", lambda cfg, **kw: s)
    return s


def wait_finished(c: TestClient, pid: str, run_id: str, limit: float = 6.0) -> dict[str, Any]:
    end = time.monotonic() + limit
    while time.monotonic() < end:
        body = c.get(f"/v1/projects/{pid}/agent/runs/{run_id}").json()
        if body["status"] == "finished":
            return body
        time.sleep(0.05)
    raise AssertionError("run did not finish")


def start(c: TestClient, pid: str):  # noqa: ANN201
    return c.post(f"/v1/projects/{pid}/agent/run")


def test_start_unknown_project_is_404(env) -> None:
    c, *_ = env
    assert start(c, "PRJ-NOPE").status_code == 404
    assert start(c, "bad id!").status_code == 404


@pytest.mark.parametrize("break_it", ["toggle", "stamp", "unconfirmed", "mcp_off", "no_submit"])
def test_start_requires_an_armed_agent(env, break_it: str) -> None:
    c, pid, ws, mp = env
    provider(mp, [])
    if break_it == "toggle":
        arm(ws, agent_enabled=False)
    elif break_it == "stamp":
        arm(ws, tested=None)
    elif break_it == "unconfirmed":
        arm(ws, provider="openai", model="gpt-4.1")
    elif break_it == "mcp_off":
        mcp_config.save_config(ws, mcp_config.McpConfig(enabled=False))
    else:
        mcp_config.save_config(ws, mcp_config.McpConfig(allowed_tools=["get_finding"]))
    r = start(c, pid)
    assert r.status_code == 409, r.text
    assert c.get(f"/v1/projects/{pid}/agent/runs").json()["runs"] == []


def test_run_to_completion_and_assessment_is_recorded(env) -> None:
    c, pid, ws, mp = env
    provider(mp, [
        turn(tc("get_finding", finding_id="FND-1")),
        turn(tc("submit_assessment", finding_id="FND-1", verdict="likely", confidence=0.7,
                evidence="read Foo.encrypt", mitigation="use the Keystore")),
        ChatResult(text="DONE", input_tokens=5, output_tokens=1),
    ])
    before = c.get(f"/v1/projects/{pid}/findings").json()
    r = start(c, pid)
    assert r.status_code == 202, r.text
    meta = r.json()
    assert meta["provider"] == "ollama"
    assert meta["privacy_group"] == "local"
    rec = wait_finished(c, pid, meta["run_id"])
    assert rec["stop_reason"] == "done"
    assert rec["steps"] == 3
    got = c.get(f"/v1/projects/{pid}/assessments").json()
    assert got["count"] == 1
    assert got["assessments"][0]["author"] == f"agent:ollama/{MODEL}"
    assert c.get(f"/v1/projects/{pid}/findings").json() == before
    assert c.get(f"/v1/projects/{pid}/agent/runs").json()["runs"][0]["run_id"] == meta["run_id"]


def test_second_start_while_running_is_409_then_allowed_after_finish(env) -> None:
    c, pid, ws, mp = env

    async def hold() -> ChatResult:
        await asyncio.sleep(0.6)
        return ChatResult(text="DONE")

    provider(mp, [hold])
    first = start(c, pid)
    assert first.status_code == 202
    assert start(c, pid).status_code == 409
    wait_finished(c, pid, first.json()["run_id"])
    provider(mp, [])
    assert start(c, pid).status_code == 202


def test_cancel_stops_a_running_run(env) -> None:
    c, pid, ws, mp = env

    async def hang() -> ChatResult:
        await asyncio.sleep(30)
        return ChatResult(text="never")

    provider(mp, [hang])
    rid = start(c, pid).json()["run_id"]
    t = time.monotonic()
    assert c.post(f"/v1/projects/{pid}/agent/runs/{rid}/cancel").json() == {"cancelling": True}
    rec = wait_finished(c, pid, rid)
    assert rec["stop_reason"] == "cancelled"
    assert time.monotonic() - t < 3
    assert c.post(f"/v1/projects/{pid}/agent/runs/{rid}/cancel").json() == {"cancelling": False}


def test_cancel_unknown_run_is_404(env) -> None:
    c, pid, *_ = env
    assert c.post(f"/v1/projects/{pid}/agent/runs/RUN-0123456789/cancel").status_code == 404


def test_status_never_contains_a_key(env) -> None:
    c, pid, ws, mp = env
    mp.setenv("OPENAI_API_KEY", "sk-live-zzzzzz123456")
    provider(mp, [ChatResult(text="the key is sk-live-zzzzzz123456 and password=hunter2")])
    rid = start(c, pid).json()["run_id"]
    wait_finished(c, pid, rid)
    body = c.get(f"/v1/projects/{pid}/agent/runs/{rid}").text
    on_disk = (ws / "agent_runs" / pid / f"{rid}.json").read_text()
    for blob in (body, on_disk):
        assert "sk-live-zzzzzz123456" not in blob
        assert "hunter2" not in blob


def test_list_survives_corrupt_files_and_reports_interrupted(env) -> None:
    c, pid, ws, mp = env
    provider(mp, [])
    d = ws / "agent_runs" / pid
    d.mkdir(parents=True)
    (d / "RUN-corrupt001.json").write_text("{nope")
    stale = {"run_id": "RUN-stale00001", "project_id": pid, "provider": "ollama", "model": MODEL,
             "status": "running", "started_at": datetime.now(UTC).isoformat()}
    import json as _json
    (d / "RUN-stale00001.json").write_text(_json.dumps(stale))
    runs = c.get(f"/v1/projects/{pid}/agent/runs").json()["runs"]
    assert [r["run_id"] for r in runs] == ["RUN-stale00001"]
    assert runs[0]["stop_reason"] == "interrupted"
    assert start(c, pid).status_code == 202  # a stale file is not an active run


@pytest.mark.parametrize("rid", ["..", "RUN-%00x", "a" * 200, "..%2F..%2Fnexus", "RUN-0123456789"])
def test_run_ids_cannot_escape_or_exist(env, rid: str) -> None:
    c, pid, *_ = env
    assert c.get(f"/v1/projects/{pid}/agent/runs/{rid}").status_code in (404, 422)


def test_policy_change_mid_run_stops_it(env) -> None:
    c, pid, ws, mp = env

    async def disarm_then_call() -> ChatResult:
        arm(ws, agent_enabled=False)
        return turn(tc("get_next_actions"))

    provider(mp, [disarm_then_call, turn(tc("get_next_actions"))])
    rid = start(c, pid).json()["run_id"]
    rec = wait_finished(c, pid, rid)
    assert rec["stop_reason"] == "policy_changed"
    assert rec["steps"] == 1


def test_after_parameter_returns_only_new_events(env) -> None:
    c, pid, ws, mp = env
    provider(mp, [turn(tc("get_next_actions")), ChatResult(text="DONE")])
    rid = start(c, pid).json()["run_id"]
    full = wait_finished(c, pid, rid)
    n = full["event_count"]
    assert n == len(full["events"])
    tail = c.get(f"/v1/projects/{pid}/agent/runs/{rid}?after={n - 1}").json()
    assert len(tail["events"]) == 1
    assert tail["event_count"] == n
    assert c.get(f"/v1/projects/{pid}/agent/runs/{rid}?after=-5").json()["events"] == full["events"]
