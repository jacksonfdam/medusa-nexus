"""/v1/projects/{id}/agent/* — start, watch and cancel in-Nexus agent runs. Mounted by ``mnexus.api.main``."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import JSONResponse

from mnexus import mcp_config
from mnexus.agent.guard import scrub
from mnexus.agent.prices import price_for
from mnexus.agent.runner import run_agent
from mnexus.agent.store import RunRecord, RunStore
from mnexus.llm.base import ProviderError
from mnexus.llm.config import LlmConfig, load_config
from mnexus.llm.factory import make_provider
from mnexus.mcp_prompts import valid_project_id

log = logging.getLogger("mnexus.agent")
router = APIRouter(prefix="/v1/projects/{project_id}/agent", tags=["agent"])
PROVIDER_TIMEOUT_S = 120.0


class _Live:
    def __init__(self, project_id: str, task: asyncio.Task[Any], cancel: asyncio.Event) -> None:
        self.project_id, self.task, self.cancel = project_id, task, cancel


def _live(request: Request) -> dict[str, _Live]:
    reg: dict[str, _Live] = getattr(request.app.state, "agent_runs", None) or {}
    request.app.state.agent_runs = reg
    for rid in [r for r, v in reg.items() if v.task.done()]:
        del reg[rid]
    return reg


def _workspace(request: Request) -> Path:
    return Path(request.app.state.nexus.config.workspace)


def _api_base(request: Request) -> str:
    """Where the loop's tool handlers call back: this server's own socket, never a request header."""
    server = request.scope.get("server")
    if isinstance(server, tuple) and len(server) == 2 and isinstance(server[1], int) and server[1] > 0:
        return f"http://127.0.0.1:{server[1]}"
    from mnexus import mcp_server

    return mcp_server._api_base()


def _require_project(request: Request, project_id: str) -> None:
    if not valid_project_id(project_id) or not request.app.state.nexus.db.load_project(project_id):
        raise HTTPException(404, f"no project with id {project_id}")


def _policy(workspace: Path, started: LlmConfig) -> Any:
    def check() -> str | None:
        cur = load_config(workspace)
        if not cur.agent_enabled:
            return "the agent switch was turned off"
        if not cur.stamp_ok():
            return "the TEST MODEL result no longer matches this endpoint"
        if not cur.is_confirmed():
            return "the provider is no longer confirmed"
        if (cur.provider, cur.model, cur.effective_base_url()) != (
                started.provider, started.model, started.effective_base_url()):
            return "provider, model or endpoint changed"
        if not mcp_config.load_config(workspace).enabled:
            return "MCP is disabled"
        return None

    return check


def _refuse(why: str, status: int = 409) -> JSONResponse:
    return JSONResponse({"detail": why}, status_code=status)


@router.post("/run", status_code=202)
async def start_run(project_id: str, request: Request) -> Any:
    _require_project(request, project_id)
    ws = _workspace(request)
    reg = _live(request)
    if any(v.project_id == project_id for v in reg.values()):
        return _refuse("a run is already active for this project")
    cfg = load_config(ws)
    if not cfg.agent_enabled or not cfg.stamp_ok():
        return _refuse("arm the agent in #/llm first (TEST MODEL must pass)")
    if not cfg.is_confirmed():
        return _refuse(f"{cfg.privacy_text()} Confirm it in #/llm first.")
    mcp = mcp_config.load_config(ws)
    if not mcp.enabled:
        return _refuse("MCP is disabled: the agent has no tools")
    if not mcp.is_allowed("submit_assessment"):
        return _refuse("submit_assessment is disabled by MCP policy: a run that cannot record is pointless")
    try:
        prov = make_provider(cfg, timeout=PROVIDER_TIMEOUT_S)
    except ProviderError as e:
        return _refuse(scrub(str(e))[:300], 409)
    store = RunStore(ws)
    from datetime import UTC, datetime

    rec = RunRecord(run_id=store.new_id(), project_id=project_id, provider=cfg.provider, model=cfg.model,
                    started_at=datetime.now(UTC))
    store.save(rec)
    cancel = asyncio.Event()
    task = asyncio.create_task(run_agent(
        project_id=project_id, workspace=ws, api_base=_api_base(request), provider=prov, cfg=cfg, store=store,
        rec=rec, cancel=cancel, policy_check=_policy(ws, cfg)))
    reg[rec.run_id] = _Live(project_id, task, cancel)
    priced = price_for(cfg.provider, cfg.model) is not None
    return {"run_id": rec.run_id, "provider": cfg.provider, "model": cfg.model, "privacy_group": cfg.privacy_group(),
            "cost_note": "" if priced else "no price known for this model: only the token cap applies"}


@router.get("/runs")
async def list_runs(project_id: str, request: Request) -> dict[str, Any]:
    _require_project(request, project_id)
    live = {r for r, v in _live(request).items() if v.project_id == project_id}
    runs = RunStore(_workspace(request)).list(project_id, live=live)
    return {"runs": [r.model_dump(mode="json") for r in runs]}


@router.get("/runs/{run_id}")
async def get_run(project_id: str, run_id: str, request: Request, after: int = Query(default=0)) -> dict[str, Any]:
    _require_project(request, project_id)
    live = {r for r, v in _live(request).items() if v.project_id == project_id}
    rec = RunStore(_workspace(request)).load(project_id, run_id, live=live)
    if rec is None:
        raise HTTPException(404, f"no run {run_id}")
    data = rec.model_dump(mode="json")
    data["event_count"] = len(rec.events)
    data["events"] = rec.events[max(0, after):]
    return data


@router.post("/runs/{run_id}/cancel")
async def cancel_run(project_id: str, run_id: str, request: Request) -> dict[str, Any]:
    _require_project(request, project_id)
    entry = _live(request).get(run_id)
    if entry is not None and entry.project_id == project_id:
        entry.cancel.set()
        return {"cancelling": True}
    if RunStore(_workspace(request)).load(project_id, run_id) is None:
        raise HTTPException(404, f"no run {run_id}")
    return {"cancelling": False}
