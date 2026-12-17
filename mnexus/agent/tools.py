"""The only side channel the in-Nexus agent has: a fixed read/nav/plan tool set on the shared MCP handlers.

Same handlers and same allowlist (`mcp_config`) an external agent goes through, plus three
extra locks: the tool must be in LOOP_TOOLS, the project is pinned, the author is stamped.
`execute_attack` and every other tool that touches a device or the network is simply absent.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mnexus import mcp_config, mcp_server
from mnexus.agent.guard import cap_result, scrub, validate_args

LOOP_TOOLS: frozenset[str] = frozenset({
    "get_project", "list_findings", "get_finding", "get_attack_plan", "get_next_actions", "get_manifest",
    "get_class_source", "search_classes", "search_source", "decompile_project", "decompile_native",
    "get_native_function", "search_native", "plan_attack", "submit_assessment",
})
MAX_DECOMPILE_S = 900.0


@dataclass(frozen=True)
class ToolOutcome:
    ok: bool
    text: str
    refused: str | None = None


def _refuse(why: str) -> ToolOutcome:
    return ToolOutcome(False, f"refused: {why}", refused=why)


class LoopTools:
    def __init__(self, project_id: str, workspace: Path, api_base: str, author: str) -> None:
        self.project_id = project_id
        self.workspace = workspace
        self.api_base = api_base
        self.author = author[:64]
        self._closed = False

    def close(self) -> None:
        """The run is over: handlers still queued must not start (a cancelled run cannot write later)."""
        self._closed = True

    def allowed_names(self) -> set[str]:
        """Loop set ∩ live allowlist, re-read from disk every time: policy edits bite mid-run."""
        cfg = mcp_config.load_config(self.workspace)
        return {t for t in LOOP_TOOLS if cfg.is_allowed(t)}

    def _spec(self, name: str) -> dict[str, Any] | None:
        return next((t for t in mcp_server.TOOLS if t["name"] == name), None)

    def schemas(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for name in sorted(self.allowed_names()):
            spec = self._spec(name)
            if spec is None:
                continue
            params = json.loads(json.dumps(spec.get("inputSchema") or {"type": "object", "properties": {}}))
            params.get("properties", {}).pop("project_id", None)
            params.get("properties", {}).pop("force", None)  # cache-busting re-runs are not the model's call
            if "required" in params:
                params["required"] = [r for r in params["required"] if r != "project_id"]
            out.append({"type": "function", "function": {
                "name": name, "description": spec.get("description", ""), "parameters": params}})
        return out

    async def call(self, name: str, args: object, *, timeout_s: float) -> ToolOutcome:
        try:
            return await self._call(name, args, timeout_s)
        except Exception as exc:  # noqa: BLE001 - the loop must survive any tool failure
            return ToolOutcome(False, scrub(f"tool failed: {type(exc).__name__}: {exc}")[:500])

    async def _call(self, name: str, args: object, timeout_s: float) -> ToolOutcome:
        if self._closed:
            return _refuse("this run is over")
        if name not in LOOP_TOOLS:
            return _refuse(f"tool '{name}' is not available to the in-Nexus agent")
        if name not in self.allowed_names():
            return _refuse(f"tool '{name}' is disabled by MCP policy")
        spec, handler = self._spec(name), mcp_server._HANDLERS.get(name)
        if spec is None or handler is None:
            return _refuse(f"tool '{name}' is not available")
        if not isinstance(args, dict):
            return _refuse("arguments must be a JSON object")
        call_args = dict(args)
        if "project_id" in call_args:
            if call_args["project_id"] != self.project_id:
                return _refuse(f"this run is pinned to project {self.project_id}; other projects are off limits")
            call_args.pop("project_id")
        schema = json.loads(json.dumps(spec.get("inputSchema") or {}))
        schema.get("properties", {}).pop("project_id", None)
        schema.get("properties", {}).pop("force", None)
        schema["required"] = [r for r in schema.get("required", []) if r != "project_id"]
        bad = validate_args(schema, call_args)
        if bad:
            return _refuse(bad)
        call_args["project_id"] = self.project_id
        limit = min(timeout_s, MAX_DECOMPILE_S)
        if name == "decompile_native":  # the model must not outlive the run's budget with a long server-side job
            asked = call_args.get("timeout_s")
            call_args["timeout_s"] = max(30, min(int(asked) if isinstance(asked, int) else int(limit), int(limit)))

        def run() -> Any:
            if self._closed:
                return {"status": 0, "error": "run is over"}
            t1 = mcp_server._API_BASE_OVERRIDE.set(self.api_base)
            t2 = mcp_server._AUTHOR_OVERRIDE.set(self.author)
            try:
                return handler(call_args)
            finally:
                mcp_server._AUTHOR_OVERRIDE.reset(t2)
                mcp_server._API_BASE_OVERRIDE.reset(t1)

        try:
            result = await asyncio.wait_for(asyncio.to_thread(run), limit)
        except TimeoutError:
            return ToolOutcome(False, f"tool '{name}' timed out after {limit:.0f}s")
        if name == "get_finding" and isinstance(result, dict):
            # The API resolves finding ids across every project; this run is pinned to one.
            found = result.get("finding")
            if isinstance(found, dict) and found.get("project_id") not in (None, self.project_id):
                return _refuse(f"that finding belongs to another project; this run is pinned to {self.project_id}")
        text = cap_result(json.dumps(result, ensure_ascii=False, default=str))
        status = result.get("status") if isinstance(result, dict) else None
        ok = not (isinstance(status, int) and not 200 <= status < 300)
        return ToolOutcome(ok, text)
