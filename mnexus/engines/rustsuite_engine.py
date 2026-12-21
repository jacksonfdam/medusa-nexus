"""Rust Suite engine — reads captured flows from BobongKu/rust-suite over MCP.

Rust Suite is a native (Rust + Tauri) intercepting proxy workbench: the Burp
muscle memory, none of the JVM. It has no REST API. What it ships instead is a
loopback **MCP server** (Streamable HTTP, ``POST /mcp``, Bearer auth) whose
read-only tools expose the open project's history. We speak plain JSON-RPC to it:

* ``tools/call list_proxy_history`` — summaries (id / method / host / url / status …).
* ``tools/call get_http_message``   — raw request + response for one id.

Every call here is a *read*. Nexus never pushes, edits or replays anything in
Rust Suite; the engine would still work with its "Read-only safety mode" on
(which is how we tell people to run it).

Heads up: Rust Suite redacts secrets (Authorization, Cookie, API keys) in what it
hands to MCP clients by default. Great for LLM hygiene, mildly annoying for
traffic findings that want to judge cookie flags or token shapes. Flows carry
``secrets_redacted`` so the analyser and the UI can tell "no secret" from
"secret you weren't allowed to see". Turn redaction off in Rust Suite → AI →
Advanced if you want full-fidelity findings on a target you own.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any
from urllib.parse import urlsplit

import httpx

from mnexus.engines.base import AnalysisContext, BaseEngine, EngineStatus
from mnexus.engines.moxy_engine import _severity_for
from mnexus.models.finding import Finding

_PROTOCOL = "2025-03-26"
_LIST_PAGE_MAX = 200          # server-side cap on list_proxy_history.limit
_RAW_FETCH_CONCURRENCY = 8    # parallel get_http_message calls; the server is a desktop app, be polite
_RAW_BODY_CAP = 65536         # bytes per message; enough for headers + a JSON body


class RustSuiteEngine(BaseEngine):
    @property
    def name(self) -> str:
        return "rustsuite"

    @property
    def capabilities(self) -> list[str]:
        return ["proxy", "capture"]

    # ─── plumbing ────────────────────────────────────────────────────────

    def _endpoint(self) -> str:
        base = self.config.rustsuite_url.rstrip("/")
        return f"{base}/mcp?profile=core"

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.config.rustsuite_token:
            headers["Authorization"] = f"Bearer {self.config.rustsuite_token}"
        return headers

    async def _rpc(self, client: httpx.AsyncClient, method: str, params: dict[str, Any], rid: int = 1) -> httpx.Response:
        payload = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}
        return await client.post(self._endpoint(), headers=self._headers(), json=payload)

    async def _call_tool(self, client: httpx.AsyncClient, tool: str, arguments: dict[str, Any]) -> dict[str, Any] | None:
        """Run one MCP tool and return its decoded JSON payload, or None on any failure."""
        try:
            r = await self._rpc(client, "tools/call", {"name": tool, "arguments": arguments}, rid=2)
            if r.status_code != 200:
                return None
            result = (r.json() or {}).get("result") or {}
            if result.get("isError"):
                return None
            text = ((result.get("content") or [{}])[0]).get("text")
            decoded = json.loads(text) if isinstance(text, str) else None
            return decoded if isinstance(decoded, dict) else None
        except (httpx.HTTPError, ValueError, TypeError, IndexError):
            return None

    # ─── BaseEngine ──────────────────────────────────────────────────────

    async def health_check(self) -> EngineStatus:
        base = self.config.rustsuite_url.rstrip("/")
        proxy_hint = f"{self.config.rustsuite_proxy_host}:{self.config.rustsuite_proxy_port}"
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                r = await self._rpc(
                    client, "initialize",
                    {"protocolVersion": _PROTOCOL, "clientInfo": {"name": "medusanexus", "version": "1"}},
                )
                if r.status_code in (401, 403):
                    return EngineStatus(
                        name=self.name, installed=False, version=None, path=base,
                        message="Rust Suite refused the token — copy it from AI → MCP & Skills into MNEXUS_RUSTSUITE_TOKEN",
                    )
                if r.status_code != 200:
                    return EngineStatus(
                        name=self.name, installed=False, version=None, path=base,
                        message=f"Rust Suite answered {r.status_code} on /mcp — is that its MCP port?",
                    )
                info = ((r.json() or {}).get("result") or {}).get("serverInfo") or {}
                version = str(info.get("version")) if info.get("version") else None
                listing = await self._call_tool(client, "list_proxy_history", {"limit": 1})
                captured = f"{listing.get('total', 0)} flow(s) captured" if listing is not None else "history unreadable"
                return EngineStatus(
                    name=self.name, installed=True, version=version, path=base,
                    message=f"online · {captured} · device → {proxy_hint}",
                )
        except (httpx.HTTPError, ValueError) as exc:
            return EngineStatus(
                name=self.name, installed=False, version=None, path=base,
                message=f"Rust Suite unreachable: {exc.__class__.__name__} — run scripts/setup.sh --rustsuite",
            )

    async def execute(self, context: AnalysisContext) -> list[Finding]:
        """Promote captured Rust Suite traffic into structured Findings.

        Same contract as the Moxy engine: ``[]`` (never an exception) when the
        app is closed, the MCP server is off or the project is empty, because
        traffic-derived findings enhance an ingest, they never gate it.
        """
        from mnexus.intelligence.traffic_findings import findings_for_flows

        flows = await self.fetch_flows(limit=1000)
        if not flows:
            return []
        # AnalysisContext is slotted, so ``surface_hosts`` can only ride in ``extras``
        # (the other proxy engines' getattr never fires; this one actually listens).
        surface_hosts = set((context.extras or {}).get("surface_hosts") or set())
        return findings_for_flows(flows, surface_hosts=surface_hosts, source_engine="rustsuite")

    # ─── public helpers used by the API / UI ─────────────────────────────

    async def fetch_flows(
        self,
        *,
        limit: int = 1000,
        hosts: set[str] | None = None,
        with_raw: bool = True,
    ) -> list[dict[str, Any]]:
        """Pull captured flows from the open Rust Suite project, newest first,
        normalised to the shape the Burp/Moxy ``dynamic_events`` channel uses.

        ``with_raw`` additionally fetches the raw request/response of each row
        (one ``get_http_message`` call each, bounded concurrency) — the traffic
        analyser needs those. Empty list on any error; never raises.
        """
        summaries: list[dict[str, Any]] = []
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                offset = 0
                while len(summaries) < limit:
                    page = await self._call_tool(
                        client, "list_proxy_history",
                        {"limit": min(_LIST_PAGE_MAX, limit - len(summaries)), "offset": offset},
                    )
                    entries = (page or {}).get("entries") or []
                    if not entries:
                        break
                    summaries.extend(e for e in entries if isinstance(e, dict))
                    offset += len(entries)
                    if offset >= int((page or {}).get("total", 0)):
                        break

                rows = [_normalise_entry(e) for e in summaries]
                if with_raw and rows:
                    sem = asyncio.Semaphore(_RAW_FETCH_CONCURRENCY)

                    async def _hydrate(row: dict[str, Any]) -> None:
                        async with sem:
                            msg = await self._call_tool(
                                client, "get_http_message",
                                {"id": row["flow_id"], "max_body_bytes": _RAW_BODY_CAP},
                            )
                        if msg:
                            row["raw_request"] = msg.get("requestRaw")
                            row["raw_response"] = msg.get("responseRaw")
                            row["secrets_redacted"] = bool(msg.get("secretsRedacted"))

                    await asyncio.gather(*(_hydrate(r) for r in rows))
        except httpx.HTTPError:
            return []

        for row in rows:
            row["matches_project"] = not (hosts and row["host"] and row["host"] not in hosts)
        return rows


def _normalise_entry(entry: dict[str, Any]) -> dict[str, Any]:
    """Flatten a ``list_proxy_history`` entry into the Network-tab row shape."""
    url = str(entry.get("url") or "")
    host = str(entry.get("host") or "")
    path = "/"
    if url:
        parts = urlsplit(url)
        host = host or parts.netloc
        path = parts.path or "/"
        if parts.query:
            path = f"{path}?{parts.query}"

    status = entry.get("statusCode")
    return {
        "method": str(entry.get("method") or "GET").upper(),
        "host": host,
        "path": path,
        "url": url,
        "status": status if isinstance(status, int) and status > 0 else None,
        "size": entry.get("length") if isinstance(entry.get("length"), int) else 0,
        "ms": entry.get("responseTimeMs"),
        "ts": entry.get("time"),
        "flow_id": entry.get("id"),
        "origin": "rustsuite",
        "severity": _severity_for(status),
        "client_process": entry.get("clientProcess"),
        "raw_request": None,
        "raw_response": None,
        "secrets_redacted": None,
    }
