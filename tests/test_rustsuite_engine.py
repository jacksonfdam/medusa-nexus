"""RustSuiteEngine — MCP JSON-RPC client for BobongKu/rust-suite.

No desktop app in CI. ``httpx.AsyncClient`` is swapped for a fake that answers
the same JSON-RPC envelopes the real server emits (shapes copied from
``desktop/src-tauri/src/mcp.rs``: ``result.content[0].text`` holds the tool's
JSON). Pinned here:

  * health: online / 401 token refusal / non-200 / unreachable hints
  * entry -> Network-tab row normalisation
  * pagination across list_proxy_history pages
  * raw request/response hydration via get_http_message (+ redaction flag)
  * findings pipeline end to end (cleartext HTTP, tagged ``rustsuite``)
  * never raises when the app is closed
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from mnexus.config import NexusConfig
from mnexus.engines.base import AnalysisContext
from mnexus.engines.rustsuite_engine import RustSuiteEngine, _normalise_entry


class _Resp:
    def __init__(self, status: int, body: Any) -> None:
        self.status_code = status
        self._body = body

    def json(self) -> Any:
        return self._body


def _tool_ok(payload: dict[str, Any]) -> _Resp:
    return _Resp(200, {"jsonrpc": "2.0", "id": 2, "result": {"isError": False, "content": [{"type": "text", "text": json.dumps(payload)}]}})


class _FakeClient:
    """Answers initialize / list_proxy_history / get_http_message from canned data."""

    def __init__(self, entries: list[dict[str, Any]], *, init_status: int = 200, messages: dict[int, dict[str, Any]] | None = None) -> None:
        self.entries = entries
        self.init_status = init_status
        self.messages = messages or {}
        self.calls: list[dict[str, Any]] = []
        self.headers_seen: list[dict[str, str]] = []

    async def __aenter__(self) -> "_FakeClient":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        return None

    async def post(self, url: str, headers: dict[str, str] | None = None, json: dict[str, Any] | None = None, **_: Any) -> _Resp:  # noqa: A002
        self.headers_seen.append(headers or {})
        body = json or {}
        self.calls.append(body)
        method = body.get("method")
        if method == "initialize":
            if self.init_status != 200:
                return _Resp(self.init_status, {})
            return _Resp(200, {"jsonrpc": "2.0", "id": 1, "result": {"serverInfo": {"name": "rust-suite", "version": "0.4.0"}}})
        params = body.get("params", {})
        args = params.get("arguments", {})
        if params.get("name") == "list_proxy_history":
            off, lim = args.get("offset", 0), args.get("limit", 50)
            page = self.entries[off:off + lim]
            return _tool_ok({"total": len(self.entries), "maxId": len(self.entries), "offset": off, "limit": lim, "entries": page})
        if params.get("name") == "get_http_message":
            msg = self.messages.get(args["id"])
            if msg is None:
                return _Resp(200, {"jsonrpc": "2.0", "id": 2, "result": {"isError": True, "content": [{"type": "text", "text": "not found"}]}})
            return _tool_ok(msg)
        return _Resp(200, {"jsonrpc": "2.0", "id": 2, "error": {"code": -32601, "message": "nope"}})


def _install(monkeypatch: pytest.MonkeyPatch, client: Any) -> None:
    monkeypatch.setattr("mnexus.engines.rustsuite_engine.httpx.AsyncClient", lambda *a, **kw: client)


def _entry(i: int, **over: Any) -> dict[str, Any]:
    base = {
        "id": i, "method": "get", "host": "api.example.com",
        "url": f"https://api.example.com/v1/items/{i}?x=1", "statusCode": 200,
        "length": 12, "responseTimeMs": 30, "time": "2026-12-21T10:00:00Z", "clientProcess": "okhttp",
    }
    base.update(over)
    return base


# ─── pure ──────────────────────────────────────────────────────────────


def test_normalise_entry_maps_summary_to_row() -> None:
    row = _normalise_entry(_entry(7, statusCode=503))
    assert row["method"] == "GET"
    assert row["host"] == "api.example.com"
    assert row["path"] == "/v1/items/7?x=1"
    assert row["status"] == 503
    assert row["severity"] == "crit"
    assert row["size"] == 12
    assert row["ms"] == 30
    assert row["flow_id"] == 7
    assert row["origin"] == "rustsuite"


def test_normalise_entry_tolerates_pending_request() -> None:
    row = _normalise_entry({"id": 1, "method": "POST", "url": "", "statusCode": 0})
    assert row["status"] is None
    assert row["path"] == "/"
    assert row["size"] == 0


# ─── health ────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_health_online_reports_flow_count_and_device_hint(monkeypatch: pytest.MonkeyPatch) -> None:
    _install(monkeypatch, _FakeClient([_entry(1), _entry(2)]))
    cfg = NexusConfig(rustsuite_proxy_host="192.168.0.8", rustsuite_proxy_port=8080)
    st = await RustSuiteEngine(cfg).health_check()
    assert st.installed is True
    assert st.version == "0.4.0"
    assert "2 flow(s)" in st.message
    assert "192.168.0.8:8080" in st.message


@pytest.mark.asyncio
async def test_health_sends_bearer_token(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeClient([])
    _install(monkeypatch, fake)
    await RustSuiteEngine(NexusConfig(rustsuite_token="s3cr3t-token")).health_check()
    assert all(h.get("Authorization") == "Bearer s3cr3t-token" for h in fake.headers_seen)


@pytest.mark.asyncio
async def test_health_401_points_at_the_token(monkeypatch: pytest.MonkeyPatch) -> None:
    _install(monkeypatch, _FakeClient([], init_status=401))
    st = await RustSuiteEngine(NexusConfig()).health_check()
    assert st.installed is False
    assert "MNEXUS_RUSTSUITE_TOKEN" in st.message


@pytest.mark.asyncio
async def test_health_unreachable_points_at_setup(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Dead:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def post(self, *a, **kw):
            raise httpx.ConnectError("nope")

    _install(monkeypatch, _Dead())
    st = await RustSuiteEngine(NexusConfig()).health_check()
    assert st.installed is False
    assert "scripts/setup.sh --rustsuite" in st.message


# ─── fetch_flows ───────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_fetch_flows_paginates_past_the_server_page_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeClient([_entry(i) for i in range(1, 251)])
    _install(monkeypatch, fake)
    flows = await RustSuiteEngine(NexusConfig()).fetch_flows(limit=1000, with_raw=False)
    assert len(flows) == 250
    list_calls = [c for c in fake.calls if c["params"].get("name") == "list_proxy_history"]
    assert [c["params"]["arguments"]["offset"] for c in list_calls] == [0, 200]


@pytest.mark.asyncio
async def test_fetch_flows_hydrates_raw_and_redaction_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    msgs = {1: {"requestRaw": "GET / HTTP/1.1\r\nCookie: sid=[REDACTED]\r\n\r\n", "responseRaw": "HTTP/1.1 200 OK\r\n\r\nhi", "secretsRedacted": True}}
    _install(monkeypatch, _FakeClient([_entry(1), _entry(2)], messages=msgs))
    flows = await RustSuiteEngine(NexusConfig()).fetch_flows(limit=10)
    by_id = {f["flow_id"]: f for f in flows}
    assert by_id[1]["raw_response"].endswith("hi")
    assert by_id[1]["secrets_redacted"] is True
    # A message the server errors on must not sink the whole pull.
    assert by_id[2]["raw_response"] is None


@pytest.mark.asyncio
async def test_fetch_flows_host_filter_marks_ambient_noise(monkeypatch: pytest.MonkeyPatch) -> None:
    _install(monkeypatch, _FakeClient([_entry(1), _entry(2, host="gstatic.com", url="https://gstatic.com/x")]))
    flows = await RustSuiteEngine(NexusConfig()).fetch_flows(hosts={"api.example.com"}, with_raw=False)
    assert {f["host"]: f["matches_project"] for f in flows} == {"api.example.com": True, "gstatic.com": False}


@pytest.mark.asyncio
async def test_fetch_flows_returns_empty_when_app_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Dead:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def post(self, *a, **kw):
            raise httpx.ConnectError("nope")

    _install(monkeypatch, _Dead())
    assert await RustSuiteEngine(NexusConfig()).fetch_flows() == []


# ─── execute ───────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_execute_emits_rustsuite_tagged_findings(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    http_entry = _entry(1, host="api.example.com", url="http://api.example.com/login")
    _install(monkeypatch, _FakeClient([http_entry]))
    ctx = AnalysisContext(
        apk_path=tmp_path / "a.apk", workspace=tmp_path, package_name="com.example",
        extras={"surface_hosts": {"api.example.com"}},
    )
    findings = await RustSuiteEngine(NexusConfig()).execute(ctx)
    assert findings
    assert {f.source_engine for f in findings} == {"rustsuite"}
    assert any("Cleartext HTTP" in f.title for f in findings)


@pytest.mark.asyncio
async def test_execute_is_empty_and_quiet_when_app_closed(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    class _Dead:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def post(self, *a, **kw):
            raise httpx.ConnectError("nope")

    _install(monkeypatch, _Dead())
    ctx = AnalysisContext(apk_path=tmp_path / "a.apk", workspace=tmp_path)
    assert await RustSuiteEngine(NexusConfig()).execute(ctx) == []
