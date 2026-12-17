"""TEST MODEL — can this model actually call a tool? One real round trip, never raises."""

from __future__ import annotations

import asyncio
import secrets
import time
from dataclasses import dataclass

from mnexus.llm.base import LlmProvider, ProviderError
from mnexus.llm.keys import redact

PROBE_TIMEOUT_S = 30.0
PROBE_TOOL = "echo_probe"
_TOOLS = [{"type": "function", "function": {
    "name": PROBE_TOOL, "description": "Echo a token back. Call this tool exactly once.",
    "parameters": {"type": "object", "properties": {"token": {"type": "string"}}, "required": ["token"]}}}]


@dataclass
class ProbeResult:
    ok: bool
    provider: str
    model: str
    latency_ms: int
    detail: str


async def run_probe(provider: LlmProvider, model: str, *, provider_id: str) -> ProbeResult:
    token = secrets.token_hex(6)
    started = time.monotonic()

    def done(ok: bool, detail: str) -> ProbeResult:
        return ProbeResult(ok, provider_id, model, int((time.monotonic() - started) * 1000), detail[:200])

    messages = [{"role": "user", "content": f"Call the {PROBE_TOOL} tool with token {token}. Do not answer in text."}]
    try:
        res = await asyncio.wait_for(provider.chat(messages, _TOOLS, model=model, max_tokens=256), PROBE_TIMEOUT_S)
    except TimeoutError:
        return done(False, f"timed out after {PROBE_TIMEOUT_S:g}s")
    except ProviderError as e:
        return done(False, redact(str(e)))
    except Exception as e:  # noqa: BLE001 - a probe reports, it never raises
        return done(False, f"unexpected {type(e).__name__}")
    for call in res.tool_calls:
        if call.name == PROBE_TOOL and call.arguments.get("token") == token:
            return done(True, "tool call round trip ok")
    return done(False, "model did not call the tool with the expected token")
