"""One careful HTTP helper: no redirects, bounded bodies, redacted errors, JSON or 502."""

from __future__ import annotations

from typing import Any

import httpx

from mnexus.llm.base import ProviderError
from mnexus.llm.keys import redact

MAX_BODY = 2 * 1024 * 1024
MAX_ERROR = 300


async def request_json(client: httpx.AsyncClient, method: str, url: str, *, secret: str | None,
                       json_body: Any = None, headers: dict[str, str] | None = None) -> dict[str, Any]:
    try:
        async with client.stream(method, url, json=json_body, headers=headers) as resp:
            buf = bytearray()
            async for chunk in resp.aiter_bytes():
                buf.extend(chunk)
                if len(buf) > MAX_BODY:
                    raise ProviderError("response too large", 502)
            status = resp.status_code
    except ProviderError:
        raise
    except httpx.TimeoutException as e:
        raise ProviderError(redact(f"timed out: {type(e).__name__}", secret)) from None
    except httpx.HTTPError as e:
        raise ProviderError(redact(f"cannot reach provider: {type(e).__name__}", secret)) from None
    text = bytes(buf).decode("utf-8", "replace")
    if status >= 400 or 300 <= status < 400:
        raise ProviderError(redact(f"HTTP {status}: {text}", secret)[:MAX_ERROR], status)
    try:
        data = httpx.Response(200, content=bytes(buf)).json()
    except ValueError:
        raise ProviderError("provider did not answer with JSON", 502) from None
    if not isinstance(data, dict):
        raise ProviderError("provider answered with an unexpected JSON shape", 502)
    return data
