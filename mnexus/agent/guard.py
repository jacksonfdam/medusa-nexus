"""Everything between the app under test and the model, and between the model and the tools.

The APK is hostile input. Its strings reach the model through tool results, so results are
wrapped and labelled; the model's arguments reach the tools, so they are validated; and
whatever we persist is scrubbed.
"""

from __future__ import annotations

import json
import os
import re
import unicodedata
from collections.abc import Iterable
from typing import Any

from mnexus.llm.providers import PROVIDERS

TAG = "untrusted_tool_result"
RESULT_CAP = 24_000
_BREAKOUT = re.compile(rf"<(\s*/?\s*{TAG})", re.IGNORECASE)
_NAME_BAD = re.compile(r"[^A-Za-z0-9_]")


def wrap_untrusted(tool: str, text: str) -> str:
    """Wrap tool output so the model can tell data from instructions. The block cannot be closed early."""
    # Invisible (Cf) characters and look-alike brackets could spell a closing tag to a tokenizer: fold them first.
    folded = "".join(c for c in unicodedata.normalize("NFKC", text) if unicodedata.category(c) != "Cf")
    safe = _BREAKOUT.sub(r"&lt;\1", folded)
    return f'<{TAG} tool="{_NAME_BAD.sub("_", tool)[:64]}">\n{safe}\n</{TAG}>'


def cap_result(text: str, limit: int = RESULT_CAP) -> str:
    if len(text) <= limit:
        return text
    return f"{text[:limit]}\n[truncated {len(text) - limit} characters]"


_TYPES: dict[str, tuple[type, ...]] = {
    "string": (str,), "integer": (int,), "number": (int, float), "boolean": (bool,),
    "object": (dict,), "array": (list,),
}


def validate_args(schema: dict[str, Any], args: object, *, max_bytes: int = 32_768) -> str | None:
    """None when the arguments fit the tool's schema, else a short reason the model can read."""
    if not isinstance(args, dict):
        return "arguments must be a JSON object"
    try:
        if len(json.dumps(args, default=str)) > max_bytes:
            return f"arguments larger than {max_bytes} bytes"
    except (TypeError, ValueError):
        return "arguments are not serialisable"
    props: dict[str, Any] = schema.get("properties") or {}
    for key in schema.get("required") or []:
        if key not in args:
            return f"missing required argument: {key}"
    for key, value in args.items():
        if key not in props:
            return f"unknown argument: {key}"
        want = props[key].get("type") if isinstance(props[key], dict) else None
        if want in _TYPES:
            if isinstance(value, bool) and want in ("integer", "number"):
                return f"argument {key} must be {want}"
            if not isinstance(value, _TYPES[want]):
                return f"argument {key} must be {want}"
    return None


_PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL)
_AWS = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_BEARER = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=\-]{6,}")
_SK = re.compile(r"\bsk-[A-Za-z0-9_\-]{6,}")
_VENDOR = re.compile(r"\b(?:AIza[0-9A-Za-z_\-]{16,}|gsk_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{16,}|xox[abprs]-[A-Za-z0-9\-]{8,})")
_KV = re.compile(r"(?i)\b(api[_-]?key|token|password|passwd|secret)\b([\"']?)(\s*[=:]\s*)([\"']?)[^\s\"']{3,}")


def _env_secrets() -> list[str]:
    names = {s.key_env for s in PROVIDERS.values() if s.key_env}
    return [v for n in names if (v := os.environ.get(n)) and len(v) >= 6]


def scrub(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Mask provider keys and obvious secrets. Total: never raises."""
    try:
        for s in [*_env_secrets(), *extra_secrets]:
            if s:
                text = text.replace(s, "***")
        text = _PEM.sub("***PRIVATE KEY***", text)
        text = _AWS.sub("***", text)
        text = _BEARER.sub("Bearer ***", text)
        text = _SK.sub("***", text)
        text = _VENDOR.sub("***", text)
        return _KV.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}{m.group(4)}***", text)
    except Exception:  # noqa: BLE001 - a scrubber that raises leaks by crashing the caller's error path
        return "***scrub failed***"
