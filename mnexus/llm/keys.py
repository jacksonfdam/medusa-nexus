"""API keys: environment first, OS keychain second, never on disk, never in a response."""

from __future__ import annotations

import os
import re
from typing import Any

from mnexus.llm.providers import PROVIDERS

SERVICE = "mnexus"
_TOKENS = re.compile(r"(?i)(bearer\s+\S+|sk-[A-Za-z0-9_\-]{3,}|(?:api[_-]?)?key=\S+)")


def _keychain(provider: str) -> str | None:
    try:
        import keyring  # type: ignore[import-not-found,unused-ignore]  # optional: env always works
    except ImportError:
        return None
    if keyring is None:
        return None
    try:
        return keyring.get_password(SERVICE, provider) or None
    except Exception:  # noqa: BLE001 - a broken keychain backend must not break the manager
        return None


def resolve_key(provider: str) -> str | None:
    spec = PROVIDERS.get(provider)
    if spec is None or spec.key_env is None:
        return None
    return os.environ.get(spec.key_env) or _keychain(provider)


def key_status(provider: str) -> dict[str, Any]:
    """Where the key comes from, never what it is."""
    spec = PROVIDERS.get(provider)
    if spec is None or spec.key_env is None:
        return {"set": False, "source": None, "env": None}
    if os.environ.get(spec.key_env):
        return {"set": True, "source": "env", "env": spec.key_env}
    if _keychain(provider):
        return {"set": True, "source": "keychain", "env": spec.key_env}
    return {"set": False, "source": None, "env": spec.key_env}


def redact(text: str, *secrets: str | None) -> str:
    for s in secrets:
        if s:
            text = text.replace(s, "***")
    return _TOKENS.sub("***", text)
