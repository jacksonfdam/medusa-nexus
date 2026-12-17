"""Which models are worth showing. Weak ones are hidden, not badged: a 1.5B model auditing an APK is a coin flip."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Literal

WEAK_PARAMS_B = 7.0
RAM_TIGHT = 0.7
BIG_RAM_GB = 32.0
MAX_USABLE = 200
RECOMMEND_BIG = "qwen4:35b-a3b"
RECOMMEND_SMALL = "gemma4:12b"

# Curated overrides. Easy to edit: name (exact, lower-case) -> verdict beats every heuristic.
HINTS: dict[str, Literal["weak", "ok"]] = {}

_WEAK_WORDS = ("abliterated", "uncensored")  # safety tuning removed: not an auditor to trust with client code
_PARAMS = re.compile(r"(?<![\w.])(\d+(?:\.\d+)?)b(?![a-z])", re.IGNORECASE)
_TAG = re.compile(r"^[A-Za-z0-9._:/-]{1,128}$")


@dataclass
class ModelInfo:
    name: str
    provider: str
    size_bytes: int | None = None
    params_b: float | None = None
    tools: bool | None = None
    tags: list[str] = field(default_factory=list)


def _params_b(m: ModelInfo) -> float | None:
    if m.params_b:
        return m.params_b
    found = _PARAMS.search(m.name)
    return float(found.group(1)) if found else None


def is_weak(m: ModelInfo) -> bool:
    hint = HINTS.get(m.name.lower())
    if hint:
        return hint == "weak"
    if any(w in m.name.lower() for w in _WEAK_WORDS):
        return True
    p = _params_b(m)
    return p is not None and p < WEAK_PARAMS_B


def _curated(m: ModelInfo) -> bool:
    return m.provider in {"openai", "anthropic", "gemini", "groq"}


def usable(models: list[ModelInfo]) -> list[ModelInfo]:
    keep = [x for x in models if (x.tools is True or (x.tools is None and _curated(x))) and not is_weak(x)]
    return sorted(keep, key=lambda x: x.name)[:MAX_USABLE]


def system_ram_gb() -> float:
    try:
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 1024**3
    except (ValueError, OSError, AttributeError):
        return 0.0


def fits_tag(m: ModelInfo, ram_gb: float) -> Literal["fits", "tight", "too-big", "unknown"]:
    if not m.size_bytes or ram_gb <= 0:
        return "unknown"
    ratio = (m.size_bytes / 1024**3) / ram_gb
    return "fits" if ratio <= RAM_TIGHT else "tight" if ratio <= 1.0 else "too-big"


def pull_command(tag: str) -> str | None:
    return f"ollama pull {tag}" if _TAG.fullmatch(tag) else None


@dataclass
class Recommendation:
    model: str
    installed: bool
    pull_command: str | None
    reason: str


def recommend(installed: list[ModelInfo], ram_gb: float) -> Recommendation:
    """Local only. Cloud models never get recommended, however many are configured."""
    want = RECOMMEND_BIG if ram_gb >= BIG_RAM_GB else RECOMMEND_SMALL
    local = [x for x in usable(installed) if x.provider in ("ollama", "lmstudio")]
    if any(x.name == want for x in local):
        return Recommendation(want, True, None, f"{want} fits this machine ({ram_gb:.0f} GB RAM)")
    fits = [x for x in local if fits_tag(x, ram_gb) in ("fits", "unknown")]
    fallback = max(fits, key=lambda x: x.size_bytes or 0, default=None)
    reason = f"{want} is the pick for {ram_gb:.0f} GB RAM but is not installed"
    if fallback:
        reason += f"; largest installed model that passes the filter: {fallback.name}"
    return Recommendation(want, False, pull_command(want), reason)
