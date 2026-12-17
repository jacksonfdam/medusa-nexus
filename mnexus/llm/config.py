"""``<workspace>/llm_config.json`` — same pattern as ``mcp_config.json``, minus every secret."""

from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, model_validator

from mnexus.llm.providers import PROVIDERS, URL_EDITABLE

_FILENAME = "llm_config.json"


class TestStamp(BaseModel):
    """Result of the last TEST MODEL run for one exact provider + model pair."""

    __test__ = False  # not a pytest class
    model_config = ConfigDict(extra="forbid")
    provider: str
    model: str
    ok: bool
    at: datetime


class LlmConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: str = "ollama"
    model: str = Field(default="", max_length=200)
    base_url: str | None = None
    agent_enabled: bool = False
    confirmed_providers: list[str] = Field(default_factory=list)
    max_steps: int = Field(default=40, ge=1, le=200)
    max_minutes: int = Field(default=15, ge=1, le=240)
    max_tokens: int = Field(default=200_000, ge=1_000, le=5_000_000)
    tested: TestStamp | None = None

    @model_validator(mode="after")
    def _check(self) -> LlmConfig:
        if self.provider not in PROVIDERS:
            raise ValueError(f"unknown provider {self.provider!r}")
        if self.base_url is not None:
            if self.provider not in URL_EDITABLE:
                raise ValueError(f"base_url is not editable for {self.provider}")
            parts = urlsplit(self.base_url)
            if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
                raise ValueError("base_url must be http(s) without credentials")
            self.base_url = self.base_url.rstrip("/")
        elif self.provider == "custom":
            raise ValueError("the custom provider needs a base_url")
        return self

    def effective_base_url(self) -> str:
        return self.base_url or PROVIDERS[self.provider].default_base_url

    def is_confirmed(self) -> bool:
        """Local needs no yes; a third-party provider needs its own recorded one."""
        return PROVIDERS[self.provider].group == "local" or self.provider in self.confirmed_providers


def config_path(workspace: Path) -> Path:
    return workspace / _FILENAME


def load_config(workspace: Path) -> LlmConfig:
    """Missing, corrupt or invalid file = local default, agent off."""
    try:
        return LlmConfig.model_validate(json.loads(config_path(workspace).read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return LlmConfig()


def save_config(workspace: Path, cfg: LlmConfig) -> None:
    workspace.mkdir(parents=True, exist_ok=True)
    path = config_path(workspace)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(cfg.model_dump(mode="json"), indent=2))
