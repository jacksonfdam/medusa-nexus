"""Agent run transcripts: one scrubbed JSON file per run, written atomically, mode 0600."""

from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from mnexus.agent.guard import scrub

TRANSCRIPT_CAP_BYTES = 8 * 1024 * 1024
_ID_OK = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


class RunRecord(BaseModel):
    run_id: str
    project_id: str
    provider: str
    model: str
    status: Literal["running", "finished"] = "running"
    stop_reason: str | None = None
    steps: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float | None = None
    cost_note: str = ""
    started_at: datetime
    finished_at: datetime | None = None
    events: list[dict[str, Any]] = Field(default_factory=list)


class RunSummary(BaseModel):
    run_id: str
    status: str
    stop_reason: str | None
    steps: int
    input_tokens: int
    output_tokens: int
    cost_usd: float | None
    started_at: datetime
    finished_at: datetime | None


def over_cap(rec: RunRecord) -> bool:
    return sum(len(json.dumps(e, default=str)) for e in rec.events) > TRANSCRIPT_CAP_BYTES


def _scrub_deep(value: Any) -> Any:
    if isinstance(value, str):
        return scrub(value)
    if isinstance(value, list):
        return [_scrub_deep(v) for v in value]
    if isinstance(value, dict):
        return {k: _scrub_deep(v) for k, v in value.items()}
    return value


class RunStore:
    def __init__(self, workspace: Path) -> None:
        self.root = workspace / "agent_runs"

    def new_id(self) -> str:
        return "RUN-" + secrets.token_hex(5)

    def _dir(self, project_id: str) -> Path | None:
        if not _ID_OK.match(project_id) or project_id in (".", ".."):
            return None
        return self.root / project_id

    def _path(self, project_id: str, run_id: str) -> Path | None:
        d = self._dir(project_id)
        if d is None or not _ID_OK.match(run_id) or run_id in (".", ".."):
            return None
        p = d / f"{run_id}.json"
        try:
            p.resolve().relative_to(self.root.resolve())
        except ValueError:
            return None
        return p

    def save(self, rec: RunRecord) -> None:
        path = self._path(rec.project_id, rec.run_id)
        if path is None:
            raise ValueError("invalid project or run id")
        path.parent.mkdir(parents=True, exist_ok=True)
        data = json.dumps(_scrub_deep(rec.model_dump(mode="json")), ensure_ascii=False)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".run-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                os.fchmod(fh.fileno(), 0o600)
                fh.write(data)
            os.replace(tmp, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise

    def _read(self, path: Path, live: set[str] | None) -> RunRecord | None:
        try:
            rec = RunRecord.model_validate_json(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if rec.status == "running" and rec.run_id not in (live or set()):
            rec.status = "finished"
            rec.stop_reason = "interrupted"
        return rec

    def load(self, project_id: str, run_id: str, *, live: set[str] | None = None) -> RunRecord | None:
        path = self._path(project_id, run_id)
        return self._read(path, live) if path and path.is_file() else None

    def list(self, project_id: str, *, live: set[str] | None = None) -> list[RunSummary]:
        d = self._dir(project_id)
        if d is None or not d.is_dir():
            return []
        out: list[RunSummary] = []
        for p in d.glob("RUN-*.json"):
            rec = self._read(p, live)
            if rec is not None:
                out.append(RunSummary(**rec.model_dump(exclude={"events", "project_id", "provider", "model", "cost_note"})))
        return sorted(out, key=lambda s: s.started_at, reverse=True)
