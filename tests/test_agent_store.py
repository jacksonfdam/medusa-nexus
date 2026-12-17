"""Run transcripts on disk: scrubbed, atomic, crash-tolerant, path-safe."""

from __future__ import annotations

import os
import stat
from datetime import UTC, datetime
from pathlib import Path

import pytest

from mnexus.agent.store import RunRecord, RunStore, over_cap


def rec(store: RunStore, pid: str = "PRJ-1", **kw) -> RunRecord:
    base = {"run_id": store.new_id(), "project_id": pid, "provider": "ollama", "model": "m",
            "status": "running", "started_at": datetime.now(UTC)}
    return RunRecord(**{**base, **kw})


def test_new_id_shape(tmp_path: Path) -> None:
    rid = RunStore(tmp_path).new_id()
    assert rid.startswith("RUN-")
    assert len(rid) == 14


def test_roundtrip_and_0600(tmp_path: Path) -> None:
    s = RunStore(tmp_path)
    r = rec(s, events=[{"kind": "system", "text": "hi"}])
    s.save(r)
    path = tmp_path / "agent_runs" / "PRJ-1" / f"{r.run_id}.json"
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    back = s.load("PRJ-1", r.run_id)
    assert back is not None
    assert back.events == r.events


def test_atomic_write_survives_a_crash(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    s = RunStore(tmp_path)
    r = rec(s, steps=1)
    s.save(r)
    r.steps = 2

    def boom(*a, **k):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError, match="disk full"):
        s.save(r)
    monkeypatch.undo()
    back = s.load("PRJ-1", r.run_id)
    assert back is not None
    assert back.steps == 1


def test_secrets_scrubbed_on_save(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-live-abcdef123456")
    s = RunStore(tmp_path)
    r = rec(s, events=[{"kind": "tool_result", "text": "leak sk-live-abcdef123456 and password=hunter2"}])
    s.save(r)
    raw = (tmp_path / "agent_runs" / "PRJ-1" / f"{r.run_id}.json").read_text()
    assert "sk-live-abcdef123456" not in raw
    assert "hunter2" not in raw


def test_corrupt_and_truncated_files_are_skipped_in_list(tmp_path: Path) -> None:
    s = RunStore(tmp_path)
    good = rec(s, status="finished", stop_reason="done")
    s.save(good)
    d = tmp_path / "agent_runs" / "PRJ-1"
    (d / "RUN-bad0000001.json").write_text("{not json")
    (d / "RUN-bad0000002.json").write_text('{"run_id": "RUN-bad0000002"}')
    (d / "notes.txt").write_text("x")
    assert [r.run_id for r in s.list("PRJ-1")] == [good.run_id]


def test_running_without_a_live_task_reports_interrupted(tmp_path: Path) -> None:
    s = RunStore(tmp_path)
    r = rec(s)
    s.save(r)
    [summary] = s.list("PRJ-1")
    assert summary.status == "finished"
    assert summary.stop_reason == "interrupted"
    [live] = s.list("PRJ-1", live={r.run_id})
    assert live.status == "running"
    loaded = s.load("PRJ-1", r.run_id)
    assert loaded is not None
    assert loaded.stop_reason == "interrupted"


@pytest.mark.parametrize("bad", ["../x", "a/b", "x\0y", "a" * 200, "", ".."])
def test_hostile_ids_are_refused(tmp_path: Path, bad: str) -> None:
    s = RunStore(tmp_path)
    assert s.load("PRJ-1", bad) is None
    assert s.load(bad, "RUN-0123456789") is None
    assert s.list(bad) == []
    with pytest.raises(ValueError, match="invalid"):
        s.save(rec(s, pid=bad))


def test_over_cap_helper(tmp_path: Path) -> None:
    s = RunStore(tmp_path)
    assert not over_cap(rec(s, events=[{"text": "x" * 1000}]))
    assert over_cap(rec(s, events=[{"text": "x" * 9_000_000}]))
