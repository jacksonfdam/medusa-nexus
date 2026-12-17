"""Assessments are append-only: no other writer of the project may erase them."""

from __future__ import annotations

from pathlib import Path

from mnexus.core.artifact_store import ArtifactStore
from mnexus.intelligence.assessments import submit
from mnexus.models.project import Project

from .assessment_helpers import make_finding, make_project, proposal, sub


def _store(tmp_path: Path) -> ArtifactStore:
    return ArtifactStore(tmp_path / "db.sqlite3")


def test_rescan_style_replace_keeps_assessments_and_agent_findings(tmp_path: Path) -> None:
    store = _store(tmp_path)
    p = make_project(tmp_path, [make_finding()])
    submit(p, sub())
    submit(p, sub("new", new_finding=proposal()))
    store.save_project(p)

    fresh = Project.from_apk(p.apk_path, "com.x", "1.0")  # what ingest(existing_id=...) builds
    fresh.id = p.id
    store.save_project(fresh)

    loaded = store.load_project(p.id)
    assert loaded is not None
    assert len(loaded.assessments) == 2
    assert len(loaded.agent_findings) == 1


def test_stale_writer_cannot_erase_a_concurrent_assessment(tmp_path: Path) -> None:
    store = _store(tmp_path)
    p = make_project(tmp_path, [make_finding()])
    store.save_project(p)

    stale = store.load_project(p.id)  # e.g. /attack/execute loads, then awaits adb PoCs...
    assert stale is not None
    live = store.load_project(p.id)
    assert live is not None
    submit(live, sub())  # ...meanwhile an agent submits
    store.save_project(live)

    store.save_project(stale)  # ...and the slow writer saves its old copy
    loaded = store.load_project(p.id)
    assert loaded is not None
    assert len(loaded.assessments) == 1


def test_merge_does_not_duplicate_and_keeps_chronology(tmp_path: Path) -> None:
    store = _store(tmp_path)
    p = make_project(tmp_path, [make_finding()])
    submit(p, sub(evidence="first"))
    store.save_project(p)
    submit(p, sub(evidence="second"))
    store.save_project(p)
    store.save_project(p)
    loaded = store.load_project(p.id)
    assert loaded is not None
    assert [a.evidence for a in loaded.assessments] == ["first", "second"]


def test_first_save_of_a_project_just_works(tmp_path: Path) -> None:
    store = _store(tmp_path)
    p = make_project(tmp_path, [make_finding()])
    submit(p, sub())
    store.save_project(p)
    loaded = store.load_project(p.id)
    assert loaded is not None
    assert len(loaded.assessments) == 1
