"""Assessments + next-actions API — the contract agents code against."""

from __future__ import annotations

import importlib
import zipfile
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from mnexus.models.attack_surface import AttackSurface

from .assessment_helpers import make_finding

LIB = "lib/arm64-v8a/libx.so"


def _apk() -> bytes:
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"")
        zf.writestr("classes.dex", b"dex\n035\x00")
        zf.writestr(LIB, b"\x7fELF" + b"\x00" * 60)
    return buf.getvalue()


def _inject(db_path: Path, pid: str, *findings) -> None:  # type: ignore[no-untyped-def]
    from mnexus.core.artifact_store import ArtifactStore

    store = ArtifactStore(db_path)
    p = store.load_project(pid)
    p.attack_surface = p.attack_surface or AttackSurface()
    p.attack_surface.findings.extend(findings)
    store.save_project(p)


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_path = tmp_path / "nexus.sqlite3"
    monkeypatch.setenv("MNEXUS_WORKSPACE", str(tmp_path / "workspace"))
    monkeypatch.setenv("MNEXUS_DB_PATH", str(db_path))
    from mnexus.api import main as api_main

    importlib.reload(api_main)
    with TestClient(api_main.app) as c:
        r = c.post("/v1/apks/upload", files={"file": ("t.apk", BytesIO(_apk()), "application/vnd.android.package-archive")},
                   data={"package": "com.target.app", "version": "1.0"})
        assert r.status_code == 200, r.text
        pid = r.json()["project_id"]
        _inject(db_path, pid, make_finding("FND-1"))
        yield c, pid, db_path, tmp_path / "workspace"


def _body(**kw: object) -> dict[str, object]:
    base: dict[str, object] = {
        "finding_id": "FND-1", "verdict": "likely", "confidence": 0.8,
        "evidence": "key is used in Foo.encrypt", "mitigation": "move it to the Keystore", "author": "agent-a",
    }
    base.update(kw)
    return base


def test_post_creates_and_get_lists(env) -> None:
    c, pid, *_ = env
    r = c.post(f"/v1/projects/{pid}/assessments", json=_body())
    assert r.status_code == 201, r.text
    got = c.get(f"/v1/projects/{pid}/assessments").json()
    assert got["count"] == 1
    assert got["assessments"][0]["verdict"] == "likely"
    assert got["statuses"]["FND-1"]["headline"] == "likely"
    assert got["orphaned"] == []


def test_identical_repeat_is_200_and_does_not_grow(env) -> None:
    c, pid, *_ = env
    assert c.post(f"/v1/projects/{pid}/assessments", json=_body()).status_code == 201
    r = c.post(f"/v1/projects/{pid}/assessments", json=_body())
    assert r.status_code == 200
    assert c.get(f"/v1/projects/{pid}/assessments").json()["count"] == 1


def test_unknown_project_and_finding_are_404(env) -> None:
    c, pid, *_ = env
    assert c.post("/v1/projects/PRJ-NOPE/assessments", json=_body()).status_code == 404
    assert c.post(f"/v1/projects/{pid}/assessments", json=_body(finding_id="FND-NOPE")).status_code == 404


@pytest.mark.parametrize("patch", [{"verdict": "confirmed"}, {"mitigation": ""}, {"confidence": 2}, {"author": ""}])
def test_bad_payloads_are_422(env, patch: dict[str, object]) -> None:
    c, pid, *_ = env
    assert c.post(f"/v1/projects/{pid}/assessments", json=_body(**patch)).status_code == 422


def test_new_finding_stays_out_of_tool_findings(env) -> None:
    c, pid, *_ = env
    before = c.get(f"/v1/projects/{pid}/findings").json()
    new = {"title": "Debug endpoint", "description": "d", "severity": "medium",
           "category": "weak-cryptography", "evidence": "if (DEBUG) expose()"}
    r = c.post(f"/v1/projects/{pid}/assessments", json=_body(finding_id="new", new_finding=new))
    assert r.status_code == 201, r.text
    assert c.get(f"/v1/projects/{pid}/findings").json() == before
    got = c.get(f"/v1/projects/{pid}/assessments").json()
    assert len(got["agent_findings"]) == 1
    assert got["agent_findings"][0]["source_engine"] == "agent"


def test_false_positive_finding_is_still_listed(env) -> None:
    c, pid, *_ = env
    c.post(f"/v1/projects/{pid}/assessments", json=_body(verdict="false-positive"))
    assert [f["id"] for f in c.get(f"/v1/projects/{pid}/findings").json()] == ["FND-1"]


def test_next_actions_lists_critical_then_drops_it(env) -> None:
    c, pid, *_ = env
    acts = c.get(f"/v1/projects/{pid}/next-actions").json()["actions"]
    assert acts[0]["kind"] == "assess_finding"
    assert acts[0]["target"] == "FND-1"
    c.post(f"/v1/projects/{pid}/assessments", json=_body())
    kinds = [a["kind"] for a in c.get(f"/v1/projects/{pid}/next-actions").json()["actions"]]
    assert "assess_finding" not in kinds


def test_next_actions_tracks_native_decompile_state(env) -> None:
    from mnexus.engines.ghidra_export import parse_export
    from mnexus.intelligence import native_store

    c, pid, _, ws = env

    def libs() -> list[str]:
        acts = c.get(f"/v1/projects/{pid}/next-actions").json()["actions"]
        return [a["target"] for a in acts if a["kind"] == "decompile_native"]

    assert libs() == [LIB]
    native_store.save_export(ws, pid, LIB, parse_export(
        {"lib": LIB, "ghidra_version": "12.2", "functions": [], "strings": [], "imports": []}))
    assert libs() == []


def test_next_actions_limit_is_clamped(env) -> None:
    c, pid, *_ = env
    assert len(c.get(f"/v1/projects/{pid}/next-actions?limit=0").json()["actions"]) == 1
    assert c.get(f"/v1/projects/{pid}/next-actions?limit=1000").status_code == 200


def test_fresh_project_lists_empty(env) -> None:
    """Old payloads without the fields load as empty (pinned at model level in test_assessment_model)."""
    c, pid, *_ = env
    got = c.get(f"/v1/projects/{pid}/assessments").json()
    assert (got["count"], got["agent_findings"], got["orphaned"], got["statuses"]) == (0, [], [], {})


def test_concurrent_posts_all_persist(env) -> None:
    """Regression guard: the handler never awaits between load and save, so nothing is lost."""
    c, pid, *_ = env

    def post(i: int) -> int:
        return c.post(f"/v1/projects/{pid}/assessments", json=_body(evidence=f"e{i}")).status_code

    with ThreadPoolExecutor(8) as ex:
        codes = list(ex.map(post, range(10)))
    assert codes == [201] * 10
    assert c.get(f"/v1/projects/{pid}/assessments").json()["count"] == 10


def test_cap_returns_409(env, monkeypatch: pytest.MonkeyPatch) -> None:
    from mnexus.intelligence import assessments

    monkeypatch.setattr(assessments, "MAX_ASSESSMENTS", 2)
    c, pid, *_ = env
    for i in range(2):
        assert c.post(f"/v1/projects/{pid}/assessments", json=_body(evidence=f"e{i}")).status_code == 201
    assert c.post(f"/v1/projects/{pid}/assessments", json=_body(evidence="e9")).status_code == 409


def test_assessments_payload_carries_finding_titles_for_dynamic_findings(env) -> None:
    from mnexus.core.artifact_store import ArtifactStore

    c, pid, db_path, _ = env
    store = ArtifactStore(db_path)
    p = store.load_project(pid)
    p.dynamic_results.append(make_finding("FND-DYN", title="Runtime token leak"))
    store.save_project(p)
    assert c.post(f"/v1/projects/{pid}/assessments", json=_body(finding_id="FND-DYN")).status_code == 201
    got = c.get(f"/v1/projects/{pid}/assessments").json()
    assert got["findings"]["FND-DYN"] == {"title": "Runtime token leak", "severity": "critical", "provenance": "tool"}


def test_get_finding_resolves_dynamic_and_agent_findings(env) -> None:
    from mnexus.core.artifact_store import ArtifactStore

    c, pid, db_path, _ = env
    store = ArtifactStore(db_path)
    p = store.load_project(pid)
    p.dynamic_results.append(make_finding("FND-DYN", title="Runtime token leak"))
    store.save_project(p)
    new = {"title": "Debug endpoint", "description": "d", "severity": "medium",
           "category": "weak-cryptography", "evidence": "if (DEBUG) expose()"}
    agent_id = c.post(f"/v1/projects/{pid}/assessments", json=_body(finding_id="new", new_finding=new)).json()[
        "proposed_finding"]["id"]
    for fid, provenance in (("FND-1", "tool"), ("FND-DYN", "tool"), (agent_id, "agent-proposed")):
        r = c.get(f"/v1/findings/{fid}")
        assert r.status_code == 200, (fid, r.text)
        assert r.json()["project_id"] == pid
        assert r.json()["provenance"] == provenance
    assert c.get("/v1/findings/FND-NOPE").status_code == 404
