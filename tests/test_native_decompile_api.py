"""Lazy native decompilation routes: decompile / function / search.

Ghidra itself is faked at GhidraEngine.decompile_native_lib; what is under test
is the API contract: gating, caching, locking, path safety, error mapping.
"""

from __future__ import annotations

import asyncio
import importlib
import threading
import zipfile
from io import BytesIO
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from mnexus.engines.ghidra_engine import GhidraEngine, GhidraRunError
from mnexus.engines.ghidra_export import NativeExport, parse_export

LIB = "lib/arm64-v8a/libx.so"


def _stub_elf() -> bytes:
    return b"\x7fELF" + b"\x02\x01\x01" + b"\x00" * 57


def _export_for(lib_name: str) -> NativeExport:
    return parse_export({
        "lib": lib_name,
        "ghidra_version": "12.2",
        "functions": [
            {"name": "Java_com_a_B_enc", "address": "00101000",
             "decompiled": "void f(){ AES_encrypt(); }", "callers": [], "callees": ["AES_encrypt"]},
            {"name": "helper", "address": "00101100", "decompiled": "int h(){return 1;}",
             "callers": ["Java_com_a_B_enc"], "callees": []},
        ],
        "strings": [],
        "imports": ["AES_encrypt"],
    })


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("MNEXUS_WORKSPACE", str(tmp_path / "workspace"))
    monkeypatch.setenv("MNEXUS_DB_PATH", str(tmp_path / "nexus.sqlite3"))
    monkeypatch.delenv("MNEXUS_GHIDRA_PATH", raising=False)
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(LIB, _stub_elf())
        zf.writestr("lib/armeabi-v7a/libx.so", _stub_elf())
    from mnexus.api import main as api_main
    importlib.reload(api_main)
    with TestClient(api_main.app) as c:
        r = c.post(
            "/v1/apks/upload",
            files={"file": ("t.apk", BytesIO(buf.getvalue()), "application/vnd.android.package-archive")},
            data={"package": "com.target.app", "version": "1.0"},
        )
        assert r.status_code == 200, r.text
        yield c, r.json()["project_id"]


@pytest.fixture
def fake_ghidra(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    calls: list[str] = []

    async def fake(self, binary, *, lib_name, work_dir, timeout_s=600):  # type: ignore[no-untyped-def]
        calls.append(lib_name)
        await asyncio.sleep(0.05)
        return _export_for(lib_name)

    monkeypatch.setattr(GhidraEngine, "decompile_native_lib", fake)
    return calls


def test_function_before_decompile_returns_none_state_and_hint(client) -> None:
    c, pid = client
    r = c.get(f"/v1/projects/{pid}/native/function", params={"lib": LIB, "name": "f"})
    assert r.status_code == 200
    body = r.json()
    assert body["state"] == "none"
    assert "native/decompile" in body["hint"]


def test_search_before_decompile_returns_none_state(client) -> None:
    c, pid = client
    r = c.get(f"/v1/projects/{pid}/native/search", params={"lib": LIB, "q": "aes"})
    assert r.status_code == 200
    assert r.json()["state"] == "none"


def test_decompile_then_function_and_search(client, fake_ghidra) -> None:
    c, pid = client
    d = c.post(f"/v1/projects/{pid}/native/decompile", params={"lib": LIB})
    assert d.status_code == 200, d.text
    assert d.json()["state"] == "ready"
    assert d.json()["functions"] == 2

    f = c.get(f"/v1/projects/{pid}/native/function", params={"lib": LIB, "name": "Java_com_a_B_enc"}).json()
    assert f["state"] == "ready"
    assert "AES_encrypt" in f["function"]["decompiled"]

    hits = c.get(f"/v1/projects/{pid}/native/search", params={"lib": LIB, "q": "aes"}).json()["hits"]
    assert [h["name"] for h in hits] == ["Java_com_a_B_enc"]
    assert "decompiled" not in hits[0]


def test_function_missing_after_decompile_is_404(client, fake_ghidra) -> None:
    c, pid = client
    c.post(f"/v1/projects/{pid}/native/decompile", params={"lib": LIB})
    r = c.get(f"/v1/projects/{pid}/native/function", params={"lib": LIB, "name": "nope"})
    assert r.status_code == 404


@pytest.mark.parametrize(
    ("method", "path"),
    [("post", "decompile"), ("get", "function"), ("get", "search")],
)
@pytest.mark.parametrize("bad", ["../../x", "/etc/passwd", "lib/../../x", "a\\b"])
def test_traversal_is_400_on_every_route(client, method: str, path: str, bad: str) -> None:
    c, pid = client
    r = getattr(c, method)(
        f"/v1/projects/{pid}/native/{path}", params={"lib": bad, "name": "f", "q": "f"}
    )
    assert r.status_code == 400


def test_decompile_unknown_binary_is_404(client, fake_ghidra) -> None:
    c, pid = client
    r = c.post(f"/v1/projects/{pid}/native/decompile", params={"lib": "lib/arm64-v8a/missing.so"})
    assert r.status_code == 404
    assert fake_ghidra == []


def test_decompile_unknown_project_is_404(client) -> None:
    c, _ = client
    assert c.post("/v1/projects/PRJ-NOPE/native/decompile", params={"lib": LIB}).status_code == 404


def test_decompile_without_ghidra_is_503(client) -> None:
    c, pid = client
    r = c.post(f"/v1/projects/{pid}/native/decompile", params={"lib": LIB})
    assert r.status_code == 503
    assert "not ready" in r.json()["detail"]


@pytest.mark.parametrize(("message", "status"), [("analyzeHeadless timed out after 5s", 504), ("analyzeHeadless exited 3", 502)])
def test_decompile_error_mapping(client, monkeypatch: pytest.MonkeyPatch, message: str, status: int) -> None:
    async def boom(self, binary, *, lib_name, work_dir, timeout_s=600):  # type: ignore[no-untyped-def]
        raise GhidraRunError(message)

    monkeypatch.setattr(GhidraEngine, "decompile_native_lib", boom)
    c, pid = client
    r = c.post(f"/v1/projects/{pid}/native/decompile", params={"lib": LIB})
    assert r.status_code == status
    # nothing cached on failure
    assert c.get(f"/v1/projects/{pid}/native/function", params={"lib": LIB, "name": "f"}).json()["state"] == "none"


def test_second_decompile_reuses_cache(client, fake_ghidra) -> None:
    c, pid = client
    c.post(f"/v1/projects/{pid}/native/decompile", params={"lib": LIB})
    c.post(f"/v1/projects/{pid}/native/decompile", params={"lib": LIB})
    assert fake_ghidra == [LIB]


def test_abis_are_cached_separately(client, fake_ghidra) -> None:
    c, pid = client
    c.post(f"/v1/projects/{pid}/native/decompile", params={"lib": LIB})
    state = c.get(
        f"/v1/projects/{pid}/native/function",
        params={"lib": "lib/armeabi-v7a/libx.so", "name": "helper"},
    ).json()["state"]
    assert state == "none"


def test_concurrent_decompiles_share_one_run(client, fake_ghidra) -> None:
    c, pid = client
    results: list[int] = []

    def hit() -> None:
        results.append(c.post(f"/v1/projects/{pid}/native/decompile", params={"lib": LIB}).status_code)

    threads = [threading.Thread(target=hit) for _ in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results == [200, 200, 200]
    assert fake_ghidra == [LIB]


def _thread_probe(monkeypatch: pytest.MonkeyPatch, name: str) -> list[str]:
    """Wrap an api_main function so it records the thread it runs on."""
    from mnexus.api import main as api_main

    seen: list[str] = []
    real = getattr(api_main, name)

    def wrapped(*a, **kw):  # type: ignore[no-untyped-def]
        import threading

        seen.append(threading.current_thread().name)
        return real(*a, **kw)

    monkeypatch.setattr(api_main, name, wrapped)
    return seen


def test_cache_reads_run_off_the_event_loop(client, fake_ghidra, monkeypatch: pytest.MonkeyPatch) -> None:
    c, pid = client
    c.post(f"/v1/projects/{pid}/native/decompile", params={"lib": LIB})
    seen = _thread_probe(monkeypatch, "load_export")
    c.get(f"/v1/projects/{pid}/native/function", params={"lib": LIB, "name": "helper"})
    c.get(f"/v1/projects/{pid}/native/search", params={"lib": LIB, "q": "aes"})
    assert len(seen) == 2
    assert all(n.startswith("asyncio_") for n in seen), seen


def test_decompile_cache_write_and_archive_read_run_off_the_event_loop(
    client, fake_ghidra, monkeypatch: pytest.MonkeyPatch
) -> None:
    c, pid = client
    saves = _thread_probe(monkeypatch, "save_export")
    reads = _thread_probe(monkeypatch, "_read_archive_member")
    c.post(f"/v1/projects/{pid}/native/decompile", params={"lib": LIB})
    assert saves
    assert all(n.startswith("asyncio_") for n in saves), saves
    assert reads
    assert all(n.startswith("asyncio_") for n in reads), reads


def test_decompile_timeout_is_configurable_and_bounded(client, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[float] = []

    async def capture(self, binary, *, lib_name, work_dir, timeout_s=600):  # type: ignore[no-untyped-def]
        seen.append(timeout_s)
        return _export_for(lib_name)

    monkeypatch.setattr(GhidraEngine, "decompile_native_lib", capture)
    c, pid = client
    assert c.post(f"/v1/projects/{pid}/native/decompile", params={"lib": LIB}).status_code == 200
    assert seen == [600]
    assert c.post(
        f"/v1/projects/{pid}/native/decompile", params={"lib": "lib/armeabi-v7a/libx.so", "timeout_s": 900}
    ).status_code == 200
    assert seen == [600, 900]
    assert c.post(
        f"/v1/projects/{pid}/native/decompile", params={"lib": LIB, "timeout_s": 5}
    ).status_code == 422
