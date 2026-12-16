"""GhidraEngine.decompile_native_lib — command shape, parsing, cleanup, gating.

No real Ghidra here: `_run_headless` is patched to play the post-script.
The real run is covered by the gated test in test_ghidra_integration.py.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from mnexus.config import NexusConfig
from mnexus.engines import ghidra_engine
from mnexus.engines.ghidra_engine import GhidraEngine, GhidraRunError

RAW = {
    "lib": "libx.so",
    "ghidra_version": "12.2",
    "functions": [
        {"name": "Java_com_a_B_enc", "address": "00101000", "decompiled": "void f(){}",
         "callers": [], "callees": ["AES_encrypt"]},
    ],
    "strings": [],
    "imports": ["AES_encrypt"],
}


def _install(root: Path) -> Path:
    (root / "Ghidra").mkdir(parents=True)
    (root / "Ghidra" / "application.properties").write_text("application.version=12.2\n")
    (root / "support").mkdir()
    (root / "support" / "analyzeHeadless").write_text("#!/bin/sh\n")
    return root


@pytest.fixture
def engine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> GhidraEngine:
    async def java25(java_bin: str = "java") -> int:
        return 25

    monkeypatch.setattr(ghidra_engine, "java_major", java25)
    return GhidraEngine(NexusConfig(ghidra_path=_install(tmp_path / "ghidra")))


@pytest.fixture
def binary(tmp_path: Path) -> Path:
    b = tmp_path / "bin" / "libx.so"
    b.parent.mkdir()
    b.write_bytes(b"\x7fELF" + b"\x00" * 60)
    return b


def _out_json(cmd: list[str]) -> Path:
    # -postScript <script> <out_json>
    return Path(cmd[cmd.index("-postScript") + 2])


def test_build_headless_command_shape(engine: GhidraEngine, tmp_path: Path) -> None:
    out = tmp_path / "o.json"
    cmd = engine.build_headless_command(Path("/b/libx.so"), tmp_path / "p", out)
    assert cmd[0].endswith("support/analyzeHeadless")
    assert "-import" in cmd
    assert "/b/libx.so" in cmd
    assert "-postScript" in cmd
    assert "-deleteProject" in cmd
    assert _out_json(cmd) == out
    assert Path(cmd[cmd.index("-postScript") + 1]).name == "ExportNative.java"
    assert "-analysisTimeoutPerFile" in cmd


async def test_decompile_parses_script_output(
    engine: GhidraEngine, binary: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def fake_run(cmd: list[str]) -> int:
        _out_json(cmd).write_text(json.dumps(RAW))
        return 0

    monkeypatch.setattr(engine, "_run_headless", fake_run)
    work = tmp_path / "work"
    work.mkdir()
    export = await engine.decompile_native_lib(binary, lib_name="lib/arm64-v8a/libx.so", work_dir=work)
    assert export.lib == "lib/arm64-v8a/libx.so"  # caller's zip path wins over the program name
    assert export.functions
    assert export.functions[0].name == "Java_com_a_B_enc"
    assert list(work.iterdir()) == []  # temp project cleaned on success too


async def test_decompile_timeout_cleans_up_and_raises(
    engine: GhidraEngine, binary: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def slow(cmd: list[str]) -> int:
        _out_json(cmd).parent.mkdir(parents=True, exist_ok=True)
        _out_json(cmd).write_text("{half")  # partial output must not leak
        await asyncio.sleep(5)
        return 0

    monkeypatch.setattr(engine, "_run_headless", slow)
    work = tmp_path / "work"
    work.mkdir()
    with pytest.raises(GhidraRunError, match="timed out"):
        await engine.decompile_native_lib(binary, lib_name="x", work_dir=work, timeout_s=0.05)
    assert list(work.iterdir()) == []


async def test_decompile_nonzero_exit_raises_and_cleans(
    engine: GhidraEngine, binary: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def boom(cmd: list[str]) -> int:
        return 3

    monkeypatch.setattr(engine, "_run_headless", boom)
    work = tmp_path / "work"
    work.mkdir()
    with pytest.raises(GhidraRunError, match="exited 3"):
        await engine.decompile_native_lib(binary, lib_name="x", work_dir=work)
    assert list(work.iterdir()) == []


async def test_decompile_missing_export_json_raises(
    engine: GhidraEngine, binary: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def silent(cmd: list[str]) -> int:
        return 0

    monkeypatch.setattr(engine, "_run_headless", silent)
    work = tmp_path / "work"
    work.mkdir()
    with pytest.raises(GhidraRunError, match="no export"):
        await engine.decompile_native_lib(binary, lib_name="x", work_dir=work)


async def test_decompile_invalid_export_json_raises(
    engine: GhidraEngine, binary: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def junk(cmd: list[str]) -> int:
        _out_json(cmd).write_text('{"lib": "x"}')
        return 0

    monkeypatch.setattr(engine, "_run_headless", junk)
    work = tmp_path / "work"
    work.mkdir()
    with pytest.raises(GhidraRunError, match="invalid export"):
        await engine.decompile_native_lib(binary, lib_name="x", work_dir=work)


async def test_decompile_stripped_binary_returns_empty_export_with_note(
    engine: GhidraEngine, binary: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def stripped(cmd: list[str]) -> int:
        _out_json(cmd).write_text(json.dumps(dict(RAW, functions=[])))
        return 0

    monkeypatch.setattr(engine, "_run_headless", stripped)
    work = tmp_path / "work"
    work.mkdir()
    export = await engine.decompile_native_lib(binary, lib_name="x", work_dir=work)
    assert export.functions == ()
    assert export.note


async def test_decompile_requires_healthy_ghidra(binary: Path, tmp_path: Path) -> None:
    with pytest.raises(GhidraRunError, match="not ready"):
        await GhidraEngine(NexusConfig(ghidra_path=None)).decompile_native_lib(
            binary, lib_name="x", work_dir=tmp_path
        )


async def test_run_headless_cancel_kills_the_whole_process_group(
    engine: GhidraEngine, tmp_path: Path
) -> None:
    """analyzeHeadless is a shell wrapper; the JVM is a grandchild and must die with it."""
    import contextlib
    import os
    import signal

    pidfile = tmp_path / "grandchild.pid"
    cmd = ["sh", "-c", f"sleep 300 & echo $! > {pidfile}; wait"]
    task = asyncio.create_task(engine._run_headless(cmd))
    pid = 0
    try:
        for _ in range(100):
            if pidfile.exists() and pidfile.read_text().strip():
                pid = int(pidfile.read_text())
                break
            await asyncio.sleep(0.05)
        assert pid, "grandchild never started"
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        gone = False
        for _ in range(60):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                gone = True
                break
            await asyncio.sleep(0.05)
        assert gone, "grandchild survived the cancel (orphaned JVM)"
    finally:
        if pid:
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)


def test_build_headless_command_passes_script_budget(engine: GhidraEngine, tmp_path: Path) -> None:
    cmd = engine.build_headless_command(Path("/b/libx.so"), tmp_path / "p", tmp_path / "o.json", budget_s=123)
    i = cmd.index("-postScript")
    assert cmd[i + 3] == "123"


async def test_decompile_gives_script_a_budget_below_the_hard_timeout(
    engine: GhidraEngine, binary: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[list[str]] = []

    async def fake_run(cmd: list[str]) -> int:
        seen.append(cmd)
        _out_json(cmd).write_text(json.dumps(RAW))
        return 0

    monkeypatch.setattr(engine, "_run_headless", fake_run)
    work = tmp_path / "work"
    work.mkdir()
    await engine.decompile_native_lib(binary, lib_name="x", work_dir=work, timeout_s=600)
    budget = int(seen[0][seen[0].index("-postScript") + 3])
    assert 0 < budget < 600


def test_export_script_is_java_and_stays_in_sync_with_parser_caps() -> None:
    from mnexus.engines.ghidra_export import MAX_FUNCTIONS

    scripts = Path(ghidra_engine.__file__).parent / "ghidra_scripts"
    src = (scripts / "ExportNative.java").read_text()
    assert "public class ExportNative extends GhidraScript" in src
    assert f"MAX_FUNCTIONS = {MAX_FUNCTIONS}" in src
    assert not (scripts / "export_native.py").exists()
