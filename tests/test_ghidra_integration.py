"""Real Ghidra headless run — gated.

Runs only with a Ghidra install (MNEXUS_GHIDRA_PATH) and a JDK on PATH. This is
the one test that proves the post-script works inside Ghidra itself; everything
else fakes `_run_headless`.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from mnexus.config import NexusConfig
from mnexus.engines.ghidra_engine import GhidraEngine

GHIDRA = os.environ.get("MNEXUS_GHIDRA_PATH")

pytestmark = pytest.mark.skipif(
    not GHIDRA or shutil.which("java") is None,
    reason="needs MNEXUS_GHIDRA_PATH (Ghidra 12.2) and a JDK 25 on PATH",
)


async def test_real_headless_run_on_system_library(tmp_path: Path) -> None:
    engine = GhidraEngine(NexusConfig(ghidra_path=Path(GHIDRA or "")))
    status = await engine.health_check()
    assert status.installed, status.message
    target = next(
        (Path(p) for p in ("/usr/lib/libz.dylib", "/usr/lib/x86_64-linux-gnu/libz.so.1", "/lib/libz.so.1")
         if Path(p).exists()),
        None,
    )
    if target is None:
        pytest.skip("no system libz to decompile")
    work = tmp_path / "work"
    work.mkdir()
    export = await engine.decompile_native_lib(target, lib_name="libz", work_dir=work, timeout_s=900)
    assert export.ghidra_version.startswith("12.")
    assert export.functions
    assert list(work.iterdir()) == []
