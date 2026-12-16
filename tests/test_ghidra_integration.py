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


async def test_real_headless_run_on_a_real_binary(tmp_path: Path) -> None:
    engine = GhidraEngine(NexusConfig(ghidra_path=Path(GHIDRA or "")))
    status = await engine.health_check()
    assert status.installed, status.message
    # Real files that exist on disk on both macOS and Linux (system dylibs live only in the
    # dyld shared cache on modern macOS, so they are no good here). Override with a binary
    # that has a non-ASCII string to also exercise the UTF-8 path.
    candidates = [os.environ.get("MNEXUS_GHIDRA_TEST_BINARY", ""), "/bin/ls", "/usr/bin/true"]
    target = next((Path(p) for p in candidates if p and Path(p).is_file()), None)
    if target is None:
        pytest.skip("no test binary found; set MNEXUS_GHIDRA_TEST_BINARY")
    work = tmp_path / "work"
    work.mkdir()
    export = await engine.decompile_native_lib(target, lib_name="testbin", work_dir=work, timeout_s=900)
    assert export.ghidra_version.startswith("12.")
    assert export.functions
    assert list(work.iterdir()) == []
