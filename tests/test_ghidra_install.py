"""Ghidra install inspection: real version + Java floor for Ghidra 12.2."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from mnexus.config import NexusConfig
from mnexus.engines import ghidra_engine
from mnexus.engines.ghidra_engine import GhidraEngine
from mnexus.engines.ghidra_install import (
    GHIDRA_MIN_JAVA,
    ghidra_version,
    parse_java_major,
)


def _fake_install(root: Path, version: str = "12.2") -> Path:
    props = root / "Ghidra" / "application.properties"
    props.parent.mkdir(parents=True)
    props.write_text(f"application.name=Ghidra\napplication.version={version}\n")
    headless = root / "support" / "analyzeHeadless"
    headless.parent.mkdir(parents=True)
    headless.write_text("#!/bin/sh\n")
    return root


def test_min_java_is_25() -> None:
    assert GHIDRA_MIN_JAVA == 25


def test_ghidra_version_reads_application_properties(tmp_path: Path) -> None:
    props = tmp_path / "Ghidra" / "application.properties"
    props.parent.mkdir(parents=True)
    props.write_text("application.name=Ghidra\napplication.version=12.2\n")
    assert ghidra_version(tmp_path) == "12.2"


def test_ghidra_version_missing_file_is_none(tmp_path: Path) -> None:
    assert ghidra_version(tmp_path) is None


@pytest.mark.parametrize(
    ("text", "major"),
    [
        ('openjdk version "25.0.4" 2026-07-21 LTS', 25),
        ('openjdk version "17.0.9" 2023-10-17', 17),
        ('java version "1.8.0_391"', 8),
        ("garbage", None),
    ],
)
def test_parse_java_major(text: str, major: int | None) -> None:
    assert parse_java_major(text) == major


async def test_health_check_reports_real_version_and_old_java(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install = _fake_install(tmp_path)

    async def old_java(java_bin: str = "java") -> int:
        return 17

    monkeypatch.setattr(ghidra_engine, "java_major", old_java)
    status = await GhidraEngine(NexusConfig(ghidra_path=install)).health_check()
    assert status.installed is False
    assert status.version == "12.2"
    assert "java" in status.message.lower()
    assert "25" in status.message


async def test_health_check_ready_with_java_25(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install = _fake_install(tmp_path)

    async def new_java(java_bin: str = "java") -> int:
        return 25

    monkeypatch.setattr(ghidra_engine, "java_major", new_java)
    status = await GhidraEngine(NexusConfig(ghidra_path=install)).health_check()
    assert status.installed is True
    assert status.version == "12.2"


async def test_java_major_timeout_kills_the_process(tmp_path: Path) -> None:
    import contextlib
    import os
    import signal

    from mnexus.engines.ghidra_install import java_major

    pidfile = tmp_path / "java.pid"
    fake = tmp_path / "fakejava"
    fake.write_text(f"#!/bin/sh\necho $$ > {pidfile}\nexec sleep 300\n")
    fake.chmod(0o755)
    pid = 0
    try:
        assert await java_major(str(fake), timeout_s=1.5) is None
        pid = int(pidfile.read_text())
        gone = False
        for _ in range(60):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                gone = True
                break
            await asyncio.sleep(0.05)
        assert gone, "hung java -version was left running"
    finally:
        if pid:
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)
