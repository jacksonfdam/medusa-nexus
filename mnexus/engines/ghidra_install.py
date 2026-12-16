"""Ghidra install inspection — what is really on disk, and can Java carry it.

`health_check` used to answer "headless" and call it a version. Ghidra 12.2
refuses to start on anything below JDK 25, so the answer now comes from the
install's own properties file and from `java -version`.
"""

from __future__ import annotations

import asyncio
import re
from pathlib import Path

# Ghidra 12.2 requires JDK 25 or later to run.
GHIDRA_MIN_JAVA: int = 25

_VERSION_LINE = re.compile(r"^application\.version\s*=\s*(\S+)\s*$", re.MULTILINE)
_JAVA_VERSION = re.compile(r'version\s+"(\d+)(?:\.(\d+))?')


def ghidra_version(install: Path) -> str | None:
    """Read ``application.version`` from ``<install>/Ghidra/application.properties``."""
    props = install / "Ghidra" / "application.properties"
    try:
        text = props.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    m = _VERSION_LINE.search(text)
    return m.group(1) if m else None


def parse_java_major(text: str) -> int | None:
    """Major Java version from ``java -version`` output (handles the legacy ``1.8`` scheme)."""
    m = _JAVA_VERSION.search(text)
    if not m:
        return None
    major = int(m.group(1))
    if major == 1 and m.group(2):
        return int(m.group(2))
    return major


async def java_major(java_bin: str = "java") -> int | None:
    """Run ``java -version`` (it prints to stderr) and return the major version, or None."""
    try:
        proc = await asyncio.create_subprocess_exec(
            java_bin, "-version",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
    except (OSError, asyncio.TimeoutError):
        return None
    return parse_java_major(out.decode("utf-8", errors="replace"))
