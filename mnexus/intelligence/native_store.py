"""Native export cache — decompile once, answer many times.

Layout: ``<workspace>/<project_id>/ghidra/<sha256(lib)[:16]>.json``. The key is
the zip-internal path, so two ABIs of the same library never share an entry.
Every ``lib`` and project id is validated before it touches a path; a hostile
APK entry name is just a string until it passes ``safe_lib_path``.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import posixpath
import re
import tempfile
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Literal

from mnexus.engines.ghidra_export import NativeExport, export_from_dict, export_to_dict

_PROJECT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_locks: dict[tuple[str, str], asyncio.Lock] = {}

# A decompiled export can reach tens of MB; agents walk it function by function, so
# re-reading and re-parsing the file on every call is wasteful. Keep a few parsed
# exports in memory, keyed by file identity so a rewrite invalidates the entry.
MEMO_MAX = 4
_MEMO: OrderedDict[tuple[str, int, int, int], NativeExport] = OrderedDict()
_MEMO_LOCK = threading.Lock()


def safe_lib_path(lib: str) -> str:
    """Validate and normalise a zip-internal binary path, or raise ValueError."""
    if not lib or "\x00" in lib or "\\" in lib or lib.startswith("/"):
        raise ValueError(f"unsafe lib path: {lib!r}")
    parts = lib.split("/")
    if any(p == ".." or p == "." for p in parts if p):
        raise ValueError(f"unsafe lib path: {lib!r}")
    norm = posixpath.normpath(lib)
    if norm in ("", "."):
        raise ValueError(f"unsafe lib path: {lib!r}")
    return norm


def cache_path(workspace: Path, project_id: str, lib: str) -> Path:
    if not _PROJECT_ID.match(project_id):
        raise ValueError(f"unsafe project id: {project_id!r}")
    key = hashlib.sha256(safe_lib_path(lib).encode()).hexdigest()[:16]
    return workspace / project_id / "ghidra" / f"{key}.json"


def load_export(workspace: Path, project_id: str, lib: str) -> NativeExport | None:
    """The cached export, or None when absent, corrupt or from an incompatible schema."""
    path = cache_path(workspace, project_id, lib)
    try:
        st = path.stat()
    except OSError:
        return None
    key = (str(path), st.st_mtime_ns, st.st_size, st.st_ino)
    with _MEMO_LOCK:
        hit = _MEMO.get(key)
        if hit is not None:
            _MEMO.move_to_end(key)
            return hit
    try:
        export = export_from_dict(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError):
        return None
    with _MEMO_LOCK:
        for stale in [k for k in _MEMO if k[0] == key[0]]:
            del _MEMO[stale]
        _MEMO[key] = export
        while len(_MEMO) > MEMO_MAX:
            _MEMO.popitem(last=False)
    return export


def save_export(workspace: Path, project_id: str, lib: str, export: NativeExport) -> None:
    """Write atomically: temp file in the same directory, then rename."""
    path = cache_path(workspace, project_id, lib)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(export_to_dict(export), fh)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def decompile_state(workspace: Path, project_id: str, lib: str) -> Literal["ready", "none"]:
    return "ready" if load_export(workspace, project_id, lib) is not None else "none"


def lock_for(project_id: str, lib: str) -> asyncio.Lock:
    """One process-wide lock per (project, lib) so concurrent requests share one run."""
    return _locks.setdefault((project_id, safe_lib_path(lib)), asyncio.Lock())
