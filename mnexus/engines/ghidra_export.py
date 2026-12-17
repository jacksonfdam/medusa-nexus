"""Native export schema — what the Ghidra post-script hands back, parsed and bounded.

Pure data + parsing, no I/O. The post-script writes JSON in the shape of
``parse_export``'s input; the cache stores ``export_to_dict`` output. Caps keep
a 50 MB blob from turning one MCP response into a novel.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

MAX_FUNCTIONS = 2000
MAX_DECOMPILED_CHARS = 20_000
_TRUNC_MARK = "\n/* … truncated … */"


@dataclass(frozen=True)
class NativeFunction:
    name: str
    address: str
    decompiled: str
    callers: tuple[str, ...]
    callees: tuple[str, ...]


@dataclass(frozen=True)
class NativeString:
    value: str
    address: str
    xrefs: tuple[str, ...]


@dataclass(frozen=True)
class NativeExport:
    lib: str
    ghidra_version: str
    functions: tuple[NativeFunction, ...]
    strings: tuple[NativeString, ...]
    imports: tuple[str, ...]
    note: str = ""


def _need(d: dict[str, Any], key: str, kind: type | tuple[type, ...]) -> Any:
    if not isinstance(d, dict) or key not in d:
        raise ValueError(f"native export missing key: {key}")
    val = d[key]
    if not isinstance(val, kind):
        raise ValueError(f"native export key {key!r} has wrong type: {type(val).__name__}")
    return val


def _strs(seq: Any, what: str) -> tuple[str, ...]:
    if not isinstance(seq, (list, tuple)) or not all(isinstance(s, str) for s in seq):
        raise ValueError(f"native export {what} must be a list of strings")
    return tuple(seq)


def parse_export(raw: dict[str, Any]) -> NativeExport:
    """Validate the post-script JSON and build a bounded NativeExport."""
    return _build(raw, cap=True)


def _build(raw: dict[str, Any], *, cap: bool) -> NativeExport:
    lib = _need(raw, "lib", str)
    version = _need(raw, "ghidra_version", str)
    raw_funcs = _need(raw, "functions", list)
    raw_strings = _need(raw, "strings", list)
    imports = _strs(_need(raw, "imports", list), "imports")

    notes: list[str] = []
    script_note = raw.get("note") if isinstance(raw, dict) else None
    if isinstance(script_note, str) and script_note:
        notes.append(script_note)
    if cap and len(raw_funcs) > MAX_FUNCTIONS:
        notes.append(f"truncated to {MAX_FUNCTIONS} of {len(raw_funcs)} functions")
        raw_funcs = raw_funcs[:MAX_FUNCTIONS]

    clipped = 0
    funcs: list[NativeFunction] = []
    for f in raw_funcs:
        body = _need(f, "decompiled", str)
        if cap and len(body) > MAX_DECOMPILED_CHARS:
            body = body[:MAX_DECOMPILED_CHARS] + _TRUNC_MARK
            clipped += 1
        funcs.append(NativeFunction(
            name=_need(f, "name", str),
            address=_need(f, "address", str),
            decompiled=body,
            callers=_strs(_need(f, "callers", list), "callers"),
            callees=_strs(_need(f, "callees", list), "callees"),
        ))
    if clipped:
        notes.append(f"truncated decompiled text of {clipped} function(s)")

    strings = tuple(
        NativeString(
            value=_need(s, "value", str),
            address=_need(s, "address", str),
            xrefs=_strs(_need(s, "xrefs", list), "xrefs"),
        )
        for s in raw_strings
    )

    if cap and not funcs:
        notes.append("no functions recovered — the binary looks stripped or packed")

    return NativeExport(
        lib=lib, ghidra_version=version, functions=tuple(funcs),
        strings=strings, imports=imports, note="; ".join(notes),
    )


def search_functions(export: NativeExport, query: str, limit: int = 50) -> list[NativeFunction]:
    """Case-insensitive substring match on function name or decompiled body."""
    q = query.lower()
    if not q:
        return []
    out: list[NativeFunction] = []
    for f in export.functions:
        if q in f.name.lower() or q in f.decompiled.lower():
            out.append(f)
            if len(out) >= limit:
                break
    return out


def export_to_dict(e: NativeExport) -> dict[str, Any]:
    return {
        "lib": e.lib,
        "ghidra_version": e.ghidra_version,
        "functions": [
            {"name": f.name, "address": f.address, "decompiled": f.decompiled,
             "callers": list(f.callers), "callees": list(f.callees)}
            for f in e.functions
        ],
        "strings": [
            {"value": s.value, "address": s.address, "xrefs": list(s.xrefs)}
            for s in e.strings
        ],
        "imports": list(e.imports),
        "note": e.note,
    }


def export_from_dict(d: dict[str, Any]) -> NativeExport:
    """Inverse of ``export_to_dict``. No re-capping — cached data is already bounded."""
    built = _build(d, cap=False)
    return NativeExport(
        lib=built.lib, ghidra_version=built.ghidra_version, functions=built.functions,
        strings=built.strings, imports=built.imports, note=str(d.get("note", "")),
    )
