"""Per-project cache for native exports: path safety, ABI isolation, atomic writes."""

from __future__ import annotations

from pathlib import Path

import pytest

from mnexus.engines.ghidra_export import NativeExport, NativeFunction
from mnexus.intelligence.native_store import (
    cache_path,
    decompile_state,
    load_export,
    lock_for,
    safe_lib_path,
    save_export,
)

EXPORT = NativeExport(
    lib="lib/a/x.so",
    ghidra_version="12.2",
    functions=(NativeFunction("f", "00101000", "void f(){}", (), ("g",)),),
    strings=(),
    imports=("g",),
)


@pytest.mark.parametrize(
    "bad", ["", "/etc/passwd", "../../x", "lib/../../x", "a\\b", "a\x00b", "lib/./../x"]
)
def test_safe_lib_path_rejects(bad: str) -> None:
    with pytest.raises(ValueError, match="lib"):
        safe_lib_path(bad)


def test_safe_lib_path_normalises_good_paths() -> None:
    assert safe_lib_path("lib//arm64-v8a/libx.so") == "lib/arm64-v8a/libx.so"


def test_cache_path_rejects_traversal(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="lib"):
        cache_path(tmp_path, "PRJ-1", "../../x")


def test_cache_path_rejects_traversal_in_project_id(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="project"):
        cache_path(tmp_path, "../evil", "lib/a/x.so")


def test_abis_do_not_collide(tmp_path: Path) -> None:
    a = cache_path(tmp_path, "PRJ-1", "lib/arm64-v8a/libx.so")
    b = cache_path(tmp_path, "PRJ-1", "lib/armeabi-v7a/libx.so")
    assert a != b
    assert a.parent == b.parent == tmp_path / "PRJ-1" / "ghidra"


def test_save_then_load_roundtrip_and_state(tmp_path: Path) -> None:
    assert decompile_state(tmp_path, "PRJ-1", "lib/a/x.so") == "none"
    save_export(tmp_path, "PRJ-1", "lib/a/x.so", EXPORT)
    assert load_export(tmp_path, "PRJ-1", "lib/a/x.so") == EXPORT
    assert decompile_state(tmp_path, "PRJ-1", "lib/a/x.so") == "ready"


def test_save_leaves_no_temp_files(tmp_path: Path) -> None:
    save_export(tmp_path, "PRJ-1", "lib/a/x.so", EXPORT)
    names = [p.name for p in (tmp_path / "PRJ-1" / "ghidra").iterdir()]
    assert len(names) == 1
    assert names[0].endswith(".json")


def test_corrupt_cache_reads_as_none(tmp_path: Path) -> None:
    path = cache_path(tmp_path, "PRJ-1", "lib/a/x.so")
    path.parent.mkdir(parents=True)
    path.write_text("{not json")
    assert load_export(tmp_path, "PRJ-1", "lib/a/x.so") is None
    assert decompile_state(tmp_path, "PRJ-1", "lib/a/x.so") == "none"


def test_schema_mismatch_cache_reads_as_none(tmp_path: Path) -> None:
    path = cache_path(tmp_path, "PRJ-1", "lib/a/x.so")
    path.parent.mkdir(parents=True)
    path.write_text('{"lib": "x"}')
    assert load_export(tmp_path, "PRJ-1", "lib/a/x.so") is None


def test_lock_for_same_key_is_same_lock() -> None:
    assert lock_for("P", "l") is lock_for("P", "l")
    assert lock_for("P", "l") is not lock_for("P", "m")


def test_load_export_is_memoised_until_the_file_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mnexus.intelligence import native_store

    parses: list[int] = []
    real = native_store.export_from_dict

    def counting(d):  # type: ignore[no-untyped-def]
        parses.append(1)
        return real(d)

    monkeypatch.setattr(native_store, "export_from_dict", counting)
    save_export(tmp_path, "PRJ-1", "lib/a/x.so", EXPORT)
    assert load_export(tmp_path, "PRJ-1", "lib/a/x.so") == EXPORT
    assert load_export(tmp_path, "PRJ-1", "lib/a/x.so") == EXPORT
    assert len(parses) == 1  # second read came from memory

    bigger = NativeExport(
        lib="lib/a/x.so", ghidra_version="12.2", functions=EXPORT.functions * 3,
        strings=(), imports=("g",),
    )
    save_export(tmp_path, "PRJ-1", "lib/a/x.so", bigger)
    assert load_export(tmp_path, "PRJ-1", "lib/a/x.so") == bigger
    assert len(parses) == 2  # changed file invalidated the memo


def test_memo_is_bounded(tmp_path: Path) -> None:
    from mnexus.intelligence import native_store

    for i in range(native_store.MEMO_MAX + 5):
        save_export(tmp_path, "PRJ-1", f"lib/a/x{i}.so", EXPORT)
        load_export(tmp_path, "PRJ-1", f"lib/a/x{i}.so")
    assert len(native_store._MEMO) <= native_store.MEMO_MAX
