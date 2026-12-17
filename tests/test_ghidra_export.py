"""Ghidra native export schema: parse, cap, search, cache roundtrip."""

from __future__ import annotations

import pytest

from mnexus.engines.ghidra_export import (
    MAX_DECOMPILED_CHARS,
    MAX_FUNCTIONS,
    export_from_dict,
    export_to_dict,
    parse_export,
    search_functions,
)

RAW = {
    "lib": "lib/arm64-v8a/libx.so",
    "ghidra_version": "12.2",
    "functions": [
        {
            "name": "Java_com_a_B_enc",
            "address": "00101000",
            "decompiled": "void f(){}",
            "callers": [],
            "callees": ["AES_encrypt"],
        }
    ],
    "strings": [{"value": "https://x.test", "address": "00102000", "xrefs": ["00101010"]}],
    "imports": ["AES_encrypt"],
}


def test_parse_export_roundtrip() -> None:
    e = parse_export(RAW)
    assert e.functions[0].callees == ("AES_encrypt",)
    assert export_from_dict(export_to_dict(e)) == e


def test_parse_export_rejects_missing_key() -> None:
    with pytest.raises(ValueError, match="missing key"):
        parse_export({"lib": "x"})


def test_parse_export_rejects_wrong_type() -> None:
    with pytest.raises(ValueError, match="wrong type"):
        parse_export(dict(RAW, functions="not-a-list"))


def test_parse_export_caps_function_count_and_text() -> None:
    funcs = [dict(RAW["functions"][0], name=f"f{i}") for i in range(MAX_FUNCTIONS + 5)]
    funcs[0]["decompiled"] = "x" * (MAX_DECOMPILED_CHARS + 10)
    e = parse_export(dict(RAW, functions=funcs))
    assert len(e.functions) == MAX_FUNCTIONS
    assert len(e.functions[0].decompiled) <= MAX_DECOMPILED_CHARS + 40
    assert "truncated" in e.note


def test_empty_functions_is_valid_with_note() -> None:
    e = parse_export(dict(RAW, functions=[]))
    assert e.functions == ()
    assert "stripped" in e.note or "packed" in e.note


def test_search_functions_matches_name_and_body() -> None:
    funcs = [
        dict(RAW["functions"][0]),
        dict(RAW["functions"][0], name="other", decompiled="calls AES_encrypt(x)"),
    ]
    e = parse_export(dict(RAW, functions=funcs))
    assert {f.name for f in search_functions(e, "aes_encrypt")} == {"other"}
    assert search_functions(e, "java_com")[0].name == "Java_com_a_B_enc"
    assert search_functions(e, "nothing-here") == []


def test_search_functions_respects_limit() -> None:
    funcs = [dict(RAW["functions"][0], name=f"fn{i}") for i in range(10)]
    e = parse_export(dict(RAW, functions=funcs))
    assert len(search_functions(e, "fn", limit=3)) == 3


def test_truncated_export_survives_cache_roundtrip_unchanged() -> None:
    funcs = [dict(RAW["functions"][0], decompiled="y" * (MAX_DECOMPILED_CHARS + 10))]
    e = parse_export(dict(RAW, functions=funcs))
    assert export_from_dict(export_to_dict(e)) == e


def test_script_note_is_kept_in_the_export() -> None:
    e = parse_export(dict(RAW, note="stopped after 120 functions (time budget)"))
    assert "time budget" in e.note
    assert "stopped after 120 functions" in export_from_dict(export_to_dict(e)).note
