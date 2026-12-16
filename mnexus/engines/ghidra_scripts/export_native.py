# Ghidra post-script: dump one program's functions, strings and imports as JSON.
#
# @category MedusaNexus
#
# Usage (set up by GhidraEngine.build_headless_command):
#   analyzeHeadless <dir> <proj> -import <bin> -postScript export_native.py <out.json> -deleteProject
#
# Language choice: PyGhidra-style Python (Ghidra 12's scripting default). This
# file runs INSIDE Ghidra, not under the project's interpreter, and it has only
# been proven against the JSON schema in mnexus/engines/ghidra_export.py by the
# gated integration test. If the 12.2 headless install cannot run Python
# scripts, port this to Java and keep the -postScript argument contract
# (first script arg = output path) unchanged.
#
# Names like currentProgram, monitor and getScriptArgs are injected by Ghidra.

import json

from ghidra.app.decompiler import DecompInterface
from ghidra.framework import Application
from ghidra.program.util import DefinedDataIterator

MAX_FUNCTIONS = 5000          # hard stop; the parser caps again at 2000
DECOMPILE_TIMEOUT_S = 30      # per function
MAX_STRINGS = 5000


def _names(funcs):
    return sorted({f.getName() for f in funcs})


def main():
    out_path = getScriptArgs()[0]  # noqa: F821 — injected by Ghidra
    program = currentProgram       # noqa: F821

    decomp = DecompInterface()
    decomp.openProgram(program)

    functions = []
    for func in program.getFunctionManager().getFunctions(True):
        if func.isExternal() or len(functions) >= MAX_FUNCTIONS:
            continue
        text = ""
        res = decomp.decompileFunction(func, DECOMPILE_TIMEOUT_S, monitor)  # noqa: F821
        if res is not None and res.decompileCompleted():
            text = res.getDecompiledFunction().getC()
        functions.append({
            "name": func.getName(),
            "address": str(func.getEntryPoint()),
            "decompiled": text,
            "callers": _names(func.getCallingFunctions(monitor)),  # noqa: F821
            "callees": _names(func.getCalledFunctions(monitor)),   # noqa: F821
        })

    strings = []
    for data in DefinedDataIterator.definedStrings(program):
        if len(strings) >= MAX_STRINGS:
            break
        xrefs = [str(r.getFromAddress()) for r in getReferencesTo(data.getAddress())]  # noqa: F821
        strings.append({
            "value": str(data.getValue()),
            "address": str(data.getAddress()),
            "xrefs": xrefs,
        })

    imports = sorted({
        s.getName() for s in program.getSymbolTable().getExternalSymbols()
    })

    with open(out_path, "w") as fh:
        json.dump({
            "lib": program.getName(),
            "ghidra_version": str(Application.getApplicationVersion()),
            "functions": functions,
            "strings": strings,
            "imports": imports,
        }, fh)


main()
