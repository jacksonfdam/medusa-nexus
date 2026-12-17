// Ghidra post-script: dump one program's functions, strings and imports as JSON.
//
// @category MedusaNexus
//
// Run by GhidraEngine.build_headless_command:
//   analyzeHeadless <dir> mnexus -import <bin> -postScript ExportNative.java <out.json> <budget_s> -deleteProject
//
// Why Java and not Python: headless Python scripts need either the Jython provider
// or PyGhidra's own launcher, and which one a 12.x install offers varies. A Java
// script compiles on the fly under any headless launch (the JDK is already a hard
// requirement) and handles non-ASCII strings natively.
//
// Never run inside real Ghidra by the authors of this file's first version: the
// gated integration test (tests/test_ghidra_integration.py) is the proof.

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.TreeSet;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.util.DefinedDataIterator;

public class ExportNative extends GhidraScript {

    // Keep in sync with mnexus/engines/ghidra_export.py (a test pins MAX_FUNCTIONS).
    static final int MAX_FUNCTIONS = 2000;
    static final int MAX_STRINGS = 5000;
    static final int MAX_STRING_CHARS = 500;
    static final int DECOMPILE_TIMEOUT_S = 30;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        File out = new File(args[0]);
        long budgetMs = Long.parseLong(args[1]) * 1000L;
        long start = System.currentTimeMillis();

        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        StringBuilder sb = new StringBuilder(1 << 20);
        sb.append("{\"lib\":").append(q(currentProgram.getName()));
        sb.append(",\"ghidra_version\":").append(q(String.valueOf(Application.getApplicationVersion())));

        // ── functions ──
        sb.append(",\"functions\":[");
        int count = 0;
        String note = "";
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            if (f.isExternal()) {
                continue;
            }
            if (count >= MAX_FUNCTIONS) {
                note = "stopped at " + MAX_FUNCTIONS + " functions (cap)";
                break;
            }
            if (monitor.isCancelled() || System.currentTimeMillis() - start > budgetMs) {
                note = "stopped after " + count + " functions (time budget)";
                break;
            }
            String text = "";
            DecompileResults res = decomp.decompileFunction(f, DECOMPILE_TIMEOUT_S, monitor);
            if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                text = res.getDecompiledFunction().getC();
            }
            if (count > 0) {
                sb.append(',');
            }
            sb.append("{\"name\":").append(q(f.getName()));
            sb.append(",\"address\":").append(q(f.getEntryPoint().toString()));
            sb.append(",\"decompiled\":").append(q(text));
            sb.append(",\"callers\":").append(names(f.getCallingFunctions(monitor)));
            sb.append(",\"callees\":").append(names(f.getCalledFunctions(monitor)));
            sb.append('}');
            count++;
        }
        sb.append(']');

        // ── strings ──
        sb.append(",\"strings\":[");
        int sc = 0;
        for (Data d : DefinedDataIterator.definedStrings(currentProgram)) {
            if (sc >= MAX_STRINGS || monitor.isCancelled()) {
                break;
            }
            Object v = d.getValue();
            String s = v == null ? "" : v.toString();
            if (s.length() > MAX_STRING_CHARS) {
                s = s.substring(0, MAX_STRING_CHARS);
            }
            if (sc > 0) {
                sb.append(',');
            }
            sb.append("{\"value\":").append(q(s));
            sb.append(",\"address\":").append(q(d.getAddress().toString()));
            sb.append(",\"xrefs\":[");
            boolean first = true;
            for (Reference r : getReferencesTo(d.getAddress())) {
                if (!first) {
                    sb.append(',');
                }
                sb.append(q(r.getFromAddress().toString()));
                first = false;
            }
            sb.append("]}");
            sc++;
        }
        sb.append(']');

        // ── imports ──
        Set<String> imports = new TreeSet<>();
        for (Symbol s : currentProgram.getSymbolTable().getExternalSymbols()) {
            imports.add(s.getName());
        }
        sb.append(",\"imports\":[");
        boolean firstImport = true;
        for (String s : imports) {
            if (!firstImport) {
                sb.append(',');
            }
            sb.append(q(s));
            firstImport = false;
        }
        sb.append(']');

        if (!note.isEmpty()) {
            sb.append(",\"note\":").append(q(note));
        }
        sb.append('}');

        try (Writer w = new OutputStreamWriter(new FileOutputStream(out), StandardCharsets.UTF_8)) {
            w.write(sb.toString());
        }
    }

    private static String names(Set<Function> fns) {
        Set<String> sorted = new TreeSet<>();
        for (Function f : fns) {
            sorted.add(f.getName());
        }
        StringBuilder b = new StringBuilder("[");
        boolean first = true;
        for (String n : sorted) {
            if (!first) {
                b.append(',');
            }
            b.append(q(n));
            first = false;
        }
        return b.append(']').toString();
    }

    /** JSON string literal. Non-ASCII passes through (the file is written as UTF-8). */
    private static String q(String s) {
        StringBuilder b = new StringBuilder(s.length() + 2).append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':  b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n");  break;
                case '\r': b.append("\\r");  break;
                case '\t': b.append("\\t");  break;
                default:
                    if (c < 0x20) {
                        b.append(String.format("\\u%04x", (int) c));
                    } else {
                        b.append(c);
                    }
            }
        }
        return b.append('"').toString();
    }
}
