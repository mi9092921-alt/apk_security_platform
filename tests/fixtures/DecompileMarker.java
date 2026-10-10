import ghidra.app.script.GhidraScript;
import java.io.File;
import java.io.PrintWriter;

public class DecompileMarker extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outputDir = (args != null && args.length > 0) ? args[0] : ".";
        File dir = new File(outputDir);
        dir.mkdirs();
        File out = new File(dir, "decompiled.json");

        ghidra.program.model.listing.FunctionManager fm = currentProgram.getFunctionManager();
        int fnCount = fm.getFunctionCount();

        StringBuilder names = new StringBuilder();
        boolean first = true;
        // Function names Ghidra identified via control-flow analysis — this
        // works even on STRIPPED binaries with no .symtab, which is exactly
        // what makes this independent evidence rather than a re-read of
        // elf_analyzer's dynamic_symbols (which only sees exported .dynsym
        // entries, not internal statically-linked functions Ghidra can
        // still locate by analyzing branch/call instructions).
        for (ghidra.program.model.listing.Function fn : fm.getFunctions(true)) {
            String name = fn.getName();
            if (name == null || name.isEmpty()) continue;
            if (!first) names.append(",");
            names.append("\"").append(name.replace("\\", "\\\\").replace("\"", "\\\"")).append("\"");
            first = false;
        }

        try (PrintWriter pw = new PrintWriter(out)) {
            pw.println("{\"function_count\": " + fnCount
                + ", \"program\": \"" + currentProgram.getName().replace("\"", "\\\"") + "\""
                + ", \"function_names\": [" + names.toString() + "]}");
        }
        println("GHIDRA_SCRIPT_COMPLETE");
    }
}
