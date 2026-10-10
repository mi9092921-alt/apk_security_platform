import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.util.task.ConsoleTaskMonitor;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;

/**
 * DecompileDump — dumps the decompiled C source of every function in the
 * current program to a single <outputDir>/decompiled.c file, one section
 * per function:
 *
 *   // ==== function: <name> @ <entry> ====
 *
 * Complements DecompileMarker (which records function names only) when a
 * real source-level decompilation is wanted, e.g. for an app owner
 * reviewing their own binary. Per-function decompilation is capped at 30s
 * so one pathological function cannot stall the whole dump.
 */
public class DecompileDump extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outputDir = (args != null && args.length > 0) ? args[0] : ".";
        File dir = new File(outputDir);
        dir.mkdirs();
        File out = new File(dir, "decompiled.c");

        DecompInterface di = new DecompInterface();
        di.openProgram(currentProgram);
        ConsoleTaskMonitor monitor = new ConsoleTaskMonitor();

        int dumped = 0;
        int failed = 0;
        PrintWriter pw = new PrintWriter(new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(out), "UTF-8")));
        pw.println("// decompiled by DecompileDump from " + currentProgram.getName());
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        while (it.hasNext()) {
            Function fn = it.next();
            if (fn.isExternal() || fn.isThunk()) {
                continue;
            }
            pw.println("// ==== function: " + fn.getName() + " @ " + fn.getEntryPoint() + " ====");
            try {
                DecompileResults res = di.decompileFunction(fn, 30, monitor);
                if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                    pw.println(res.getDecompiledFunction().getC());
                    dumped++;
                } else {
                    pw.println("// decompilation failed for this function");
                    failed++;
                }
            } catch (Exception e) {
                pw.println("// decompilation exception: " + e);
                failed++;
            }
            pw.println();
            if (monitor.isCancelled()) {
                break;
            }
        }
        pw.close();
        di.dispose();
        // GHIDRA_SCRIPT_COMPLETE is the runner's POST_SCRIPT_COMPLETION_MARKER
        // (§9.1 joint validation) — must appear literally in script.log.
        println("GHIDRA_SCRIPT_COMPLETE dumped=" + dumped + " failed=" + failed);
    }
}
