// Export decompiled C for every function to JSONL (one object per line).
// Args: <out.jsonl> [unnamed]   "unnamed" = only functions still named FUN_*.
//@category decomp-kit
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.symbol.SourceType;

import java.io.*;
import java.util.Set;

public class ExportDecomp extends GhidraScript {

	private static String esc(String s) {
		StringBuilder b = new StringBuilder(s.length() + 16);
		for (char ch : s.toCharArray()) {
			switch (ch) {
				case '"': b.append("\\\""); break;
				case '\\': b.append("\\\\"); break;
				case '\n': b.append("\\n"); break;
				case '\r': break;
				case '\t': b.append("\\t"); break;
				default:
					if (ch < 0x20) b.append(String.format("\\u%04x", (int) ch));
					else b.append(ch);
			}
		}
		return b.toString();
	}

	private String names(Set<Function> fs, int max) {
		StringBuilder b = new StringBuilder("[");
		int n = 0;
		for (Function f : fs) {
			if (n++ >= max) break;
			if (n > 1) b.append(',');
			b.append('"').append(esc(f.getName(true))).append('"');
		}
		return b.append(']').toString();
	}

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		File out = new File(args.length > 0 ? args[0] : "decomp.jsonl");
		boolean onlyUnnamed = args.length > 1 && args[1].equals("unnamed");

		DecompInterface di = new DecompInterface();
		di.openProgram(currentProgram);
		int done = 0, failed = 0;
		try (PrintWriter pw = new PrintWriter(new BufferedWriter(
				new OutputStreamWriter(new FileOutputStream(out), "UTF-8")))) {
			FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
			while (it.hasNext() && !monitor.isCancelled()) {
				Function f = it.next();
				if (f.isThunk() || f.isExternal()) continue;
				boolean unnamed = f.getSymbol().getSource() == SourceType.DEFAULT;
				if (onlyUnnamed && !unnamed) continue;
				DecompileResults r = di.decompileFunction(f, 60, monitor);
				if (!r.decompileCompleted() || r.getDecompiledFunction() == null) {
					failed++;
					continue;
				}
				pw.println("{\"addr\":\"" + f.getEntryPoint() + "\""
					+ ",\"name\":\"" + esc(f.getName(true)) + "\""
					+ ",\"unnamed\":" + unnamed
					+ ",\"size\":" + f.getBody().getNumAddresses()
					+ ",\"callers\":" + names(f.getCallingFunctions(monitor), 8)
					+ ",\"callees\":" + names(f.getCalledFunctions(monitor), 24)
					+ ",\"c\":\"" + esc(r.getDecompiledFunction().getC()) + "\"}");
				if (++done % 1000 == 0) println("exported " + done);
			}
		}
		finally {
			di.dispose();
		}
		println("exported " + done + " functions, " + failed + " failed -> " + out);
	}
}
