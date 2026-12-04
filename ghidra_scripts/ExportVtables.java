// Export which classes' vtables list each function, from the RTTI analyzer's vftable labels.
// Args: <out.jsonl>. One line per (function, class, slot): {"addr","class","slot"}.
//@category decomp-kit
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;

import java.io.*;

public class ExportVtables extends GhidraScript {

	@Override
	public void run() throws Exception {
		String out = getScriptArgs()[0];
		int tables = 0, rows = 0;
		try (PrintWriter w = new PrintWriter(new OutputStreamWriter(new FileOutputStream(out), "UTF-8"))) {
			SymbolIterator it = currentProgram.getSymbolTable().getAllSymbols(true);
			while (it.hasNext() && !monitor.isCancelled()) {
				Symbol s = it.next();
				if (!s.getName().contains("vftable")) continue;
				String cls = s.getParentNamespace().getName(true).replace("\\", "\\\\").replace("\"", "\\\"");
				tables++;
				Address a = s.getAddress();
				for (int slot = 0; slot < 512; slot++) {
					Address p = a.add(slot * 8L);
					if (slot > 0 && currentProgram.getSymbolTable().getPrimarySymbol(p) != null) break;
					long v = getLong(p);
					Address t = toAddr(v);
					MemoryBlock b = getMemoryBlock(t);
					if (b == null || !b.isExecute()) break;
					Function f = getFunctionAt(t);
					if (f == null) f = createFunction(t, null);
					if (f == null) break;
					w.println("{\"addr\":\"" + t + "\",\"class\":\"" + cls + "\",\"slot\":" + slot + "}");
					rows++;
				}
			}
		}
		println("vftables " + tables + ", entries " + rows);
	}
}
