// Apply LLM suggestions from JSONL back into the program.
// Line format: {"addr":"00401000","name":"Foo","comment":"...","locals":{"local_10":"count"}}
// Only touches functions still named FUN_* (never overwrites RTTI/imported/user names). With "replace" it also
// replaces names an earlier run set (source ANALYSIS), so better names can be applied again.
// Args: <names.jsonl> [replace]
//@category decomp-kit
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.DuplicateNameException;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.Iterator;
import java.util.regex.Pattern;

public class ApplyNames extends GhidraScript {

	private static final Pattern IDENT = Pattern.compile("[A-Za-z_][A-Za-z0-9_]{1,80}");

	@Override
	public void run() throws Exception {
		File in = new File(getScriptArgs()[0]);
		boolean replace = getScriptArgs().length > 1 && getScriptArgs()[1].equals("replace");
		DecompInterface di = new DecompInterface();
		di.openProgram(currentProgram);
		int renamed = 0, vars = 0, skipped = 0;
		try (BufferedReader br = new BufferedReader(
				new InputStreamReader(new FileInputStream(in), StandardCharsets.UTF_8))) {
			String line;
			while ((line = br.readLine()) != null && !monitor.isCancelled()) {
				JsonObject o;
				try {
					o = JsonParser.parseString(line).getAsJsonObject();
				}
				catch (Exception e) {
					skipped++;
					continue;
				}
				Function f = getFunctionAt(toAddr(o.get("addr").getAsString()));
				SourceType src = f == null ? null : f.getSymbol().getSource();
				if (f == null || !(src == SourceType.DEFAULT || replace && src == SourceType.ANALYSIS)) {
					skipped++;
					continue;
				}

				String name = o.has("name") ? o.get("name").getAsString() : "";
				if (IDENT.matcher(name).matches() && !name.startsWith("FUN_")) {
					try {
						f.setName(name, SourceType.ANALYSIS);
					}
					catch (DuplicateNameException e) {
						f.setName(name + "_" + f.getEntryPoint(), SourceType.ANALYSIS);
					}
					renamed++;
				}
				if (o.has("comment") && !o.get("comment").getAsString().isBlank()) {
					f.setComment("[dkit] " + o.get("comment").getAsString());
				}

				if (!o.has("locals") || !o.get("locals").isJsonObject()) continue;
				JsonObject locals = o.getAsJsonObject("locals");
				if (locals.size() == 0) continue;
				DecompileResults r = di.decompileFunction(f, 60, monitor);
				HighFunction hf = r.getHighFunction();
				if (hf == null) continue;
				Iterator<HighSymbol> syms = hf.getLocalSymbolMap().getSymbols();
				while (syms.hasNext()) {
					HighSymbol s = syms.next();
					JsonElement nn = locals.get(s.getName());
					if (nn == null || !IDENT.matcher(nn.getAsString()).matches()) continue;
					try {
						HighFunctionDBUtil.updateDBVariable(s, nn.getAsString(), null,
							SourceType.ANALYSIS);
						vars++;
					}
					catch (Exception e) {
						// name clash inside the function; keep the default name
					}
				}
			}
		}
		finally {
			di.dispose();
		}
		println("renamed " + renamed + " functions, " + vars + " variables, skipped " + skipped);
	}
}
