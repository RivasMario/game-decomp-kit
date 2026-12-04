// Create structures from a reflective engine's own class/member table (dkit.names.metaclasses output).
// Line format: {"class":"LightInstance","size":432,"members":[{"name":"mColor","offset":208}, ...]}
// Field names and offsets are the engine's own, so the decompiler starts showing real member names instead of
// +0xd0. Types are unknown, so each field gets an undefined of the width up to the next member - the name and
// the offset are the value here, not the type.
// Existing structures are left alone unless "replace" is passed. Args: <metaclasses.jsonl> [replace]
//@category decomp-kit
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.Undefined1DataType;
import ghidra.program.model.data.Undefined2DataType;
import ghidra.program.model.data.Undefined4DataType;
import ghidra.program.model.data.Undefined8DataType;
import ghidra.program.model.data.ArrayDataType;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.regex.Pattern;

public class ApplyStructs extends GhidraScript {

	private static final Pattern IDENT = Pattern.compile("[A-Za-z_][A-Za-z0-9_]{0,120}");
	private static final CategoryPath CAT = new CategoryPath("/dkit");

	/** An undefined of exactly this width where one exists, else an array of bytes. */
	private DataType filler(int width) {
		switch (width) {
			case 1:
				return new Undefined1DataType();
			case 2:
				return new Undefined2DataType();
			case 4:
				return new Undefined4DataType();
			case 8:
				return new Undefined8DataType();
			default:
				return new ArrayDataType(new Undefined1DataType(), width, 1);
		}
	}

	@Override
	public void run() throws Exception {
		File in = new File(getScriptArgs()[0]);
		boolean replace = getScriptArgs().length > 1 && getScriptArgs()[1].equals("replace");
		DataTypeManager dtm = currentProgram.getDataTypeManager();
		int made = 0, fields = 0, skippedExisting = 0, skippedBad = 0;

		try (BufferedReader br = new BufferedReader(
				new InputStreamReader(new FileInputStream(in), StandardCharsets.UTF_8))) {
			String line;
			while ((line = br.readLine()) != null && !monitor.isCancelled()) {
				JsonObject o;
				try {
					o = JsonParser.parseString(line).getAsJsonObject();
				}
				catch (Exception e) {
					skippedBad++;
					continue;
				}
				if (!o.has("class") || o.get("size").isJsonNull()) {
					skippedBad++;
					continue;
				}
				// A record dkit.names.metaclasses flagged suspect has a size/member pairing it does not
				// trust - a member outside the class, two at one offset, or an enum carrying members.
				// Building a structure from one puts a wrong size and wrong fields into the program, which
				// is worse than having no structure for that class at all.
				if (o.has("suspect") && o.get("suspect").isJsonArray()
						&& o.getAsJsonArray("suspect").size() > 0) {
					skippedBad++;
					continue;
				}
				// template and nested names are not identifiers; fold them the same way the names file does
				String name = o.get("class").getAsString().replaceAll("[^A-Za-z0-9_]", "_")
						.replaceAll("_+", "_").replaceAll("^_|_$", "");
				int size = o.get("size").getAsInt();
				if (!IDENT.matcher(name).matches() || size <= 0 || size > 0x10000) {
					skippedBad++;
					continue;
				}
				if (dtm.getDataType(CAT, name) != null && !replace) {
					skippedExisting++;
					continue;
				}

				// members in offset order, so each one's width can run up to the next
				List<int[]> at = new ArrayList<>();
				List<String> nm = new ArrayList<>();
				JsonArray mem = o.has("members") ? o.getAsJsonArray("members") : new JsonArray();
				List<JsonObject> ms = new ArrayList<>();
				for (JsonElement e : mem) {
					JsonObject m = e.getAsJsonObject();
					if (!m.get("offset").isJsonNull() && m.get("offset").getAsInt() < size) {
						ms.add(m);
					}
				}
				Collections.sort(ms, Comparator.comparingInt(m -> m.get("offset").getAsInt()));
				for (JsonObject m : ms) {
					at.add(new int[] { m.get("offset").getAsInt() });
					nm.add(m.get("name").getAsString());
				}

				StructureDataType s = new StructureDataType(CAT, name, size, dtm);
				for (int i = 0; i < ms.size(); i++) {
					int off = at.get(i)[0];
					int next = i + 1 < ms.size() ? at.get(i + 1)[0] : size;
					int width = Math.max(1, Math.min(next - off, size - off));
					if (width > 8) width = 8;   // do not swallow a gap; just label the head of the field
					try {
						s.replaceAtOffset(off, filler(width), width, nm.get(i), null);
						fields++;
					}
					catch (Exception e) {
						// overlapping or out-of-range member; leave that slot undefined
					}
				}
				dtm.addDataType(s, DataTypeConflictHandler.REPLACE_HANDLER);
				made++;
			}
		}
		println("created " + made + " structures with " + fields + " named fields; skipped "
			+ skippedExisting + " existing, " + skippedBad + " unusable");
	}
}
