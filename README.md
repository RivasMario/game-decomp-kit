# decomp-kit

A shared toolkit for studying and modding PC games: survey a game, analyze it with Ghidra headless, get every name
that can be had without an AI, then let the home AI name the rest and apply it all back.

Game projects (`poker-decomp`, `fnv-decomp`, ...) keep their own notes and engine findings, and use this kit for the
common steps. Nothing game-derived lives here: no game files, decompiler output, Ghidra projects, extracted data or
keys. Tools read what they need from your own install at run time.

Pure Python 3.10+ with no dependencies, plus Ghidra 11+ (12.2 tested) for the `ghidra` steps.

## Pipeline

```
python -m dkit.survey  "<game dir>"                                # 1. what is it?
python -m dkit.ghidra  analyze <game.exe> work                     # 2. Ghidra import + analysis (hours on big exes)
python -m dkit.ghidra  export  work                                #    work/out/decomp.jsonl, vtables.jsonl
python -m dkit.names.regstubs   work/bin/<exe> work/out/regstubs.jsonl     # 3. free names (seconds each)
python -m dkit.names.nametables work/bin/<exe> work/out/nametables.jsonl
python -m dkit.names.strnames   work/out/decomp.jsonl work/out/strnames.jsonl
python -m dkit.names.libtag     work/out/decomp.jsonl work/out/libtag.jsonl --seed work/out/nametables.jsonl:lua
#                                                                   4. home AI names the rest (overnight)
python -m dkit.names.merge work/out/names.jsonl work/out/regstubs.jsonl:Lua_ work/out/nametables.jsonl \
    work/out/strnames.jsonl <ai results.jsonl> --libtags work/out/libtag.jsonl --vtables work/out/vtables.jsonl
python -m dkit.ghidra  apply work work/out/names.jsonl [--replace] # 5. names + comments into the Ghidra project
```

Keep `work/` outside any repo (or in a game repo's ignored folder).

## Tools

| Step | Tool | What it does |
|---|---|---|
| 1 | `dkit.survey` | Arch, sections, DRM/packers (SteamStub, Themida, VMProtect, Denuvo hints), renderer, PDB path, compiler (Rich header), RTTI class count, Lua version, engine and middleware fingerprints (Unreal, Unity, Gamebryo, Source, Telltale, FMOD, Wwise, Havok, Bink, Oodle, Steamworks, ...), data files by type with their magic |
| 2 | `dkit.ghidra` | `analyze` / `export` / `apply` wrappers around `analyzeHeadless`; copies the exe first (the launcher breaks on `(x86)` paths) |
| 2 | `ghidra_scripts/ExportDecomp.java` | One JSON line per function: addr, name, unnamed, size, callers, callees, decompiled C |
| 2 | `ghidra_scripts/ExportVtables.java` | Function to class map from the RTTI vftable labels |
| 5 | `ghidra_scripts/ApplyNames.java` | Names, comments and local variable names in; only touches `FUN_*` (or earlier kit names with `replace`) |
| 3 | `dkit.names.regstubs` | x64 registration calls: `lea "Name"; lea func; call Register`. Finds the register function itself |
| 3 | `dkit.names.nametables` | `{name, ..., function}` struct arrays in data: `luaL_Reg`, console command tables, script bindings (x86 and x64) |
| 3 | `dkit.names.strnames` | `Class::Method` / `FuncName:` strings and `__FILE__` modules |
| 3 | `dkit.names.libtag` | Marks statically linked library code (Lua, zlib, STL, CRT, FMOD, Havok, ...) by signature strings, call graph and address islands |
| 5 | `dkit.names.merge` | All sources into one file, strongest first; library tags and vtable classes become comments |
| - | `dkit.pe` | Small PE reader the tools share |
| - | `dkit.engines.telltale.ttlua` | Decrypts Telltale `\x1bLEo` Lua (key and S-boxes read from the exe) |
| - | `dkit.engines.telltale.ttarch2` | Reads `ECTT` ttarch2 containers (header + Oodle-page layout); `dump-job` emits sections for the Oodle helper |
| - | `dkit.engines.telltale.oodle` | `OodleLZ_Decompress` via ctypes; runs where `oo2core` loads (x64/x86), decompresses a `dump-job` offline |

## Results so far

| Game | regstubs | nametables | strnames | libtag |
|---|---|---|---|---|
| Poker Night at the Inventory Remastered (x64) | 1,453 (all Lua bindings, exact match with the hand-made scanner) | 142 (Lua standard library) | 38 names, 14 modules | 607 functions (Lua 569, STL 25, ...) |
| Fallout: New Vegas (x86, SteamStub) | x64 only | 898 (640 console/script commands, 242 script events, Havok) | - | - |

On an exe with encrypted code (SteamStub) `nametables` can't check that a pointer is a function start, so it
also reports some Havok reflection fields; `ApplyNames` ignores addresses that are not function entries.

## Lessons

[`LOCAL_AI.md`](LOCAL_AI.md) is the measured limits of the homelab AI box and the escalation ladder that keeps paid
tokens down to the few thousand functions that need them — read it before sending anything to a paid API.
[`TECHNIQUES.md`](TECHNIQUES.md) is the reusable technique checklist for the next target; [`LESSONS.md`](LESSONS.md)
is the full write-up and the war stories, drawn from both the game work and the Motorola radio interoperability
projects (`open-astro-cps`, `open-mototrbo`, `xcmp-xnl-dissector`). The short version:

- **Ground truth or it did not happen.** Never write a guess in the voice of a measured finding; every claim traces
  to a capture, offset, decompiled function or test. (The `confidence` field and `merge --min-confidence` enforce
  this.)
- **Static-first intake.** Extract the installer (InstallShield needs `unshield`, builds in user space, no sudo),
  then read the real module topology from the PE import table before theorising. `dkit.survey` does this.
- **Byte-validate with an offline diff harness.** Replay a genuine capture against your implementation; it finds
  bugs staring never will.
- **Free names first, no leading labels.** Name all you can for free, tag library/vendor code, and never put the
  product name in an AI prompt ("Poker Night at the Inventory" → 6,494 bogus `ProcessInventoryItem`s). Junk rate
  100% → 18%.
- **Clean-room and safety hygiene.** No vendor binaries or raw decompiler dumps in git; specs only; user-owned
  targets only; gate every irreversible write and default it off.

## Next

- `ainame`: the overnight naming job made generic (no game name, bottom-up through the call graph, junk detector
  with automatic redo, retrieval examples).
- Real library signatures: build Ghidra FunctionID databases for Lua 5.1/5.2/5.3 and zlib with MSVC, so library
  code is named, not only tagged.
- Quality report per pass; a job queue on the Proxmox host; more engine plug-ins (Telltale ttarch2, Gamebryo BSA/NIF).
