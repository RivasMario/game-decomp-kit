# Techniques

A catalogue of reverse-engineering techniques that have paid off across the game and radio projects, with when to
reach for each. `LESSONS.md` is the *why* and the war stories; this is the *what*, as a checklist for the next
target. Most apply to any compiled binary or wire protocol, not just the ones here.

## Intake (before reading any code)

| Technique | When | Tool here |
|---|---|---|
| Survey the binary: arch, packer/DRM, imports, PDB path, RTTI count, engine + middleware, data magics | Always, first | `dkit.survey` |
| Extract the installer in user space (InstallShield → `unshield`; MSI/NSIS/Inno have their own) | Target ships as an installer | build `unshield` into `~/.local`, no sudo |
| Read the PE import table for the real module topology | Deciding what each DLL/module does | `dkit.pe` `imports`, or `objdump -p` |
| Strip the packer before Ghidra (SteamStub → Steamless; UPX → `upx -d`) | `survey` flags a packer section | external |
| Check for a PDB path / Rich header to date the build and compiler | Sizing effort, picking FID databases | `dkit.pe` `pdb`, `rich` |

## Free names (before any AI or manual pass)

| Technique | Catches | Tool here |
|---|---|---|
| Registration-call scan (`lea name; lea func; call Register`) | Script bindings, console commands, reflection | `dkit.names.regstubs` |
| Name/function struct tables (`luaL_Reg`, command tables) | Standard-library and command dispatch tables | `dkit.names.nametables` |
| Names from assert/log/`__FUNCTION__`/`__FILE__` strings | Functions and source modules the build left in | `dkit.names.strnames` |
| Tag statically linked library code by signature strings, call graph, address islands | Lua/zlib/STL/CRT/Oodle you did not write | `dkit.names.libtag` |
| RTTI vtable → class map | Methods, class membership for the AI prompt | `ghidra_scripts/ExportVtables.java` |
| Library signature matching (Ghidra FunctionID / BSim) | Named library code, not just tagged | planned (`names.fid`) |

## Scripted games: find the layer the rules actually live in

Before spending a GPU-week naming native functions, check whether the game's rules are even in them.

| Technique | When | Tool here |
|---|---|---|
| Read the compiled script bytecode (header widths, protos, constants, line numbers) | The survey found a scripting runtime | `dkit.luac dump` / `dis` |
| Extract what each script calls by name (globals, methods, fields) | Mapping behaviour to the engine | `dkit.luac calls` |
| Join script globals to the native registration names | "which function does this action reach?" | `dkit.names.scriptmap` |

- **Native naming cannot label a rule that no native function implements.** Poker Night has 1,453 registered
  bindings and not one mentions a bet, a fold or a card: the rules are 124 compiled Lua scripts. The scripts
  define **520** globals of their own and call **369** native bindings, and that join is the real answer to
  "what runs when the player folds".
- Script bytecode carries the **original source paths and line numbers** - Poker Night's scripts name
  `c:/skunkape/projects/celebritypoker/_project/scripts/classes/pokerai.lua:51-59` - so you get the authors'
  own file and function layout for free, which no amount of native naming recovers.
- Take the widths from the bytecode header, never from the stock build: Telltale compile Lua 5.2 with
  `sizeof(lua_Number) == 4`, and a reader that assumes 8 silently misparses every number.

## AI naming (only the genuine unknowns)

- Feed the engine and libraries, never the product name — a leading label biases every name after it.
- Put free context in the prompt: known neighbour names, caller names, the vtable class, and retrieved similar
  examples (same class / shared callees / identifier Jaccard) — measured **18% → 58% useful** on `qwen2.5-coder:14b`.
- Work bottom-up through the call graph (iterative post-order DFS with memoization, not recursion) so callers see real
  callee names.
- Record a `confidence` per result; a guess must never look like a measured name. Merge with `--min-confidence`.
- **Size the context to the measured p95 of the work, not to the largest input.** `num_ctx` reserves a KV cache of
  that size for *every* request regardless of prompt length, and that reservation competes with model weights for
  VRAM. Profile the input distribution first, then run in size tiers (`--max-chars` / `--min-chars`), one context
  per tier. Measured on Poker Night: p50 was 150 tokens but every request reserved 8192, which spilled ~1GB of
  weights to CPU; dropping the bulk tier to `num_ctx 2048` made the model fully resident and went
  **1,181 → 4,067 functions/hour (3.4×)** with the same model and identical prompts.
- Check the server's own limits before adding workers — `OLLAMA_NUM_PARALLEL=1` serializes requests, so extra
  shards buy nothing until it is raised.
- Re-run the junk (generic or leading-label names) with the better context; junk rate dropped 100% → 18% this way.

## Protocol / data-format work

- Write a dissector against real captures (Wireshark Lua); let the tool show fields, do not hand-decode hex.
- Build an **offline diff harness**: replay a genuine capture against your implementation and diff bytes. It becomes
  the regression test and finds bugs that reading cannot (MTU caps, absent-object NAKs).
- Distrust length fields — check advertised length against bytes actually present.
- Distrust constants that look like keys/UUIDs — often a fixed artifact, not a secret. Only a value from a genuine
  device/file is real.

### Container formats: start from the file's own uncompressed sibling, then read the writer

Order that cracked Telltale's ttarch2 in an afternoon, after a day of being blocked on the wrong guess:

1. **Look for a variant that skips the hard step.** The game shipped `NCTT` (plain) beside `ECTT`; the plain one
   gave the entire directory layout with no crypto and no decompressor. Decode that first and the hard container
   is then only a stream problem.
2. **Solve the base offset by expected content, not by arithmetic.** Sweeping candidate base offsets and scoring
   "how many entries start with the same 4-byte magic" found it exactly (43/43 `FSB5`) in one pass; guessing at
   alignment had not.
3. **Read the writer, not just the reader.** The writer (`0x14014eb80`) spelled out the header field order and,
   decisively, `magic = (encrypted ? 'ECTT' : 'ZCTT') + compressed * 0x20` — which is what identified the magics
   as a flag set rather than four formats, and said compression happens *before* encryption. The reader confirmed
   it with `(magic + 0xababbcbb) & 0xffffffdf == 0` for the encrypted pair.
4. **A failed decode on one block out of thousands is a stored block, not a broken parser.** Two of 23,386 blocks
   had a raw size exactly equal to the block size: the writer stores a block that deflate would not shrink.
5. **Field names from a single sample lie.** `u32 = 0x10000` read as a version number for six archives; the
   seventh had `0x50000` and it was the name-block size all along. Equally, a `u16` that is 0 in every entry of
   the small archives was the name block's page index. Check every "constant" against the largest sample you have.
6. **Decode by arithmetic, then read lazily.** Because every block but the last inflates to exactly `block_size`,
   a file maps to a block range, so an 866 MB archive lists in 0.9 s instead of inflating 1.5 GB.

## Proving it: how the established projects verify, and which applies here

Everything above produces names and structure. None of it proves semantics. These are the strategies the Fallout
projects use, what each one costs, and what it is good for.

| Strategy | Used by | Proves | Cost |
|---|---|---|---|
| **Byte-matching decompilation** | `momusdigital/fnv_decomp`, `momusdigital/f3_decomp` | A function, exactly | Very high, per function |
| **Per-address translation, then run it** | `slaterain/nv-rs` | Behaviour, in aggregate | Whole-engine project |
| **Reverse-engineered header library** | `CommonLibF4`, `CommonLibNV` | Types, by agreement | Shared, ongoing |
| **Version-independent address IDs** | Address Library (Fallout 4, 76) | Nothing, but keeps names alive across patches | Moderate, one-off |

- **Byte-matching is the only proof.** Write the C++, compile it with the original toolchain and flags, diff the
  bytes against the shipped function; a match means the semantics are right, not merely plausible. `dkit.match`
  does this (`orig` / `try`), reading the candidate's `.text` straight out of the COFF object. Two hard
  requirements: the original compiler (take the build number from `dkit.survey`'s Rich header) and the original
  flags, which you find by iterating. It does not mask relocations, so a function with calls differs in exactly
  those operand bytes.
- **Know what "complete" costs before promising it.** The New Vegas decompilation reports every in-scope
  function matched: **70,611 functions, 11,537,067 bytes**, against the Steam 1.4.0.525 build. That is the scale
  of a finished byte-matching project, and it was done by a community over years, with AI assistance.
- **Transfer across titles that share an engine.** The Fallout 3 project (PC 1.7.0.3) started much of its code
  from New Vegas's already-matched functions, because the engines are the same lineage. Check for a sibling
  target before starting from nothing: the Telltale Tool ships in many games, so a function matched or named in
  one is a candidate in the next. This is the single biggest multiplier available.
- **An address library keeps your work alive across patches.** Fallout 4 and 76 publish stable IDs that map to
  per-build offsets, so a plugin survives a game update; the generator is what builds the mapping. New Vegas and
  Fallout 3 have none and use plain image-relative offsets, which is viable only because those builds are frozen.
  Anything targeting a game that still ships patches wants byte-pattern signatures per named function rather
  than raw addresses. **Not implemented in this kit** - it is the obvious next capability.
- **A shared RE'd header library is the collaborative form of `dkit.names.metaclasses`.** CommonLibF4 and
  CommonLibNV are hand-curated class definitions that mods compile against. Where the engine registers its own
  classes, extract them (exact, free) rather than curating by hand; where it does not, curation is the only way.

### Verifying without any of that

What was actually available on Poker Night, in the order it was worth doing:

1. **Hash the names you recovered and look for them in the shipped data.** Telltale key resources and classes by
   CRC64-ECMA of the lowercased name, which all 12,967 archive entries confirm; hashing the class names found in
   the registration code then located 147 of them inside the `.prop` meta-streams. The data agreeing with the
   code is real evidence.
2. **Audit for internal consistency.** Member offsets must fall inside the class size and not collide; 13 of 202
   classes failed that and are therefore suspect extractions rather than facts.
3. **Check whether runtime tracing is even possible before planning around it.** Capture the debug channel
   (`tools/dbgwin.py`) and look: this build's only `OutputDebugString` call is inside an ATL constructor, and
   `Lua_Print` is a stub that drops its argument, so there is nothing to trace. A shipping build often has its
   logging compiled out, and the scripts calling `IsToolBuild` 45 times say so up front.

## Applying results back

- Apply names + comments into the project, touching only unknown (`FUN_*`) functions; keep a `replace` mode so
  better names can be applied again later. (`ghidra_scripts/ApplyNames.java`)
- Re-run the export and diff against the previous one to see exactly what moved.

## Discipline (every project)

- Ground truth or it did not happen: every claim traces to a capture, offset, decompiled function, or test.
- Static pass supersedes speculation; leave a retraction trail when it does.
- Verify your own debug/logging hooks before blaming the target (a double-deref in custom logging looked like an
  engine pointer bug in `nv-rs` #1344).
- On Linux USB hardware targets, block `ModemManager` with a `udev` rule before capturing or probing (`open-mototrbo`).
- Clean-room: no vendor binaries or raw decompiler dumps in git — specs and original code only. Read targets from
  the user's own install at run time.
- Gate irreversible writes and default them off.
