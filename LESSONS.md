# Lessons

Hard-won rules from the projects this kit grew out of: the Poker Night / FNV game work, and the Motorola ASTRO 25
and MOTOTRBO radio interoperability work (`open-astro-cps`, `open-mototrbo`, `xcmp-xnl-dissector`). The game and
radio targets look unrelated, but the reverse-engineering discipline is the same, and the radio projects learned
most of these the painful way.

## 1. Ground truth or it did not happen

The single most expensive failure mode across every project: **writing plausible findings in the confident voice of
measured ones.** The radio repos have a documented history of it — invented opcodes, an invented `0x05` SB9600 start
byte, a Microsoft Jet/Access database that was never there, fabricated partition addresses, a hardcoded RC4 master
key — all written as if disassembled, all later retracted once the real binaries were read. It cost weeks.

Rules that came out of it:

- Every claim traces to one of: a capture, a byte-offset reproducer, a decompiled function, or a passing test.
  If it traces to none of those, label it a guess, in the same sentence.
- When a static pass supersedes an earlier doc, say so at the top of the new doc and in the old one. Keep a
  retraction trail (`PROTOCOL_STATUS.md`, a correction notice atop the old file) so nobody re-discovers a dead claim.
- A periodic provenance audit pays for itself: take each "finding" and try to break it by internal contradiction,
  cross-reference, or missing evidence. `open-astro-cps/docs/PROVENANCE_AUDIT.md` is the model.
- **Watch for the "real symbol + fake offset" signature.** Hallucinated RE notes often pair a real DLL/class name
  (`NextGen10.dll`, `fhAdk10c.dll`) with an invented hex offset (`0x10017D8C`) to sound disassembled. Require a
  reproducible script, capture, or disassembly snippet for every offset.
- **Verify your own instrumentation before blaming the target.** During FNV `nv-rs` #1344 debugging, a "model name
  string read as an object pointer (`Came`/`Cave`)" theory turned out to be a double-dereference bug in our own
  `NV_LOCAL_MODEL_LOG` hook — not the engine. The real root cause was an environment mismatch (`d3d10warp.dll`
  failing the `ati*/nv*/ig*` shader-driver check).
- The same discipline is why the AI-naming job in this kit records a `confidence` per function and why `merge` can
  drop everything below `medium`: a guessed name must never be indistinguishable from a settled one.

## 2. Static-first intake, and the real names beat the guessed names

Before theorising about behaviour, read what shipped.

- **Get inside the installer without sudo.** InstallShield cabinets are not plain cabs — `7z`/`cabextract` refuse
  them ("Use unshield"). `unshield` builds in user space (`pip install --user cmake`, then cmake/make into
  `~/.local`), no admin. MSI/NSIS/Inno each have their own user-space extractor. Extract first; you usually get the
  whole installed tree without running the installer.
- **The PE import table is the module map.** `objdump -p` (or `dkit.pe`'s `imports`) on the main exe gives the real
  DLL topology for free. In the radio work this replaced eight invented DLL names (`A25Core.dll`, `A25Comm.dll`, …)
  with the actual ones (`RemoteProtocols01.dll` is the wire protocol, `cgIsh10c.dll` the codeplug schema). The real
  name is a better lead than any guess about what a module "should" be called.
- **`dkit.survey` exists because of this lesson:** architecture, packer, imports, PDB path, RTTI, engine and
  middleware fingerprints — all before a single function is read. Run it first, every time.
- **Strip DRM/packers and `(x86)` paths before Ghidra.** SteamStub (`.bind`) encrypts `.text` at rest (so tools
  like `nametables` cannot verify function entry points), and Ghidra's `analyzeHeadless` launcher breaks on
  `(x86)` in Steam install paths. Unpack first and copy to a clean `work/bin/` path.

## 3. Build an offline diff harness; byte-validate before you touch the target

The breakthrough in the radio read-protocol work was an **offline harness that replays a genuine capture against
your own implementation and diffs the bytes** — it became the regression test `test_virtual_radio_fidelity.py`. It
found two bugs no amount of staring could: a 248-byte read-ack MTU cap, and an absent-object NAK that had to fire
for instance 0 too. Result: 227/227 codeplug objects byte-perfect.

- If you have any genuine capture of the target behaving, turn it into a fixture and diff against it. Do not iterate
  against live hardware (or a live game session) when a recorded exchange will do — it is faster, deterministic, and
  safe.
- The same shape works for a decompiler pipeline: diff a re-run of `dkit.ghidra export` against the last export to
  see exactly which names and functions moved.

## 4. Free signal before expensive signal

- **Name everything you can for free before any AI or manual pass.** For games that is this kit's `regstubs`,
  `nametables`, `strnames`, `libtag`, plus RTTI vtable classes. For the radios it was the schema tables in
  `cgIsh10c.dll` and the string/field maps. Either way the AI (or your own time) is then spent only on the genuine
  unknowns. In the Poker Night run this cut the AI's junk-name rate from 100% to 18%.
- **Mark library/vendor-stack code and set it aside.** `libtag` tags statically linked Lua/zlib/STL/Oodle; the radio
  equivalent was isolating the generic serial/PPP stack (`RadioSerial10.dll`, the PPP primitives) from the
  radio-specific protocol. You do not need good names for code you did not write.
- **Never feed the AI a leading label.** Naming the game ("Poker Night at the Inventory") made the model stamp 6,494
  functions `ProcessInventoryItem`. Give it the engine and libraries, never the product name — the same way a
  protocol guess in a prompt would bias every field name after it.
- **Measure the run, then re-run only the measurably weak names.** `names.report` scores a run on junk rate and on
  *over-use* (how many functions share one name), because a leading-label cluster is not "junk" by regex — every
  name in it looks plausible on its own. Poker Night, 27,240 names, same model and hardware throughout:

  | | first pass | after the redo |
  |---|---|---|
  | junk | 5.7% | **3.4%** |
  | over-used (a name on >= 10 functions) | 58.4% | **45.1%** |
  | weak overall | 64.1% | **48.5%** |
  | worst single name | `ProcessInventoryItem` x2161 | `FreeResourceWrapper` x658 |

  **Then check what the duplicates actually are before trying to fix them.** The worst clusters here were not
  bad guesses at real functions: all 658 functions named `FreeResourceWrapper` are 29 bytes with **no callers**,
  and all 424 named `UpdateMemoryBlock` are exactly 68 bytes with none either - compiler-generated thunks that
  should never have been sent to a model. 5,307 of 27,240 named functions (19.5%) are under 64 bytes with no
  callers. Excluding them the run scores 43.6% weak rather than 48.4%, so they are worth about five points of
  the total and a fifth of the GPU time; `ainame --min-callers 1` drops them. Call-graph attribution cannot
  help here either - nothing calls them, so nothing reaches them.

  The redo moved 914 names junk->good and 200 good->junk, so keep the pre-redo file: a redo is not monotonic, and
  without the baseline you cannot tell. It stopped at 48.5% because `--redo 'inventory|item|unknown'` only re-ran
  the label cluster; the remaining over-use (`FreeResourceWrapper`, `UpdateMemoryBlock`) is a different problem —
  small wrapper functions that genuinely look alike with no caller context. Widen the regex, or give those
  functions more context, rather than expecting another pass at the same prompt to help.
- **Do not waste AI passes on compiler-generated `FUN_` leftovers.** On `momusdigital/fnv_decomp`, only **1 of 232**
  AI-named leftovers was useful — the rest were deleting destructors, thunks, and STL instantiations whose names
  come from their class/vtable, not their decompiled body.

## 5. Dissect protocols from captures, in a disposable viewer

The radio protocol work lives in Wireshark Lua dissectors (`xcmp-xnl-dissector/xnl.lua`, `xcmp.lua`,
`open-mototrbo/dissector`). Lessons that transfer to any wire or IPC format:

- Write the dissector against real captures and let the tool show you the fields; do not hand-decode hex.
- Length fields lie. The radios advertise full object length while truncating the payload at the MTU, and CPS does
  no continuation read. Always check an advertised length against the bytes actually present.
- A constant that looks like a key or UUID is often an artifact, not a secret: the `.cpg` "authorization UUID"
  header is the same `cde9c2bd…` in every file and means nothing; only a value pulled from a genuine device is real.

## 6. Clean-room and safety hygiene (do this even on a solo project)

The radio repos are clean-room by necessity, and the rules are good practice for any RE repo — they are why this
kit commits **no** game binaries, decompiler output, Ghidra projects, extracted data, or keys, and reads everything
from your own install at run time.

- **Never commit vendor binaries or raw decompiler dumps.** Keep clean-room specifications only — opcodes, offsets,
  CRC choices, JSON schemas, original code. `open-astro-cps` keeps `0` tracked vendor `.dll/.exe/.cab` and removed
  its raw `*_decomp.txt` files from git. (`.gitignore` here enforces the same.)
- **Specification separation.** Write the spec from the binary; implement from the spec; do not paste decompiler
  output into source. This is the 17 U.S.C. § 1201(f) interoperability posture, and it keeps the implementation
  genuinely independent. (Engineering hygiene, not legal advice.)
- **Only user-owned targets, user-supplied keys.** The kit is for your own installs and your own surplus hardware.
  Never circumvent a third party's encryption; configure keys the user already holds.
- **Gate the irreversible writes and default them off.** The radio flasher keeps RF-tuning partition `0x82`
  read-only, locks the serial/FLASHcode partition `0x81` behind an explicit `--unlock-81`, and blocks
  cross-flashing by default. Whenever this kit grows a repack/patch step, the destructive paths get the same
  treatment: off unless explicitly asked.

## 7. Cross-check against an independent implementation, and record what it contradicts

Formats reverse-engineered alone are inference until something else agrees. Reading
`LucasSaragosa/TelltaleToolLib` - a third-party C++ library for the Telltale Tool - against findings derived
only from the shipped binary (2026-12-03) checked eleven of them and broke one.

**Confirmed, independently:** CRC64 polynomial `0x42F0E1EBA9EA3693` with init 0, no final XOR, table-driven
MSB-first, over the name lowercased **ASCII-only** (their code ORs 0x20 only for 0x41..0x5A, so bytes >= 0x80
are untouched - a detail worth having). Raw deflate (`inflateInit2(..., -15)`). The magics `NCTT`, `ZCTT`,
`ECTT` and the lowercase `eCTT`/`zCTT` pair, the lowercase pair carrying an extra compression-library id of 0
or 1. `4ATT` as the on-disk inner magic. 28-byte entries sorted by hash. A 64 KB-paged name block with u16
page and u16 offset, and a u32 name-block size. A u32 block count followed by count+1 u64 offsets. Blowfish
with a non-standard P-array order for data blocks, whole 8-byte blocks only with the tail left in the clear.
Boolean properties written as 0x31 or 0x30 - the ASCII characters.

**Corrected by it:** an entry's size is a **u32 followed by a skipped u32**, not a u64. All 12,967 entries here
have zero in that second word, so a u64 read agreed by luck. Equivalent today, wrong in principle, now fixed.
Also: their writer pads the name block to whole pages *unconditionally*, so a block that is already an exact
multiple still gains a page - a case no shipped archive hits, which is exactly why it would have gone unnoticed.

**Contradicted by one source, then confirmed by another - the measurement stood:** TelltaleToolLib has no
"stored verbatim" path - the writer always
emits compressor output and the reader always inflates. But blocks 13112 and 15737 of
`CP_pc_Common_compressed` have a raw size of exactly `block_size` and **are not deflate streams**; treating
them as stored is the only reading under which the archive decodes at all. The likely explanation is scope:
that library targets games from The Wolf Among Us onward, and this is a 2026 Skunkape remaster. When an
independent implementation disagrees with a direct measurement of the shipped file, prefer the measurement and
write down the disagreement - do not quietly adopt the other side.

**Also learned, not previously known:** the meta-stream type table is `{u64 typeSymbolCrc, u32 versionCrc}`,
matching the 12-byte entries measured; meta sections are Header/Default/Debug/Async, which is the nesting layer
only partly decoded here; `MSV6` is the big-endian reading of the on-disk `6VSM`; older `TTA2`/`TTA3` archives
exist with 32-byte entries; and Oodle really is a ttarch2 compression option (codec 6, `oo2core_5_win64`),
which is why the game ships that DLL even though all seven of its archives are plain or deflate.

### Resolution, same day, from a second independent source

`blazebsc/ttmod`'s engine notes - a mod framework for Minecraft: Story Mode, whose container reader was checked
entry-for-entry against 174 installed archives - state plainly: **"a chunk whose stored size equals the window
size is stored raw."** So the disputed reading was right, and the first source simply lacked the path. Two
independent confirmations beat one contradiction, and the order they arrive in is not evidence.

That source also settled four more things at once:

- The word after an entry's size is the **preload size**, not padding. A field finally has a name.
- The block offset table holds **absolute file offsets**, and element 0 is the payload start rather than 0.
  Their note calls this "the offset trap": read as relative, the data still inflates *sometimes*, which is the
  worst possible failure mode. Our reader validates `offset[0] == header_end` and so was already right.
- The encrypted-Lua scheme is `LE` + `n`/`o`, Blowfish-ECB in 8-byte blocks with an **unencrypted tail**,
  under a **55-byte key** - and the key read out of Poker Night's own exe is **exactly 55 bytes**. A different
  game, the same scheme, the same key length: that is corroboration of the extraction, not just the layout.
- A resource may exist in **several archives**, and the engine takes the highest-priority copy. They found
  `bootTitle.lua` in six, and overriding only the lowest did nothing until all five higher-priority copies were
  handled. Any mod attempt here has to census every archive for the name first.

Worth noting in the other direction: their notes record that the script crypto **does not work** for Minecraft:
Story Mode, while ours decrypts all 124 Poker Night scripts to valid Lua 5.2 bytecode. Reading the key and the
S-boxes out of the target's own exe beats a per-game key table.

## 8. A missing tool is a task, not a verdict

Byte-matching sat blocked for a whole working session on "the original compiler is not installed", reported
each time as someone else's job. It was a twenty-minute task, and finishing it turned the first function from
DIFFERENT into byte-for-byte identical. Nothing about the C had been wrong; the compiler had.

What the stall actually cost: three `DIFFERENT` verdicts reported as if they said something about the
candidate source, when they only said the wrong compiler was in use.

How it was done, including the two failures, because both look like "it cannot be done" from the outside:

1. **Confirm the component exists before fighting the command.** The VS Installer's own catalog, under
   `C:\ProgramData\Microsoft\VisualStudio\Packages\_Instances\<id>\catalog.json`, lists every available
   component id. `Microsoft.VisualStudio.Component.VC.14.39.17.9.x86.x64` was there, which ruled out "this
   product cannot install that toolset" and pointed the blame back at the invocation.
2. **Exit 87 is a parameter problem, not a permission problem.** `--wait` or `--norestart` on
   `setup.exe modify` returns `ERROR_INVALID_PARAMETER`. Dropping both gave exit 0.
3. **PowerShell's `Start-Process -ArgumentList` does not quote an element containing spaces**, so an install
   path passed as its own array element is split into several arguments. Pass the whole command line as one
   string instead.
4. **Read the installer's log, not the exit code.** `%TEMP%\dd_installer_*.log` and `dd_setup_*.log` say what
   actually happened; the exit code says almost nothing.
5. **Elevation is a question to ask, not a wall.** `Start-Process -Verb RunAs` raises the UAC prompt for
   whoever is at the keyboard. If nobody is there, say so and ask - do not silently rewrite the plan around the
   gap.

The general rule: when a tool is missing, either get it, or say plainly which permission is needed and ask.
Quietly reclassifying the work as blocked is the one option that is always wrong, because it hides a cheap fix
behind a status update, and - worse - it leaves measurements standing that the missing tool invalidated.
