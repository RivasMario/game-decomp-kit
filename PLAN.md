# Plan

Rewritten 2026-12-04, now that the original compiler is installed and the first function matches byte for byte.
`LESSONS.md` holds the measured numbers behind the decisions and `TECHNIQUES.md` the catalogue of methods.
Current target: Poker Night at the Inventory Remastered (Telltale Tool, x64, D3D11, Lua 5.2).

## The order of work

**Extract what the binary states -> transfer from a sibling title -> prove it by byte-matching -> ask a model
only for the residue.** Set 2026-12-03 after mass AI naming plateaued; byte-matching is now the active front
because the compiler that built the game is finally in place.

## Done

| | Result |
|---|---|
| ttarch2 read | All 7 archives, 12,967 entries. `NCTT` plain, `ZCTT`/`ECTT` deflate (+Blowfish for E), a block stored raw when it equals the window size |
| ttarch2 write | `pack` reproduces all three NCTT archives **byte for byte** |
| Cross-validation | Checked against `LucasSaragosa/TelltaleToolLib` and `blazebsc/ttmod` (the latter verified across 174 archives). Eleven findings confirmed, one corrected (size is u32 + preload u32), one contradiction resolved in our favour |
| Name hash | CRC64-ECMA `0x42F0E1EBA9EA3693`, init 0, no final XOR, ASCII-lowercased: **12,967/12,967**, and the constant confirmed in their source |
| Lua | 124 scripts decrypted; `luac` recovers 1,277/1,337 function names and 5,865 locals from shipped debug info |
| Script -> engine | `scriptmap`: 369 native bindings driven by the scripts, 520 globals defined by them |
| Metaclasses | 1,199 classes with sizes, 204 registrars, 1,216 members, 846 exact offsets; 147 class names found in the shipped `.prop` data |
| Applied in Ghidra | **26,868 functions renamed**, 1,179 structures with 846 named fields |
| Provenance | `usage`: 11,855 functions attributed (39.5%), 4,737 with exact class membership |
| Signatures | `sigs`: 1,413 unique of 1,786; 0 false positives against an unrelated binary |
| Properties | `msv6` read + `set-bool`; windowed mode works (parked) |
| Residual model pass | 6,900 addresses re-named: 66.3% -> 41.6% weak on those; corpus 43.6% -> **38.6%** excluding orphans |
| **Compiler** | **MSVC 14.39.33519 installed and verified** - a trivial exe built with `-vcvars_ver=14.39` carries Rich build `33523`, the game's dominant build |
| **First match** | **`0x14009dc00`, 16 bytes, byte for byte identical** at `-O2 -GS-` and `-O1 -GS-` |

## Next, in order

1. **Re-run every pre-toolset result.** Any `DIFFERENT` recorded before 14.39 existed is meaningless: the same
   candidate that now matches produced `and`/`or` on memory under 14.53 where the original uses a register temp
   with `bts`. Nothing from before the toolset should be believed.
2. **First tranche run 2026-12-04: 5 of 60 matched byte for byte.** `match gen` writes a candidate per
   target straight from the decompiled C - Ghidra's type names mapped to plain C, its warning comments
   dropped, the function renamed, `DAT_*` globals declared `extern` - and rejects a body using the
   decompiler's helper intrinsics (`CONCAT*`, `SUB*`, `ZEXT*`) or unrecoverable storage (`in_*`, `unaff_*`)
   rather than guessing at it.

       60 targets: matched 5, differs 38, build-failed 17   (6 rejected before the run)
       matched: 140040bc0 14009dc00 1400b0a30 1400b0c50 1400b0d10

   Declaring the globals took build-failed from 33 to 17 but did not add matches, and that is expected: the
   bytes referencing a global hold a **RIP-relative displacement, which the mask does not cover**, so a
   function touching one lands as `differs` even when the code is right. Masking those needs a length-aware
   decoder, and that is the single change that would most raise the match rate.

   The 17 remaining build failures are the next cheap win - read the compiler error per candidate rather than
   guessing, as the first 33 were `DAT_*` and said so plainly.
3. **Then the tier we assert as exact** - the ~1,785 registration stubs and class registrars. Matching those
   proves the names being published, which is the whole point of doing this rather than more naming. Expect
   relocations there (they call), so `relocs` is the realistic best verdict for most.
4. **Keep the ledger honest.** One row per function with status and flags. `matched` / `relocs` / `differs` /
   `build-failed` / `no-candidate`. Progress is that file, not an impression.
5. **Cross-title transfer** when a second Telltale Tool title is installed: `survey` both, diff the Rich
   headers, then `sigs find`. A shared compiler build means the bindings, registrars and structures port
   wholesale - how `f3_decomp` bootstrapped off `fnv_decomp`, and the biggest multiplier available.
6. **Mod loading.** Whole-archive replacement is the route: `ttmod`'s `CreateFileW` hook cannot reach inside an
   open archive handle, and `pack` already writes a valid NCTT archive. Untested, and it needs the game's
   install touched, so it waits for someone to be at the keyboard. Note `ttmod`'s lesson first: a resource can
   live in several archives and the engine takes the highest-priority copy, so census every archive for the
   name before trying to override it.

## Calibration facts for matching

- **Pin the toolset.** `dkit.match --toolset 14.39`. Without it `find_cl` takes the newest installed toolset,
  which is never what a match wants.
- **Flags:** `-O2 -GS-` and `-O1 -GS-` both reproduce the calibration function; `-Os` does not (57 bytes,
  unoptimised shape). Pass `-O2` not `/O2`: an MSYS shell rewrites a lone `/O2` into `C:/Program Files/Git/O2`
  and `cl` then silently compiles unoptimised.
- **A match proves semantics, not authorship.** A bitfield-struct variant of the calibration function also
  matches byte for byte, so at small sizes several source forms are indistinguishable.
- **Relocations are masked, not matched.** A `rel32` call or jump target and anything the base-relocation table
  covers are wildcarded, so a correct function containing calls lands as `relocs` rather than `matched`.
  Self-tested on `Lua_Print`: 12 of 37 bytes masked, exactly the three operands.
- **Total matching is rejected.** The New Vegas project reached 70,611 functions and 11,537,067 bytes over
  years of community work; nothing here needs that.

## The install, since it cost two attempts

Elevated, and this exact form:

    setup.exe modify --installPath "C:\Program Files\Microsoft Visual Studio\18\Enterprise" --add Microsoft.VisualStudio.Component.VC.14.39.17.9.x86.x64 --passive

`--wait` or `--norestart` makes it exit **87** (ERROR_INVALID_PARAMETER), and PowerShell's
`Start-Process -ArgumentList` does **not** quote an element containing spaces, so an install path passed as its
own array element gets split. The component is `Microsoft.VisualStudio.Component.VC.14.39.17.9.x86.x64` and it
is in the VS 18.12.1 catalog.

## Parked

- **Windowed mode: solved**, `msv6 set-bool prefs.prop Windowed true`. The window comes up 1936x1100 on a
  1920x1080 screen, so it sits slightly off-screen; fixing that needs an int32 setter and the
  `ScreenResolution` key, whose type is unknown and which no decompiled function references.
- **`crashcatch`.** Unusable against this game: launching under it hung start-up, attaching froze the game once
  the engine began throwing, and killing it left the game frozen because there is no `DebugActiveProcessStop`
  path. Needs a clean detach and an exception filter first.
- **MSV6 nesting.** The `PropertySet` layer is read well enough to add a property; `TelltaleToolLib` names the
  sections Header/Default/Debug/Async, which would finish it.

## Rejected, with the reason

- **Runtime tracing of this build.** No logging: the only `OutputDebugString` call is inside an ATL
  constructor and `Lua_Print` drops its argument. Confirmed by capturing the debug channel for 55 seconds -
  only Steamworks spoke.
- **The `_resdesc` override theory.** A loose `_resdesc` containing only an unguarded `error(...)` does not
  stop the game starting; `resdesc` is not a string in the exe; and renaming the shipped
  `_resdesc_50_Common.lua` away changes nothing. Vestigial in this build - though `ttmod` reports they *are*
  consumed in Minecraft: Story Mode, so this is generation-specific.
- **`Windowed` in `persistent.prop`.** Sound write, wrong file: that one holds progress, not preferences.
- **More parallel AI workers.** `OLLAMA_NUM_PARALLEL=1` serialises them; the measured 1.27x was pipeline
  overlap.

## Things that will bite

- **The startup crash is intermittent and environmental** - `0xC0000005` on about 2 of 3 launches with files
  byte-identical to baseline. Retry before concluding anything, and never read a crash after an edit as
  evidence the edit caused it.
- **Measure the same population on both sides.** The residual pass looked like a regression at 51.6% weak
  against a 43.6% baseline, until the comparison was redone on its own 6,900 addresses: 66.3% -> 41.6%.
- **`regstubs` misses at least one registration mechanism.** `RegisterSetDescription` is in the exe but not
  among its 1,633 names. The binding list is a floor, not a census.
- **Virtual dispatch truncates the call graph.** `usage` saturates at 14.7% from script anchors; the RTTI
  vtable export is what lifts it to 39.5%.
- **MSV6 bools are ASCII `'0'`/`'1'`**, not 0x00/0x01.
- **Writing Windows paths through Python string literals.** `\18` is an octal escape and silently becomes a
  control character - it has corrupted this file three times. Build such strings with `chr(92)` or verify with
  `cat -v`, never by eye.
