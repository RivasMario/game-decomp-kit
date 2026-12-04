"""Join a game's compiled scripts to its native bindings: which engine function each script actually drives.

  python -m dkit.names.scriptmap <script dir> <names.jsonl> [--prefix Lua_] [--glob '*.lua']
                                 [--out scriptmap.jsonl] [--per-script] [--top N]

`names.jsonl` is any {addr, name} file - normally the registration-stub output of `dkit.names.regstubs`, whose
names are the engine's own. `--prefix` is how a native binding's name relates to the global a script sees:
Telltale register `Lua_AudioPlay` for the Lua global `AudioPlay`, so the default strips `Lua_`.

This is the step that makes a scripted game legible. Native naming cannot label a game rule when no native
function implements one - in Poker Night not one of 1,453 bindings mentions a bet, a fold or a card, because
the rules are 124 compiled Lua scripts. Those scripts, though, call the engine constantly, so the join says
exactly which native function a script reaches for and how often.

Output lines: {"global", "addr", "name", "uses", "scripts": [...]} for every global that resolves, so an
address gained from a script can be fed straight back to `dkit.names.merge` and into Ghidra.
"""
import argparse
import collections
import glob
import json
import os

from ..luac import collect_calls, load


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("scripts", help="directory of compiled scripts (decrypted, with the \\x1bLua signature)")
    ap.add_argument("names", help="jsonl of {addr, name} native bindings")
    ap.add_argument("--prefix", default="Lua_", help="native-name prefix a script global does not have")
    ap.add_argument("--glob", default="*.lua")
    ap.add_argument("--out", help="write the join as jsonl")
    ap.add_argument("--per-script", action="store_true", help="also list each script's engine calls")
    ap.add_argument("--top", type=int, default=20)
    a = ap.parse_args()

    bind = {}
    with open(a.names, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                r = json.loads(line)
                if r.get("name"):
                    bind[r["name"]] = r["addr"]

    uses = collections.Counter()
    where = collections.defaultdict(set)
    defined = set()
    failed = []
    files = sorted(glob.glob(os.path.join(a.scripts, a.glob)))
    for path in files:
        base = os.path.basename(path)
        try:
            _, root = load(path)
        except Exception as e:                      # a stray non-bytecode file in the directory
            failed.append((base, str(e)))
            continue
        calls = collect_calls(root)
        defined |= set(calls["globals_written"])
        for g, n in calls["globals_read"].items():
            uses[g] += n
            where[g].add(base)

    resolved = {g: bind[a.prefix + g] for g in uses if a.prefix + g in bind}
    print(f"{len(files) - len(failed)} of {len(files)} scripts parsed; {len(uses)} globals read, "
          f"{len(resolved)} resolve to a native binding, {len(defined)} defined by the scripts themselves")
    for base, err in failed[:5]:
        print(f"  skipped {base}: {err}")

    for g, _ in sorted(((g, uses[g]) for g in resolved), key=lambda t: -t[1])[:a.top]:
        print(f"  {uses[g]:>5}  {g:<34} {resolved[g]}  ({len(where[g])} scripts)")

    if a.per_script:
        by_script = collections.defaultdict(list)
        for g in resolved:
            for s in where[g]:
                by_script[s].append(g)
        for s in sorted(by_script):
            print(f"{s}: {', '.join(sorted(by_script[s])[:12])}"
                  f"{' ...' if len(by_script[s]) > 12 else ''}")

    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            for g in sorted(resolved, key=lambda g: -uses[g]):
                fh.write(json.dumps({"global": g, "addr": resolved[g], "name": a.prefix + g,
                                     "uses": uses[g], "scripts": sorted(where[g])}) + "\n")
        print(f"wrote {len(resolved)} lines to {a.out}")


if __name__ == "__main__":
    main()
