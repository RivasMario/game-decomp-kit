"""What is a function used in? Attribute every function to the subsystems that reach it.

  python -m dkit.names.usage <decomp.jsonl> --anchors names.jsonl [--scriptmap scriptmap.jsonl]
                             [--depth 6] [--out usage.jsonl] [--query ADDR_OR_NAME]

A name says what a function is; this says what it is *for*. Anchors are functions whose purpose is already
known for certain - script bindings from `dkit.names.regstubs`, class registrars from `dkit.names.metaclasses` -
and each anchor's leading word is its subsystem (`Lua_AudioPlay` -> Audio, `Lua_DlgGetText` -> Dlg). Those
labels are pushed down the call graph, so an unnamed helper reached only from audio anchors is audio code.

Measured reach, Poker Night (2026-12-03): 849 subsystem anchors attribute 4,411 functions (14.7%) and that
saturates by depth 10 - the call graph truncates at every virtual call, and virtual dispatch is most dispatch
in a C++ engine. Adding the RTTI vtable export as a second anchor set takes it to 11,855 (39.5%), because a
vtable method is an entry the call graph cannot reach from anywhere.

It does NOT rescue the duplicate names. Zero of the 658 functions the AI pass called `FreeResourceWrapper`
get an attribution, because all 658 have no callers at all: they are 29-byte compiler-generated thunks, as are
424 identical 68-byte ones named `UpdateMemoryBlock`. Attribution works on code that is called; it says nothing
about code that nothing calls. Use `ainame --min-callers 1` to stop naming those in the first place.

With `--scriptmap` a binding also carries the scripts that call it, so a native helper can be traced up to
the script - and therefore to the player action - that drives it.

Output lines: {"addr", "name", "subsystems", "depth", "callers", "callees", "scripts"}.
"""
import argparse
import collections
import json
import re

# The leading word of an engine binding's name is its subsystem. Longest first so Dialog beats Dlg etc.
WORD = re.compile(r"^(Achievement|Animation|Anim|Agent|Audio|Camera|Chore|Cloud|Cursor|Dialog|Dlg|Font|Game|"
                  r"Input|Light|Logic|Mesh|Mouse|Movie|Particle|Physics|Platform|Preferences|Property|Render|"
                  r"Save|Scene|Script|Set|Shader|Shadow|Sound|Text|Texture|UI|Walk|Water)")


def subsystem(name, prefix="Lua_"):
    base = name[len(prefix):] if name.startswith(prefix) else name
    base = base[len("MetaRegisterMembers_"):] if base.startswith("MetaRegisterMembers_") else base
    m = WORD.match(base)
    return m.group(1) if m else None


def load(path):
    out = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                out.append(json.loads(line))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("decomp")
    ap.add_argument("--anchors", required=True, help="jsonl of {addr, name} whose purpose is certain")
    ap.add_argument("--scriptmap", help="dkit.names.scriptmap output, to carry script names down too")
    ap.add_argument("--vtables", help="RTTI vtable export {addr, class}: exact class membership, and a second "
                                      "set of anchors that reaches code the call graph cannot (every virtual "
                                      "call truncates it)")
    ap.add_argument("--prefix", default="Lua_")
    ap.add_argument("--depth", type=int, default=6, help="how far to push a label down the call graph")
    ap.add_argument("--max-subsystems", type=int, default=3,
                    help="a function reached from more than this many subsystems is shared infrastructure")
    ap.add_argument("--out")
    ap.add_argument("--query", help="one address or name: print what reaches it and what it reaches")
    a = ap.parse_args()

    funcs = {}
    for f in load(a.decomp):
        funcs[f["addr"].lstrip("0")] = f
    FUN = re.compile(r"\bFUN_([0-9a-f]+)\b")
    callees = {}
    for addr, f in funcs.items():
        out = set()
        for c in f["callees"]:
            m = FUN.fullmatch(c)
            if m and m.group(1).lstrip("0") in funcs:
                out.add(m.group(1).lstrip("0"))
        callees[addr] = out

    anchors = {}
    for r in load(a.anchors):
        s = subsystem(r.get("name", ""), a.prefix)
        if s:
            anchors.setdefault(r["addr"].lstrip("0"), set()).add(s)
    scripts = collections.defaultdict(set)
    if a.scriptmap:
        for r in load(a.scriptmap):
            scripts[r["addr"].lstrip("0")] |= set(r.get("scripts", []))

    member_of = collections.defaultdict(set)
    if a.vtables:
        for r in load(a.vtables):
            addr = r["addr"].lstrip("0")
            if addr in funcs:
                member_of[addr].add(r["class"])

    # push each anchor's label down the call graph, breadth first, keeping the shallowest depth per function
    labels = collections.defaultdict(set)
    from_scripts = collections.defaultdict(set)
    depth = {}
    cls_labels = collections.defaultdict(set)
    frontier = {addr: (subs, scripts.get(addr, set())) for addr, subs in anchors.items()}
    for addr, (subs, scr) in frontier.items():
        labels[addr] |= subs
        from_scripts[addr] |= scr
        depth[addr] = 0
    # a vtable method is exact ground truth for its class, and also a reachable entry the call graph misses
    for addr, cls in member_of.items():
        cls_labels[addr] |= cls
        depth.setdefault(addr, 0)
    level = list(dict.fromkeys(list(frontier) + list(member_of)))
    for d in range(1, a.depth + 1):
        nxt = []
        for addr in level:
            subs, scr, cls = labels[addr], from_scripts[addr], cls_labels[addr]
            for c in callees.get(addr, ()):
                before = (len(labels[c]), len(from_scripts[c]), len(cls_labels[c]))
                labels[c] |= subs
                from_scripts[c] |= scr
                cls_labels[c] |= cls
                if c not in depth:
                    depth[c] = d
                    nxt.append(c)
                elif (len(labels[c]), len(from_scripts[c]), len(cls_labels[c])) != before:
                    nxt.append(c)
        level = nxt
        if not level:
            break

    attributed = {k for k, v in labels.items() if v} | {k for k, v in cls_labels.items() if v}
    one = sum(1 for a2, s in labels.items() if len(s) == 1)
    shared = sum(1 for s in labels.values() if len(s) > a.max_subsystems)
    print(f"{len(funcs)} functions, {len(anchors)} anchors in {len({s for v in anchors.values() for s in v})} "
          f"subsystems")
    print(f"{len(attributed)} functions attributed ({len(attributed) / len(funcs) * 100:.1f}%); "
          f"{one} to exactly one subsystem, {shared} reached from more than {a.max_subsystems} (shared)")
    if member_of:
        exact = sum(1 for v in member_of.values() if len(v) == 1)
        print(f"class membership: {len(member_of)} functions are vtable methods, {exact} of exactly one class; "
              f"{len([k for k, v in cls_labels.items() if v])} carry a class after propagation")
    top = collections.Counter(s for v in labels.values() for s in v)
    print("reach per subsystem: " + ", ".join(f"{k} {v}" for k, v in top.most_common(10)))

    if a.query:
        q = a.query.lstrip("0").lower()
        hit = [addr for addr, f in funcs.items()
               if addr == q or f["name"].lower() == a.query.lower()]
        for addr in hit[:3]:
            f = funcs[addr]
            print(f"\n{f['addr']} {f['name']} size={f['size']}")
            print(f"  subsystems : {', '.join(sorted(labels.get(addr, ()))) or 'unreached'}"
                  f"   depth {depth.get(addr, '-')}")
            if member_of.get(addr):
                print(f"  method of  : {', '.join(sorted(member_of[addr]))}")
            if cls_labels.get(addr):
                print(f"  classes    : {', '.join(sorted(cls_labels[addr])[:6])}")
            if from_scripts.get(addr):
                print(f"  scripts    : {', '.join(sorted(from_scripts[addr])[:8])}")
            print(f"  callers    : {', '.join(f['callers'][:8]) or 'none'}")
            print(f"  callees    : {', '.join(f['callees'][:8]) or 'none'}")

    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            for addr, f in funcs.items():
                if not labels.get(addr) and not cls_labels.get(addr):
                    continue
                fh.write(json.dumps({"addr": f["addr"], "name": f["name"],
                                     "subsystems": sorted(labels[addr]),
                                     "member_of": sorted(member_of.get(addr, ())),
                                     "classes": sorted(cls_labels.get(addr, ()))[:8],
                                     "depth": depth.get(addr),
                                     "callers": len(f["callers"]), "callees": len(f["callees"]),
                                     "scripts": sorted(from_scripts.get(addr, ()))[:12]}) + "\n")
        print(f"wrote {len(attributed)} attributed functions to {a.out}")


if __name__ == "__main__":
    main()
