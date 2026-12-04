"""Recover a reflective engine's class/member table from its own registration code - exact names, no guessing.

  python -m dkit.names.metaclasses <decomp.jsonl> [--out metaclasses.jsonl] [--names names.jsonl]
                                   [--init-func ADDR] [--min-members 2]

Engines with a property or serialization system register their classes at start-up, and that registration code
is a gift: it holds the real class names, the real field names and the real field offsets. Reading it beats any
amount of guessing, and it also names the registrar functions themselves.

Telltale Tool (Poker Night, 2026-12-03) emits one registrar per class and calls it from a per-class initializer:

    FUN_1400e0c00(&DAT_140b8bd80, &LightInstance::RTTI_Type_Descriptor);   // bind the descriptor to its class
    _DAT_140b8bd9c = 0x1b0;                                                // sizeof(LightInstance)
    FUN_140370920(&DAT_140b8bd80);                                         // register the members
    FUN_1400e0d40(&DAT_140b8bd80);                                         // publish it

and the registrar fills a static MetaMemberDescription every 0x38 bytes:

    _DAT_140b8b9c0 = FUN_140057020();      // the member's own type descriptor
    _DAT_140b8b990 = "mColor";             // name          (name + 0x00)
    _DAT_140b8b998 = 0xd0;                 // offset        (name + 0x08)
    _DAT_140b8b9a8 = param_1;              // owning class  (name + 0x18)

The class name comes from the RTTI type descriptor Ghidra has already labelled, so this needs no demangling and
no model. Feed `--names` output to `dkit.names.merge` and the registrars get named in Ghidra; the member table
is what lets you type the structures afterwards.
"""
import argparse
import collections
import json
import re

# FUN_xxx(&DAT_yyy, &Class::RTTI_Type_Descriptor) - the second argument is the class, already labelled by Ghidra
INIT = re.compile(r"FUN_([0-9a-f]+)\(&?(\w+),&([A-Za-z_][\w:<>,\* ]*?)::RTTI_Type_Descriptor\)")
CALL = re.compile(r"FUN_([0-9a-f]+)\(&?(\w+)\)")
ASSIGN_STR = re.compile(r'=\s*"(m[A-Za-z_]\w*)"\s*;')
ASSIGN_INT = re.compile(r"=\s*(0x[0-9a-fA-F]+|\d+)\s*;")
SIZE_ASSIGN = re.compile(r"=\s*(0x[0-9a-fA-F]+|\d+)\s*;")


def load_decomp(path):
    funcs = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                f = json.loads(line)
                funcs[f["addr"].lstrip("0")] = f
    return funcs


def members_of(code):
    """[(name, offset)] in registration order, from the static MetaMemberDescription writes."""
    lines = code.splitlines()
    out = []
    for i, line in enumerate(lines):
        m = ASSIGN_STR.search(line)
        if not m:
            continue
        offset = None
        for nxt in lines[i + 1:i + 4]:
            if ASSIGN_STR.search(nxt):
                break  # the next member started; this one never got an offset
            n = ASSIGN_INT.search(nxt)
            if n:
                offset = int(n.group(1), 0)
                break
        out.append((m.group(1), offset))
    return out


def validate(rec):
    """Reasons this record's member list cannot be trusted, as a list of short tags.

    The association is heuristic - a registrar is matched to the class its caller binds a descriptor to - and
    it goes wrong when one initializer handles several classes. The giveaways are mechanical: a member sitting
    outside the class, two members at one offset, or a 4-byte "Enum*" type carrying members at all, since an
    enum is not a structure. A flagged record keeps its class name, which comes from RTTI and is sound; only
    the size/member pairing is in doubt, and `ghidra_scripts/ApplyStructs.java` skips those."""
    why = []
    offs = [m["offset"] for m in rec["members"] if m["offset"] is not None]
    size = rec.get("size")
    if offs and size:
        if max(offs) >= size:
            why.append("member-beyond-size")
        if len(set(offs)) != len(offs):
            why.append("duplicate-offset")
    if offs and size == 4 and ("Enum" in rec["class"] or "::Enum" in rec["class"]):
        why.append("enum-with-members")
    return why


def find_init(funcs):
    """The descriptor-binding helper: whichever callee is passed an RTTI type descriptor most often."""
    votes = collections.Counter()
    for f in funcs.values():
        for addr, _desc, _cls in INIT.findall(f["c"]):
            votes[addr] += 1
    return votes.most_common(1)[0][0] if votes else None


def classes(funcs, init_addr, min_members=2, window=24):
    """[{class, size, desc, registrar, members}] - one record per registered class, deduplicated.

    The same initializer is often inlined into several callers, so a class is keyed by (name, descriptor) and
    the richest record for it wins. The member registrar is the next call that takes the same descriptor and
    whose body actually writes member names; it is searched over a generous window because the initializer
    body carries a thread-safe-init preamble between the two calls."""
    # Primary association, from the call graph: a registrar is a function that writes member names, and its
    # class is the one its caller binds a descriptor to. This catches registrars the forward text scan below
    # misses, because the initializer's thread-safe-init preamble can put the two calls far apart.
    best = {}
    registrars = {a: members_of(f["c"]) for a, f in funcs.items()}
    registrars = {a: m for a, m in registrars.items() if len(m) >= min_members}
    for addr, mem in registrars.items():
        for caller in funcs[addr]["callers"]:
            cf = funcs.get(caller.replace("FUN_", "").lstrip("0"))
            if not cf:
                continue
            inits = [m for m in INIT.finditer(cf["c"]) if m.group(1) == init_addr]
            if not inits:
                continue
            pick = None
            if len(inits) == 1:
                pick = inits[0]
            else:  # several classes in one initializer: match the descriptor this registrar is passed
                passed = {c.group(2) for c in CALL.finditer(cf["c"]) if c.group(1).lstrip("0") == addr}
                pick = next((m for m in inits if m.group(2) in passed), None)
            if not pick:
                continue
            cls, desc = pick.group(3), pick.group(2)
            size = None
            after = cf["c"].split(pick.group(0), 1)[-1].splitlines()
            for nxt in after[:window]:
                if "_DAT_" in nxt and "RTTI" not in nxt:
                    s = SIZE_ASSIGN.search(nxt)
                    if s:
                        size = int(s.group(1), 0)
                        break
            rec = {"class": cls, "size": size, "desc": desc, "registrar": addr,
                   "init_in": cf["addr"], "members": [{"name": n, "offset": o} for n, o in mem]}
            rec["suspect"] = validate(rec)
            key = (cls, desc)
            prev = best.get(key)
            if prev is None or len(rec["members"]) > len(prev["members"]):
                best[key] = rec

    for f in funcs.values():
        lines = f["c"].splitlines()
        for i, line in enumerate(lines):
            m = INIT.search(line)
            if not m or m.group(1) != init_addr:
                continue
            _addr, desc, cls = m.groups()
            size = registrar = None
            for nxt in lines[i + 1:i + 1 + window]:
                if size is None and "RTTI" not in nxt and "_DAT_" in nxt:
                    s = SIZE_ASSIGN.search(nxt)
                    if s:
                        size = int(s.group(1), 0)
                c = CALL.search(nxt)
                if c and c.group(2) == desc and c.group(1) != init_addr:
                    cand = funcs.get(c.group(1).lstrip("0"))
                    if cand and len(members_of(cand["c"])) >= min_members:
                        registrar = c.group(1)
                        break
                if INIT.search(nxt):
                    break  # the next class's initializer started
            mem = members_of(funcs[registrar.lstrip("0")]["c"]) if registrar else []
            rec = {"class": cls, "size": size, "desc": desc, "registrar": registrar,
                   "init_in": f["addr"], "members": [{"name": n, "offset": o} for n, o in mem]}
            rec["suspect"] = validate(rec)
            key = (cls, desc)
            prev = best.get(key)
            if prev is None or (len(rec["members"]), rec["registrar"] is not None) > \
                    (len(prev["members"]), prev["registrar"] is not None):
                best[key] = rec
    return sorted(best.values(), key=lambda r: r["class"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("decomp")
    ap.add_argument("--out", help="jsonl: one record per class")
    ap.add_argument("--names", help="jsonl of {addr, name} for the registrar functions")
    ap.add_argument("--init-func", help="address of the descriptor-binding helper; found automatically if absent")
    ap.add_argument("--min-members", type=int, default=2)
    a = ap.parse_args()

    funcs = load_decomp(a.decomp)
    init = (a.init_func or "").lstrip("0") or find_init(funcs)
    if not init:
        raise SystemExit("no RTTI-descriptor registration calls found; is this a reflective engine?")
    print(f"descriptor-binding helper: FUN_{init}")

    recs = classes(funcs, init, a.min_members)
    with_reg = [r for r in recs if r["registrar"]]
    total_mem = sum(len(r["members"]) for r in recs)
    sized = sum(1 for r in recs if r["size"])
    suspect = [r for r in recs if r.get("suspect")]
    print(f"{len(recs)} registered classes, {len(with_reg)} with a member registrar, "
          f"{total_mem} members, {sized} with a known size")
    if suspect:
        import collections as _c
        tags = _c.Counter(t for r in suspect for t in r["suspect"])
        print(f"{len(suspect)} records flagged suspect and excluded from structures: "
              + ", ".join(f"{k} {v}" for k, v in tags.most_common()))
    for r in sorted(recs, key=lambda r: -len(r["members"]))[:10]:
        print(f"  {len(r['members']):>4} members  {r['class']:<38} "
              f"size={r['size'] if r['size'] else '?'} registrar=FUN_{r['registrar']}")

    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            for r in recs:
                fh.write(json.dumps(r) + "\n")
        print(f"wrote {len(recs)} class records to {a.out}")
    if a.names:
        seen = {}
        for r in with_reg:
            # template classes carry <>, * and spaces; fold them to an identifier so they are not dropped
            ident = re.sub(r"_+", "_", re.sub(r"[^A-Za-z0-9_]", "_", r["class"])).strip("_")
            seen.setdefault(r["registrar"].lstrip("0"), f"MetaRegisterMembers_{ident}")
        with open(a.names, "w", encoding="utf-8") as fh:
            for addr, name in seen.items():
                fh.write(json.dumps({"addr": addr, "name": name, "confidence": "high",
                                     "summary": "registers the reflective member table for this class"}) + "\n")
        print(f"wrote {len(seen)} registrar names to {a.names}")


if __name__ == "__main__":
    main()
