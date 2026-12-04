"""Names from registration calls (x64): `lea rX,"Name"; lea rY,func; ... call/jmp Register`.

  python -m dkit.names.regstubs <exe> <out.jsonl> [--min 20] [--window 40]

Script bindings, console commands and reflection tables are often set up by many small calls that pass a name
string and a function pointer to the same register function. This finds every call/jmp whose preceding bytes load
(with RIP-relative lea) exactly one function pointer and an identifier string next to it, groups them by target,
and keeps targets with at least --min registrations. Output lines: {"addr", "name", "via", "source": "regstub"}.
Check the summary: each kept target should be a register function (Poker Night: 0x140141090, 1,453 Lua names).
"""
import argparse
import collections
import json
import re
import struct
import sys

from ..pe import PE

IDENT = re.compile(rb"[A-Za-z_][A-Za-z0-9_:.]{1,63}\Z")
# REX.W(+R) 8D modrm with mod=00 rm=101 (RIP-relative): lea r64, [rip+disp32]
LEA = re.compile(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", re.S)


def scan(pe, window):
    """Yield (call target, [(name, func)]) for each call/jmp rel32 in executable sections."""
    for s in pe.sections:
        if not s.exec:
            continue
        code = pe.data[s.raw:s.raw + s.rsize]
        leas = []  # (offset in code, end offset, target va)
        for m in LEA.finditer(code):
            o = m.start()
            if o + 7 > len(code):
                continue
            disp = struct.unpack_from("<i", code, o + 3)[0]
            leas.append((o, o + 7, s.va + o + 7 + disp))
        li = 0
        for o in range(len(code) - 5):
            op = code[o]
            if op not in (0xE8, 0xE9):
                continue
            # only consider a call/jmp right after a lea run ends (cheap filter for random E8/E9 bytes)
            while li < len(leas) and leas[li][1] <= o - window:
                li += 1
            near = [l for l in leas[li:li + 12] if o - window <= l[0] and l[1] <= o]
            if len(near) < 2 or near[-1][1] + 8 < o:
                continue
            target = s.va + o + 5 + struct.unpack_from("<i", code, o + 1)[0]
            if not pe.is_exec(target):
                continue
            # a call or jmp between a lea and this call consumed that lea (e.g. `lea rcx,dtor; jmp atexit` before it)
            inside = {p for l in near for p in range(l[0], l[1])}
            for p in range(near[0][0], o - 4):
                if p not in inside and code[p] in (0xE8, 0xE9) and \
                        pe.is_exec(s.va + p + 5 + struct.unpack_from("<i", code, p + 1)[0]):
                    near = [l for l in near if l[0] > p]
            if len(near) < 2:
                continue
            kinds = []
            for _, _, va in near:
                if pe.is_exec(va):
                    kinds.append(("C", va))
                else:
                    t = pe.cstr(va, 66)
                    kinds.append(("S", t.decode()) if t and IDENT.match(t) else ("D", va))
            funcs = [i for i, k in enumerate(kinds) if k[0] == "C"]
            if len(funcs) != 1:
                continue
            i = funcs[0]
            # the identifier string loaded right before or right after the function pointer
            for j in (i - 1, i + 1):
                if 0 <= j < len(kinds) and kinds[j][0] == "S":
                    yield target, kinds[j][1], kinds[i][1]
                    break


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("exe")
    ap.add_argument("out")
    ap.add_argument("--min", type=int, default=20, help="registrations needed to trust a target")
    ap.add_argument("--window", type=int, default=40, help="bytes before the call searched for leas")
    a = ap.parse_args()
    pe = PE.load(a.exe)
    if not pe.is64:
        sys.exit("x64 only (32-bit code pushes arguments; use dkit.names.nametables)")
    groups = collections.defaultdict(list)
    for target, name, func in scan(pe, a.window):
        groups[target].append((name, func))
    kept = {t: v for t, v in groups.items() if len(v) >= a.min}
    n = 0
    with open(a.out, "w", encoding="utf-8") as out:
        for t, rows in sorted(kept.items(), key=lambda kv: -len(kv[1])):
            funcs = collections.Counter(f for _, f in rows)
            print(f"via {t:#x}: {len(rows)} registrations, e.g. {', '.join(nm for nm, _ in rows[:4])}")
            for name, func in rows:
                if funcs[func] > 1:  # one function under several names: a shared thunk, not a name
                    continue
                out.write(json.dumps({"addr": f"{func:x}", "name": name, "via": f"{t:x}", "source": "regstub"}) + "\n")
                n += 1
    print(f"{n} names from {len(kept)} register targets -> {a.out}")


if __name__ == "__main__":
    main()
