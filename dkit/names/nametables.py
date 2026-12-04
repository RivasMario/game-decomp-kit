"""Names from tables of {name string, ..., function pointer} structs in data (x86 and x64).

  python -m dkit.names.nametables <exe> <out.jsonl> [--min-run 4] [--max-stride 24]

Catches luaL_Reg arrays ({"print", luaB_print}), console command tables (Gamebryo CommandInfo: name at field 0,
execute at field 7 of 20), script bindings and reflection tables. A table is a run of at least --min-run structs
with the same stride where field 0 points to an identifier string and field k points into code.
Output lines: {"addr", "name", "table", "stride", "field", "source": "nametable"}.
"""
import argparse
import collections
import json
import re
import struct

from ..pe import PE

IDENT = re.compile(rb"[A-Za-z_][A-Za-z0-9_:.]{1,63}\Z")


def entry_check(pe):
    """A test for "looks like a function start": MSVC pads between functions with CC (or ends them with a
    ret), so the byte before an entry is CC/C3/90 or the entry is 16-aligned. Encrypted code (SteamStub) has no
    padding to see; then every code pointer passes."""
    text = max((s for s in pe.sections if s.exec), key=lambda s: s.rsize)
    code = pe.data[text.raw:text.raw + text.rsize]
    if code.count(bytes([0xCC]) * 4) < len(code) // 4096:
        return lambda va: True

    def ok(va):
        o = pe.off(va)
        if o is None or pe.data[o] in (0x00, 0xCC):
            return False
        return va % 16 == 0 or pe.data[o - 1] in (0xCC, 0xC3, 0x90)
    return ok


def classify(pe):
    """Per data section: slot kinds ('S' identifier string, 'C' function pointer, '0' null, '.' other), values."""
    fmt = "<Q" if pe.is64 else "<I"
    w = pe.ptr
    lo = min(s.va for s in pe.sections)
    hi = max(s.va + max(s.vsize, s.rsize) for s in pe.sections)
    entry = entry_check(pe)
    for s in pe.sections:
        if s.exec or s.rsize < w:
            continue
        n = s.rsize // w
        vals = struct.unpack_from(f"<{n}{fmt[1]}", pe.data, s.raw)
        kinds = []
        for v in vals:
            if v == 0:
                kinds.append("0")
            elif not lo <= v < hi:
                kinds.append(".")
            elif pe.is_exec(v):
                kinds.append("C" if entry(v) else ".")
            else:
                t = pe.cstr(v, 66)
                kinds.append("S" if t and IDENT.match(t) else ".")
        yield s, "".join(kinds), vals


def find_tables(kinds, vals, min_run, max_stride):
    """Return [(start slot, stride, field, count)]. A function field may hold nulls but must be at least half
    pointers; per start the longest run wins, then the field with the most distinct pointers (an execute field
    beats a parse field shared by every command). Across starts longest runs win (then the smaller stride); slots
    in an accepted table are not reused, so a short wide run can't eat a luaL_Reg array next to it."""
    cands = []
    for i in (i for i, k in enumerate(kinds) if k == "S"):
        best = None
        for stride in range(2, max_stride + 1):
            if i + stride >= len(kinds) or kinds[i + stride] != "S":
                continue
            for field in range(1, stride):
                n = 0
                j = i
                funcs = set()
                while j + field < len(kinds) and kinds[j] == "S" and kinds[j + field] in "C0":
                    if kinds[j + field] == "C":
                        funcs.add(vals[j + field])
                    n += 1
                    j += stride
                score = (n, len(funcs))
                if n >= min_run and len(funcs) * 2 >= n and (best is None or score > best[0]):
                    best = (score, (i, stride, field, n))
        if best:
            cands.append(best[1])
    used = bytearray(len(kinds))
    found = []
    for i0, stride, field, n in sorted(cands, key=lambda c: (-c[3], c[1])):
        span = range(i0, i0 + n * stride)
        if any(used[j] for j in span):
            continue
        for j in span:
            used[j] = 1
        found.append((i0, stride, field, n))
    return sorted(found)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("exe")
    ap.add_argument("out")
    ap.add_argument("--min-run", type=int, default=4)
    ap.add_argument("--max-stride", type=int, default=24, help="largest struct size, in pointers")
    a = ap.parse_args()
    pe = PE.load(a.exe)
    rows = []
    for s, kinds, vals in classify(pe):
        for i, stride, field, n in find_tables(kinds, vals, a.min_run, a.max_stride):
            table = s.va + i * pe.ptr
            names = []
            for j in range(n):
                slot = i + j * stride
                if vals[slot + field]:
                    names.append((pe.cstr(vals[slot]).decode(), vals[slot + field]))
            print(f"{table:#x} {s.name}: {n} x {stride * pe.ptr} bytes, function at +{field * pe.ptr:#x}, "
                  f"e.g. {', '.join(nm for nm, _ in names[:4])}")
            rows += [(fn, nm, table, stride, field) for nm, fn in names]
    # a function listed under several names (shared stub, "not implemented") gets none
    count = collections.Counter(fn for fn, *_ in rows)
    n = 0
    with open(a.out, "w", encoding="utf-8") as out:
        for fn, nm, table, stride, field in rows:
            if count[fn] > 1:
                continue
            out.write(json.dumps({"addr": f"{fn:x}", "name": nm, "table": f"{table:x}", "stride": stride * pe.ptr,
                                  "field": field * pe.ptr, "source": "nametable"}) + "\n")
            n += 1
    print(f"{n} names from {len({r[2] for r in rows})} tables -> {a.out}")


if __name__ == "__main__":
    main()
