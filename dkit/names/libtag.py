"""Tag statically linked library code (Lua, zlib, STL, ...) so nobody spends AI time naming it.

  python -m dkit.names.libtag <decomp.jsonl> <out.jsonl> [--seed nametables.jsonl:lua ...] [--gap 6]

Three passes over a Ghidra export (dkit ExportDecomp format):
  1. strings: a function using a library's signature string is that library;
  2. callees: a function called only by one library's functions belongs to it;
  3. islands: the linker keeps a library's objects together, so untagged functions between two functions of the same
     library, at most --gap apart in address order, belong to it.
Seeds add known addresses (e.g. the luaL_Reg names from dkit.names.nametables) as library code.
Output lines: {"addr", "lib", "how"}; the summary prints counts per library and pass.
"""
import argparse
import collections
import json
import re

# Needles are matched against string literals in the decompiled C (substring, case-sensitive). Keep them specific
# to the library's own code: binding code in the game also uses "__gc", "_ENV" or "upvalue".
SIGNATURES = {
    "lua": ["attempt to %s a %s value", "attempt to compare", "'__index' chain too long", "C stack overflow",
            "bad argument #%d", "%s expected, got %s", "'for' initial value must be a number",
            "invalid option '%s'", "table index is NaN", "string length overflow", "_LOADED", "_PRELOAD",
            "main chunk", "invalid key to 'next'", "wrong number of arguments to 'insert'", "unfinished string",
            "malformed number near", "unexpected symbol", "'=' or 'in' expected", "function at line %d"],
    "zlib": ["incorrect header check", "invalid distance too far back", "invalid block type",
             "invalid stored block lengths", "unknown compression method", "incorrect data check",
             "need dictionary", "stream end", "insufficient memory", "inflate ", "deflate "],
    "stl": ["vector too long", "string too long", "invalid string position", "bad allocation",
            "map/set too long", "list too long", "deque<T> too long", "bad_function_call", "ios_base::",
            "invalid vector subscript", "bad cast", "unordered_map/set too long", "invalid hash bucket count",
            "bad array new length", "regex_error", "bad locale name"],
    "crt": ["__acrt", "R6025", "runtime error", "Microsoft Visual C++ Runtime Library", "_CorExitProcess",
            "api-ms-win-", "LC_ALL", "LC_NUMERIC", "CONOUT$"],
    "libpng": ["libpng", "IHDR", "PLTE", "Not a PNG file", "CRC error"],
    "libjpeg": ["Not a JPEG file", "Bogus marker length", "JFIF"],
    "openssl": ["OpenSSL", "crypto/", "ssl/", "PEM_read"],
    "curl": ["libcurl", "CURLOPT", "Curl_"],
    "fmod": ["FMOD_", "fmod"],
    "havok": ["hkBase", "hkp", "Havok"],
    "oodle": ["Oodle", "OODLE"],
    "steam": ["SteamAPI", "steam_api"],
    "imgui": ["ImGui", "##"],
    "freetype": ["FreeType", "FT_"],
    "rapidjson": ["rapidjson"],
}
STR = re.compile(r'"((?:[^"\\]|\\.)*)"')
FUN = re.compile(r"FUN_([0-9a-f]+)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("decomp")
    ap.add_argument("out")
    ap.add_argument("--seed", action="append", default=[], help="file.jsonl:lib (its addr fields are lib code)")
    ap.add_argument("--gap", type=int, default=6, help="island fill: most untagged functions between two tagged")
    ap.add_argument("--min-hits", type=int, default=1, help="signature strings needed to tag a function")
    ap.add_argument("--stl-max-size", type=int, default=160, help="bytes; larger functions with STL strings are game code")
    a = ap.parse_args()

    funcs = {}
    callers = collections.defaultdict(set)
    for l in open(a.decomp, encoding="utf-8"):
        f = json.loads(l)
        addr = f["addr"].lstrip("0")
        funcs[addr] = f
        for c in f["callees"]:
            m = FUN.fullmatch(c)
            if m:
                callers[m.group(1).lstrip("0")].add(addr)

    tag, how = {}, {}
    for spec in a.seed:
        path, lib = spec.rsplit(":", 1)
        for l in open(path, encoding="utf-8"):
            addr = json.loads(l)["addr"].lstrip("0")
            if addr in funcs:
                tag[addr], how[addr] = lib, "seed"

    for addr, f in funcs.items():
        if addr in tag:
            continue
        strs = STR.findall(f["c"])
        hits = collections.Counter()
        for lib, needles in SIGNATURES.items():
            # STL error strings get inlined into game functions that grow a vector; only small ones are STL
            if lib == "stl" and f["size"] > a.stl_max_size:
                continue
            hits[lib] = sum(1 for s in strs for n in needles if n in s)
        best = hits.most_common(2)
        if best and best[0][1] >= a.min_hits and (len(best) < 2 or best[0][1] > best[1][1]):
            tag[addr], how[addr] = best[0][0], "strings"

    order = sorted(funcs, key=lambda x: int(x, 16))
    changed = True
    while changed:
        changed = False
        for addr in funcs:
            if addr in tag or not funcs[addr]["unnamed"]:
                continue
            libs = {tag.get(c) for c in callers.get(addr, ())}
            if len(libs) == 1 and None not in libs and len(callers[addr]) <= 8:  # export lists at most 8 callers
                tag[addr], how[addr] = libs.pop(), "callees"
                changed = True
        prev = None  # (index, lib) of the last tagged function in address order
        for i, addr in enumerate(order):
            lib = tag.get(addr)
            if not lib:
                continue
            if prev and prev[1] == lib and 0 < i - prev[0] - 1 <= a.gap:
                for b in order[prev[0] + 1:i]:
                    if funcs[b]["unnamed"]:
                        tag[b], how[b] = lib, "islands"
                        changed = True
            prev = (i, lib)

    stats = collections.Counter((tag[x], how[x]) for x in tag)
    with open(a.out, "w", encoding="utf-8") as out:
        for addr in order:
            if addr in tag and how[addr] != "seed":
                out.write(json.dumps({"addr": addr, "lib": tag[addr], "how": how[addr]}) + "\n")
    unnamed = sum(1 for f in funcs.values() if f["unnamed"])
    tagged_unnamed = sum(1 for x in tag if funcs[x]["unnamed"])
    for lib in sorted({l for l, _ in stats}):
        parts = ", ".join(f"{h} {stats[(lib, h)]}" for h in ("seed", "strings", "callees", "islands") if stats[(lib, h)])
        print(f"{lib:<10} {sum(n for (l, _), n in stats.items() if l == lib):>6}  ({parts})")
    print(f"{tagged_unnamed} of {unnamed} unnamed functions are library code -> {a.out}")


if __name__ == "__main__":
    main()
