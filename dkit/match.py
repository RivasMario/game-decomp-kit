"""Matching decompilation: compile a candidate C function and byte-compare it against the original.

  python -m dkit.match orig <exe> <addr> --size N [--out orig.bin]
  python -m dkit.match try  <exe> <addr> --size N --src cand.c [--flags "/O2 /GS-"] [--arch x64]

This is the only verification that proves a function rather than labelling it. A name is a claim; a byte-for-byte
match is a result. It is how the established decomp projects work, and it is what the kit was missing: everything
else here produces names and structure, and nothing told you whether the semantics were right.

How it works: the original bytes come straight out of the PE at the address. The candidate is compiled to a .obj
with `/c`, and this reads the COFF `.text` section directly rather than shelling out to dumpbin, so the function
body is exact. Trailing 0xCC padding the compiler adds between functions is trimmed before comparing.

Keep one function per candidate file, so the object's .text is that function alone.

Two things it cannot do for you. It does not mask relocations: a call or a RIP-relative access has its operand
patched by the linker, so a candidate with calls will differ in those operand bytes even when the code is right -
the report shows the first differing offset so you can see that is all it is. And matching needs the original
compiler and flags; `dkit.survey` prints the exe's Rich header, which names the MSVC build to aim at.

On win-arm64 the x64 compiler is MSVC's HostArm64/x64 cl.exe; this finds it, so no second machine is needed.
"""
import argparse
import collections
import glob
import json
import os
import re
import struct
import subprocess
import sys
import tempfile

from .pe import PE


def find_cl(arch="x64", toolset=None):
    """The MSVC compiler for `arch`, hosted on whatever this machine is.

    `toolset` pins a version prefix, e.g. "14.39". Without it the newest installed toolset wins, which is
    almost never what a match wants: codegen differs between compiler versions, so matching a binary means
    using the version that built it. `dkit.survey` prints the Rich header build to aim at."""
    roots = sorted(glob.glob("C:/Program Files/Microsoft Visual Studio/*/*/VC/Tools/MSVC/*")) + \
        sorted(glob.glob("C:/Program Files (x86)/Microsoft Visual Studio/*/*/VC/Tools/MSVC/*"))
    if toolset:
        roots = [r for r in roots if os.path.basename(r).startswith(toolset)]
        if not roots:
            return None
    for root in reversed(roots):                       # newest toolset first
        for host in ("HostArm64", "Hostarm64", "HostX64", "Hostx64", "HostX86", "Hostx86"):
            cl = os.path.join(root, "bin", host, arch, "cl.exe")
            if os.path.isfile(cl):
                return cl
    return None


def toolset_of(cl):
    """The MSVC version directory a cl.exe came from, e.g. "14.39.33523"."""
    parts = os.path.abspath(cl).replace("\\", "/").split("/")
    return parts[parts.index("MSVC") + 1] if "MSVC" in parts else "?"


def vcvarsall():
    for p in sorted(glob.glob("C:/Program Files/Microsoft Visual Studio/*/*/VC/Auxiliary/Build/vcvarsall.bat")):
        return p
    return None


def coff_text(path):
    """The .text section's raw bytes from a COFF object, with the compiler's 0xCC padding trimmed."""
    with open(path, "rb") as fh:
        d = fh.read()
    nsections = struct.unpack_from("<H", d, 2)[0]
    opt = struct.unpack_from("<H", d, 16)[0]
    o = 20 + opt
    best = b""
    for _ in range(nsections):
        name = d[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
        size, ptr = struct.unpack_from("<II", d, o + 16)
        if name.startswith(".text") and ptr and size:
            body = d[ptr:ptr + size]
            if len(body) > len(best):
                best = body
        o += 40
    return best.rstrip(b"\xcc")


def original(exe, addr, size):
    pe = PE.load(exe)
    off = pe.off(addr)
    return pe.data[off:off + size]


def compare(orig, cand, mask=None):
    """(status, detail). Status is one of:

    matched    byte for byte identical.
    relocs     identical except where the mask says the linker patches the bytes - a call target or an
               absolute address. For a candidate compiled on its own that is as close as it can get, because
               nothing has resolved those operands yet, so treat it as a match of the code.
    differs    a real difference, with the first offset and the surrounding bytes.
    """
    if orig == cand:
        return "matched", {"bytes": len(orig)}
    n = min(len(orig), len(cand))
    diffs = [i for i in range(n) if orig[i] != cand[i]]
    if mask and len(orig) == len(cand) and all(i < len(mask) and mask[i] for i in diffs):
        return "relocs", {"bytes": len(orig), "masked": len(diffs)}
    first = next((i for i in diffs if not (mask and i < len(mask) and mask[i])), diffs[0] if diffs else n)
    lo = max(0, first - 8)
    return "differs", {"bytes": len(orig), "cand_bytes": len(cand), "equal": n - len(diffs),
                       "first": first, "orig_hex": orig[lo:first + 16].hex(" "),
                       "cand_hex": cand[lo:first + 16].hex(" ")}


def report(orig, cand, mask=None):
    status, d = compare(orig, cand, mask)
    print(f"original  {len(orig)} bytes")
    print(f"candidate {len(cand)} bytes")
    if status == "matched":
        print("MATCH: byte for byte identical")
        return 0
    if status == "relocs":
        print(f"MATCH apart from relocations: {d['masked']} masked bytes differ "
              f"(call targets and absolute addresses the linker fills in)")
        return 0
    print(f"DIFFERENT: {d['equal']}/{min(len(orig), len(cand))} bytes equal, "
          f"first unmasked difference at offset {d['first']:#x}")
    print(f"  original  {d['orig_hex']}")
    print(f"  candidate {d['cand_hex']}")
    if len(orig) != len(cand):
        print(f"  lengths differ by {len(cand) - len(orig):+d} bytes")
    return 1


# Ghidra's decompiler type names, mapped onto plain C. Longest first so undefined8 is not eaten by undefined.
GHIDRA_TYPES = [
    ("undefined8", "unsigned long long"), ("undefined4", "unsigned int"), ("undefined2", "unsigned short"),
    ("undefined1", "unsigned char"), ("undefined", "unsigned char"),
    ("ulonglong", "unsigned long long"), ("longlong", "long long"),
    ("uint5", "unsigned long long"), ("uint6", "unsigned long long"), ("uint7", "unsigned long long"),
    ("uint3", "unsigned int"), ("uint", "unsigned int"), ("ushort", "unsigned short"),
    ("byte", "unsigned char"), ("code", "void"),
]
# A body containing any of these cannot be represented: the decompiler's own helper intrinsics, or storage it
# could not recover. Rejecting is right - a candidate that does not represent the function is worse than none.
UNSUPPORTED = ("CONCAT", "SUB4", "SUB8", "SUB16", "ZEXT", "SEXT", "halt_baddata", "in_", "unaff_",
               "extraout_", "stack0x", "__")


def ghidra_to_c(code, name="f"):
    """Rewrite one decompiled function into something cl.exe accepts, or None if it cannot be.

    Only the mechanical part: Ghidra's type names become C ones, its warning comments go, and the function is
    renamed so every candidate has the same symbol."""
    body = "\n".join(l for l in code.splitlines() if not l.strip().startswith("/*"))
    if any(u in body for u in UNSUPPORTED):
        return None
    for a, b in GHIDRA_TYPES:
        body = re.sub(r"\b" + a + r"\b", b, body)
    m = re.search(r"\b(FUN_[0-9a-f]+)\s*\(", body)
    if not m:
        return None
    body = body.replace(m.group(1), name)
    # Globals the decompiler left as DAT_*: declare them so the candidate builds. The declared type sets the
    # stride of any (&DAT_x)[i] indexing, and unsigned int matches the undefined4 these usually are. Note the
    # bytes that reference them hold a RIP-relative displacement, which this comparison does NOT mask, so a
    # function touching a global lands as 'differs' even when the code is right.
    globs = sorted(set(re.findall(r"\b_?DAT_[0-9a-f]+\b", body)))
    decls = "".join("extern unsigned int " + g + ";\n" for g in globs)
    return decls + body if decls else body


def gen(a):
    """Write one candidate .c per target from the decompiled C, so a tranche runs without hand-writing it."""
    os.makedirs(a.out_dir, exist_ok=True)
    rows, wrote, rejected = [], 0, 0
    with open(a.decomp, encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            f = json.loads(line)
            if f["callees"] and not a.allow_calls:
                continue
            if not (a.min_size <= f["size"] <= a.max_size) or len(f["callers"]) < a.min_callers:
                continue
            src = ghidra_to_c(f["c"])
            if src is None:
                rejected += 1
                continue
            addr = f["addr"].lstrip("0")
            with open(os.path.join(a.out_dir, addr + ".c"), "w", encoding="utf-8") as out:
                out.write("/* candidate for " + f["name"] + " at " + f["addr"] + " */\n" + src + "\n")
            rows.append({"addr": addr, "name": addr, "size": f["size"]})
            wrote += 1
            if a.limit and wrote >= a.limit:
                break
    with open(a.targets_out, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")
    print(f"{wrote} candidates -> {a.out_dir}; {rejected} rejected as unrepresentable; "
          f"targets -> {a.targets_out}")


def build_candidate(src, flags, arch, work, toolset=None):
    """Compile one candidate to an object and return its .text, or raise with the compiler output."""
    cl = find_cl(arch, toolset)
    if not cl:
        raise RuntimeError(f"no {arch} cl.exe found under Visual Studio")
    vc = vcvarsall()
    if not vc:
        raise RuntimeError("vcvarsall.bat not found")
    host = "arm64" if "Arm64" in cl or "arm64" in cl else "x64"
    obj = os.path.join(work, os.path.basename(src) + ".obj")
    bat = os.path.join(work, "build.bat")
    with open(bat, "w", encoding="ascii", newline="\r\n") as fh:
        fh.write("@echo off\n")
        fh.write(f'call "{vc}" {host}_{arch} >nul 2>&1\n')
        fh.write(f'"{cl}" /nologo /c {flags} "{os.path.abspath(src)}" /Fo"{obj}"\n')
    r = subprocess.run([bat], capture_output=True, text=True)
    if r.returncode or not os.path.isfile(obj):
        raise RuntimeError((r.stdout or r.stderr or "")[-1500:] or f"compile failed ({r.returncode})")
    return coff_text(obj)


def batch(a):
    """Run every candidate in a directory against its target and write a ledger.

    A ledger is what turns this from a demo into a project: one row per function with its status and the
    flags that produced it, so a run can be repeated and progress is a number rather than an impression.
    Candidates are `<src-dir>/<name>.c` or `<src-dir>/<addr>.c`.
    """
    from .names.sigs import mask_for
    pe = PE.load(a.exe)
    relocs = pe.relocs
    targets = []
    with open(a.targets, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                targets.append(json.loads(line))
    flag_sets = a.flags_try or [a.flags]
    work = tempfile.mkdtemp(prefix="dkit-batch-")
    rows = []
    counts = collections.Counter()
    for t in targets:
        addr = int(t["addr"], 16)
        size = t.get("size")
        name = t.get("name") or f"{addr:x}"
        src = next((p for p in (os.path.join(a.src_dir, f"{name}.c"),
                                os.path.join(a.src_dir, f"{addr:x}.c")) if os.path.isfile(p)), None)
        if not size or src is None:
            counts["no-candidate"] += 1
            rows.append({"addr": t["addr"], "name": name, "status": "no-candidate"})
            continue
        orig = original(a.exe, addr, size)
        mask = mask_for(pe, addr, orig, relocs)
        best = None
        for flags in flag_sets:
            try:
                cand = build_candidate(src, flags, a.arch, work, a.toolset)
            except RuntimeError as e:
                best = best or ("build-failed", {"error": str(e).strip().splitlines()[-1:] or [""]}, flags)
                continue
            status, detail = compare(orig, cand, mask)
            rank = {"matched": 0, "relocs": 1, "differs": 2, "build-failed": 3}
            if best is None or rank[status] < rank[best[0]]:
                best = (status, detail, flags)
            if status == "matched":
                break
        status, detail, flags = best
        counts[status] += 1
        rows.append({"addr": t["addr"], "name": name, "size": size, "status": status,
                     "flags": flags, **{k: v for k, v in detail.items() if k != "error"}})
        print(f"  {status:<13} {t['addr']}  {name}  ({flags})", flush=True)

    print(f"\n{len(targets)} targets: " + ", ".join(f"{k} {v}" for k, v in counts.most_common()))
    if a.ledger:
        with open(a.ledger, "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r) + "\n")
        print(f"ledger -> {a.ledger}")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("gen")
    p.add_argument("decomp")
    p.add_argument("out_dir")
    p.add_argument("targets_out")
    p.add_argument("--min-size", type=int, default=16)
    p.add_argument("--max-size", type=int, default=48)
    p.add_argument("--min-callers", type=int, default=1)
    p.add_argument("--allow-calls", action="store_true",
                   help="include functions that call others; their operands are masked, so expect 'relocs'")
    p.add_argument("--limit", type=int, default=0)
    p = sub.add_parser("batch")
    p.add_argument("exe")
    p.add_argument("targets", help="jsonl of {addr, name, size}")
    p.add_argument("--src-dir", required=True, help="candidate C files, named <name>.c or <addr>.c")
    p.add_argument("--flags", default="-O2 -GS- -Gy -Gw")
    p.add_argument("--flags-try", action="append",
                   help="try this flag set too and keep the best result; repeatable")
    p.add_argument("--arch", default="x64")
    p.add_argument("--toolset", help="pin an MSVC version prefix, e.g. 14.39. Matching needs the version that "
                                      "built the target; survey prints its Rich header build")
    p.add_argument("--ledger", help="write one row per target here")
    for c in ("orig", "try"):
        p = sub.add_parser(c)
        p.add_argument("exe")
        p.add_argument("addr", type=lambda s: int(s, 16))
        p.add_argument("--size", type=int, required=True)
        if c == "orig":
            p.add_argument("--out")
        else:
            p.add_argument("--src", required=True)
            p.add_argument("--flags", default="/O2 /GS- /Gy /Gw")
            p.add_argument("--arch", default="x64")
            p.add_argument("--toolset", help="pin an MSVC version prefix, e.g. 14.39")
            p.add_argument("--keep", action="store_true", help="keep the .obj and print its path")
    a = ap.parse_args()
    if a.cmd == "gen":
        gen(a)
        return
    if a.cmd == "batch":
        batch(a)
        return

    orig = original(a.exe, a.addr, a.size)
    if a.cmd == "orig":
        print(f"{a.addr:#x} {a.size} bytes\n{orig.hex(' ')}")
        if a.out:
            with open(a.out, "wb") as fh:
                fh.write(orig)
            print(f"-> {a.out}")
        return

    cl = find_cl(a.arch, getattr(a, "toolset", None))
    if not cl:
        sys.exit(f"no {a.arch} cl.exe found under Visual Studio")
    vc = vcvarsall()
    if not vc:
        sys.exit("vcvarsall.bat not found; cannot set INCLUDE/LIB for the cross compiler")
    # An MSYS shell (Git Bash) rewrites a lone /O2 into C:/Program Files/Git/O2 before Python sees it, and cl
    # then silently compiles unoptimised. Repair that, and prefer `-O2` form in scripts, which MSYS leaves alone.
    fixed = []
    for tok in a.flags.split():
        if "/Git/" in tok.replace("\\", "/"):
            tok = "/" + tok.replace("\\", "/").split("/Git/", 1)[1]
            print(f"note: shell-mangled flag repaired to {tok} (pass -O2 rather than /O2 to avoid this)")
        fixed.append(tok)
    a.flags = " ".join(fixed)
    work = tempfile.mkdtemp(prefix="dkit-match-")
    src = os.path.abspath(a.src)
    obj = os.path.join(work, "cand.obj")
    host = "arm64" if "Arm64" in cl or "arm64" in cl else "x64"
    # a .bat, not an inline `cmd /c "a && b"`: the quoting of that form does not survive every shell
    bat = os.path.join(work, "build.bat")
    with open(bat, "w", encoding="ascii", newline="\r\n") as fh:
        fh.write("@echo off\n")
        fh.write(f'call "{vc}" {host}_{a.arch} >nul 2>&1\n')
        fh.write(f'"{cl}" /nologo /c {a.flags} "{src}" /Fo"{obj}"\n')
    r = subprocess.run([bat], capture_output=True, text=True, shell=False)
    if r.returncode or not os.path.isfile(obj):
        print(r.stdout[-2000:] or r.stderr[-2000:])
        sys.exit(f"compile failed ({r.returncode})")
    cand = coff_text(obj)
    print(f"compiler: {cl}\nflags: {a.flags}")
    code = report(orig, cand)
    if a.keep:
        print(f"object: {obj}")
    sys.exit(code)


if __name__ == "__main__":
    main()
