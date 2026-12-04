"""Byte-pattern signatures for named functions, so the names survive a patched build.

  python -m dkit.names.sigs build <exe> <names.jsonl> --decomp decomp.jsonl --out sigs.jsonl
                                  [--min-bytes 16] [--max-bytes 96] [--only-confidence high]
  python -m dkit.names.sigs find  <exe> <sigs.jsonl> [--out names.jsonl]

Addresses are build-specific. A game that still ships patches invalidates every hardcoded one, which is why
Fallout 4 and 76 publish an address library of stable ids; New Vegas and Fallout 3 can get away with raw
image-relative offsets only because those builds are frozen. This is the same idea at function granularity:
keep the first bytes of each function as a pattern, wildcard the operands a rebuild changes, and relocate the
name in the next build by searching for it.

What is wildcarded:

* every byte the base-relocation table says the loader rewrites (absolute addresses);
* the 4-byte target of a `call rel32` / `jmp rel32` (`E8` / `E9`), which moves whenever anything before it does.

What is NOT wildcarded, and the limit to be honest about: a RIP-relative displacement. Finding those needs a
length-aware decoder, and this reader has none, so a function that loads a global through `[rip+disp32]` keeps
those four bytes in its pattern and may not survive a rebuild that moves the datum. `build` reports how many
signatures are unique in the exe they came from, which is a floor on quality, not a guarantee across builds -
nothing here has been tested against a second build of the same game, because there is not one yet.

Signatures are grown from `--min-bytes` until unique within the executable sections, and a function that never
becomes unique is written with `"unique": false` so a later pass can skip or lengthen it.
"""
import argparse
import json
import re
import struct

from ..pe import PE

REL32 = (0xE8, 0xE9)


def exec_blob(pe):
    """[(va, bytes)] for each executable section, which is where a function can live."""
    out = []
    for s in pe.sections:
        if pe.is_exec(s.va):
            out.append((s.va, pe.data[s.raw:s.raw + s.rsize]))
    return out


def mask_for(pe, addr, body, relocs):
    """[bool] per byte: True where the byte must be wildcarded."""
    mask = [False] * len(body)
    for i in range(len(body)):
        if addr + i in relocs:
            mask[i] = True
    i = 0
    while i < len(body) - 4:
        if body[i] in REL32 and not mask[i]:
            for j in range(i + 1, i + 5):
                if j < len(mask):
                    mask[j] = True
            i += 5
            continue
        i += 1
    return mask


def to_pattern(body, mask):
    return " ".join("??" if m else f"{b:02x}" for b, m in zip(body, mask))


def pattern_regex(pattern):
    parts = []
    for tok in pattern.split():
        parts.append(b"." if tok == "??" else re.escape(bytes([int(tok, 16)])))
    return re.compile(b"".join(parts), re.DOTALL)


def count_in(blobs, rx, limit=2):
    n = 0
    for _va, blob in blobs:
        for _ in rx.finditer(blob):
            n += 1
            if n >= limit:
                return n
    return n


def find_all(blobs, rx):
    for va, blob in blobs:
        for m in rx.finditer(blob):
            yield va + m.start()


def build(a):
    pe = PE.load(a.exe)
    relocs = pe.relocs
    blobs = exec_blob(pe)
    sizes = {}
    with open(a.decomp, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                r = json.loads(line)
                sizes[r["addr"].lstrip("0")] = r["size"]

    rows, unique, short = [], 0, 0
    with open(a.names, encoding="utf-8") as fh:
        names = [json.loads(l) for l in fh if l.strip()]
    if a.only_confidence:
        names = [r for r in names if r.get("confidence", "high") == a.only_confidence]
    for r in names:
        key = r["addr"].lstrip("0")
        addr = int(key, 16)
        size = sizes.get(key)
        if not size or size < a.min_bytes:
            short += 1
            continue
        off = pe.off(addr)
        if off is None:
            short += 1
            continue
        full = pe.data[off:off + min(size, a.max_bytes)]
        mask = mask_for(pe, addr, full, relocs)
        chosen = None
        n = a.min_bytes
        while n <= len(full):
            pat = to_pattern(full[:n], mask[:n])
            if count_in(blobs, pattern_regex(pat)) == 1:
                chosen = pat
                break
            n += 8
        if chosen is None:
            chosen = to_pattern(full, mask)
        else:
            unique += 1
        rows.append({"name": r["name"], "addr": r["addr"], "bytes": len(chosen.split()),
                     "wildcards": sum(1 for t in chosen.split() if t == "??"),
                     "unique": chosen is not None and count_in(blobs, pattern_regex(chosen)) == 1,
                     "pattern": chosen})
    print(f"{len(names)} named functions, {short} skipped (too small or no file offset)")
    print(f"{len(rows)} signatures, {unique} unique within this executable "
          f"({unique / max(len(rows), 1) * 100:.1f}%)")
    if rows:
        wc = sum(r["wildcards"] for r in rows)
        print(f"median length {sorted(r['bytes'] for r in rows)[len(rows) // 2]} bytes, {wc} wildcarded bytes "
              f"in total, {len(pe.relocs)} relocated addresses in the image")
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r) + "\n")
        print(f"wrote {len(rows)} signatures to {a.out}")


def find(a):
    pe = PE.load(a.exe)
    blobs = exec_blob(pe)
    with open(a.sigs, encoding="utf-8") as fh:
        sigs = [json.loads(l) for l in fh if l.strip()]
    hits, missing, ambiguous = [], 0, 0
    for s in sigs:
        rx = pattern_regex(s["pattern"])
        found = list(find_all(blobs, rx))
        if len(found) == 1:
            hits.append({"addr": f"{found[0]:x}", "name": s["name"], "confidence": "high",
                         "summary": f"relocated by signature from {s['addr']}",
                         "_from": s["addr"].lstrip("0")})
        elif not found:
            missing += 1
        else:
            ambiguous += 1
    print(f"{len(sigs)} signatures: {len(hits)} relocated uniquely, {missing} not found, "
          f"{ambiguous} ambiguous")
    # compare each hit against ITS OWN source address; zipping hits against sigs pairs the wrong rows,
    # because hits holds only the unique ones
    moved = sum(1 for h in hits if h["addr"].lstrip("0") != h["_from"])
    print(f"{moved} of the unique hits are at a different address than the build they came from"
          f"{' (expected 0 when scanning the same build)' if not moved else ''}")
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            for h in hits:
                fh.write(json.dumps({k: v for k, v in h.items() if k != "_from"}) + "\n")
        print(f"wrote {len(hits)} names to {a.out}")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("build")
    p.add_argument("exe")
    p.add_argument("names")
    p.add_argument("--decomp", required=True, help="for each function's size")
    p.add_argument("--min-bytes", type=int, default=16)
    p.add_argument("--max-bytes", type=int, default=96)
    p.add_argument("--only-confidence", help="e.g. high: sign only the names you trust")
    p.add_argument("--out")
    p = sub.add_parser("find")
    p.add_argument("exe")
    p.add_argument("sigs")
    p.add_argument("--out")
    a = ap.parse_args()
    (build if a.cmd == "build" else find)(a)


if __name__ == "__main__":
    main()
