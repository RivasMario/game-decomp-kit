"""Read Telltale `MSV6` property streams - the `.prop` files, including the game's own settings and save data.

  python -m dkit.engines.telltale.msv6 dump <file.prop> [--names words.txt]

Layout, decoded from Poker Night's own `prefs.prop` (64 bytes) and `persistent.prop` (324 bytes) on
2026-12-03. Everything is keyed by hash, never by name - `dkit.engines.telltale.namehash` is the CRC64-ECMA
of the lowercased name, and a key is only readable if you can guess the word, so `dump --names` takes a
candidate list. The keys in Poker Night's settings resolve against the **script** string constants, not
against anything in the exe, because the properties are created from Lua.

    char   magic[4]       "6VSM"
    u32    ?              0x14 in prefs.prop, 0xc8 in persistent.prop
    u32    ?              0 and 0x44
    u32    ?              0
    u32    nTypes         the type table that follows
    entry  types[nTypes]  12 bytes each: u64 class-name hash, u32 version
    ...    body

The body is a run of typed sections, which is what makes it writable:

    u64  type-name hash      e.g. hash("int32"), hash("bool")
    u32  count
    count x { u64 key hash, value }     the value's width comes from the type

Verified by the stride: `int32` sections step 12 bytes (8 + 4) and `bool` sections step 9 (8 + 1), and the
counts match exactly - persistent.prop declares 8 int32 keys (`stats_handsWonLifetime`,
`stats_currentBalance`, ...) and 4 bool keys (`bWonLastHandAllIn`, `bTournamentStarted`, `Save Valid`,
`Showed Tutorial`).

Writing is not implemented. For the one job it is wanted for - forcing `Windowed = true` so the game need not
reach its settings screen, which crashes on a GPU-less box - it means appending a bool entry, bumping that
section's count, and fixing the header length fields. See PLAN.md, Phase E.
"""
import argparse
import struct

MAGIC = b"6VSM"
# value width by type name; only the ones seen so far
WIDTH = {"bool": 1, "int8": 1, "uint8": 1, "int16": 2, "uint16": 2, "int32": 4, "uint32": 4,
         "float": 4, "int64": 8, "uint64": 8, "double": 8, "symbol": 8}


def parse_header(d):
    if d[:4] != MAGIC:
        raise ValueError(f"not an MSV6 stream: {d[:4]!r}")
    a, b, c, ntypes = struct.unpack_from("<IIII", d, 4)
    types = []
    o = 20
    for _ in range(ntypes):
        h, ver = struct.unpack_from("<QI", d, o)
        types.append((h, ver))
        o += 12
    return {"f04": a, "f08": b, "f0c": c, "ntypes": ntypes, "types": types, "body": o}


def sections(d, known):
    """[(type name or hash, count, [(key hash, raw value bytes)])] over the body, as far as it parses.

    `known` maps hash -> name, which is how a type's value width is found; an unknown type stops the walk,
    because without its width the rest cannot be located."""
    hdr = parse_header(d)
    # The body opens with a PropertySet nesting layer that is not decoded yet - counts and group hashes -
    # so scan forward to the first type hash we recognise and walk the typed sections from there. In
    # persistent.prop that is int32 at 0x64, with the nesting occupying 0x38..0x63.
    o = hdr["body"]
    while o + 12 <= len(d) and known.get(struct.unpack_from("<Q", d, o)[0]) not in WIDTH:
        o += 4
    out = []
    while o + 12 <= len(d):
        th, count = struct.unpack_from("<QI", d, o)
        name = known.get(th)
        width = WIDTH.get(name)
        if width is None or count > 4096:
            break
        o += 12
        items = []
        for _ in range(count):
            if o + 8 + width > len(d):
                break
            kh = struct.unpack_from("<Q", d, o)[0]
            items.append((kh, d[o + 8:o + 8 + width]))
            o += 8 + width
        out.append((name or f"{th:#018x}", count, items))
    return hdr, out, o


def set_bool(path, key, value):
    """Set a bool property, adding the section or the entry as needed. Returns a description of what changed.

    Verified end to end on Poker Night: `set_bool(prefs.prop, "Windowed", True)` makes the game start windowed
    (1936x1100 at 20,124) where it was previously fullscreen (exactly 0,0 1920x1080). The same key written into
    persistent.prop does nothing - preferences live in prefs.prop.
    """
    from .namehash import name_hash
    with open(path, "rb") as fh:
        d = bytearray(fh.read())
    f04, f08, _f0c, nt = struct.unpack_from("<IIII", d, 4)
    body = 20 + nt * 12
    _ver, _a, b, ngroups = struct.unpack_from("<IIII", d, body)
    if b != f04 - 8:
        raise ValueError(f"body length field {b} != used body {f04} - 8; layout not understood")
    nsec_off = body + 16 + 8 * ngroups
    nsec = struct.unpack_from("<I", d, nsec_off)[0]
    th, kh, raw = name_hash("bool"), name_hash(key), b"1" if value else b"0"

    o = nsec_off + 4
    found = None
    for _ in range(nsec):                       # walk to the bool section if there is one
        sh, count = struct.unpack_from("<QI", d, o)
        width = WIDTH.get({name_hash(n): n for n in WIDTH}.get(sh))
        if width is None:
            raise ValueError(f"unknown section type {sh:#018x}; cannot place the entry safely")
        if sh == th:
            found = (o, count, width)
            break
        o += 12 + count * width
    if found:
        o, count, width = found
        ents = o + 12
        for i in range(count):                  # already present: just set the value
            if struct.unpack_from("<Q", d, ents + i * 9)[0] == kh:
                d[ents + i * 9 + 8:ents + i * 9 + 9] = raw
                with open(path, "wb") as fh:
                    fh.write(bytes(d))
                return f"{key} set to {raw.decode()} in place"
        add = struct.pack("<Q", kh) + raw
        at = ents + count * 9
        struct.pack_into("<I", d, o + 8, count + 1)
    else:
        add = struct.pack("<QI", th, 1) + struct.pack("<Q", kh) + raw
        at = nsec_off + 4
        struct.pack_into("<I", d, nsec_off, nsec + 1)

    # trailing zero bytes are slack the file already carries; consume them before growing it
    end = body + f04
    slack = min(f08, len(add))
    d[at:at] = add
    if slack:
        del d[end + len(add):end + len(add) + slack]
    struct.pack_into("<I", d, 4, f04 + len(add))
    struct.pack_into("<I", d, 8, f08 - slack)
    struct.pack_into("<I", d, body + 8, b + len(add))
    with open(path, "wb") as fh:
        fh.write(bytes(d))
    return (f"{key}={raw.decode()} added ({len(add)} bytes, {slack} from slack); "
            f"used body {f04}->{f04 + len(add)}, file {len(d)} bytes")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("dump")
    p.add_argument("file")
    p.add_argument("--names", help="text file of candidate names, one per line, to resolve hashes")
    p = sub.add_parser("set-bool")
    p.add_argument("file")
    p.add_argument("key", help="property name, e.g. Windowed")
    p.add_argument("value", choices=("true", "false"))
    a = ap.parse_args()
    if a.cmd == "set-bool":
        print(set_bool(a.file, a.key, a.value == "true"))
        return

    from .namehash import name_hash
    with open(a.file, "rb") as fh:
        d = fh.read()
    words = set(WIDTH)
    words |= {"PropertySet", "Flags"}
    if a.names:
        with open(a.names, encoding="utf-8") as fh:
            words |= {l.strip() for l in fh if l.strip()}
    known = {name_hash(w): w for w in words}

    hdr, secs, end = sections(d, known)
    print(f"{a.file}: {len(d)} bytes, {hdr['ntypes']} declared types, body at {hdr['body']:#x}")
    for h, ver in hdr["types"]:
        print(f"  type {known.get(h, f'{h:#018x}')}  version {ver:#x}")
    for name, count, items in secs:
        print(f"  section {name}  count {count}")
        for kh, raw in items:
            print(f"     {known.get(kh, f'{kh:#018x}')} = {raw.hex(' ')}")
    if end < len(d) and any(d[end:]):
        print(f"  {len(d) - end} bytes after the last section this reader understood, at {end:#x}")


if __name__ == "__main__":
    main()
