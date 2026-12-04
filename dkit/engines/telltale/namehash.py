"""Telltale's name hash: CRC64-ECMA of the lowercased name. Resolves the hashes their files are keyed by.

  python -m dkit.engines.telltale.namehash hash <name> [<name> ...]
  python -m dkit.engines.telltale.namehash find <file> --names names.txt   # which known names a file keys on

Verified, not assumed: every one of the 12,967 directory entries across all seven Poker Night archives
reproduces its stored 64-bit hash as

    CRC64, polynomial 0x42F0E1EBA9EA3693 (ECMA-182), init 0, no final xor, not reflected, over name.lower()

Lowercasing is the part that matters and the archives prove it: hashing the name as stored matches only 50.9%
of entries (the 6,603 that are already lowercase), while hashing `name.lower()` matches 12,967 of 12,967.

What it is good for beyond archives: the engine identifies classes by hash at runtime
(`mMetaClassDescriptionCrc`), and its `MSV6` meta-streams - the `.prop` files - are keyed the same way. Hashing
a candidate name and searching for it is therefore a way to CONFIRM a name recovered from code against the
shipped data. Doing that with the class names from `dkit.names.metaclasses` found 147 of them in Poker Night's
property files. It does not work for member names, because a meta-stream writes a class's members positionally
under the class hash rather than keying each one.

The hash is one-way, so going from a hash back to a name needs a candidate list. `find` takes one.
"""
import argparse
import struct

POLY = 0x42F0E1EBA9EA3693
MASK = 0xFFFFFFFFFFFFFFFF

_TABLE = []


def _table():
    if not _TABLE:
        for i in range(256):
            crc = i << 56
            for _ in range(8):
                crc = ((crc << 1) ^ POLY) & MASK if crc & (1 << 63) else (crc << 1) & MASK
            _TABLE.append(crc)
    return _TABLE


def name_hash(name, lower=True):
    """The 64-bit hash the engine keys a resource, class or symbol by."""
    data = (name.lower() if lower else name).encode("utf-8") if isinstance(name, str) else name
    tab = _table()
    crc = 0
    for b in data:
        crc = ((crc << 8) & MASK) ^ tab[((crc >> 56) ^ b) & 0xFF]
    return crc


def find_in(data, names, lower=True):
    """{name: [offsets]} for every candidate whose hash appears in `data` as a little-endian u64."""
    want = {name_hash(n, lower): n for n in names}
    out = {}
    for off in range(0, max(0, len(data) - 7)):
        v = struct.unpack_from("<Q", data, off)[0]
        n = want.get(v)
        if n:
            out.setdefault(n, []).append(off)
    return out


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("hash")
    p.add_argument("names", nargs="+")
    p.add_argument("--raw", action="store_true", help="hash the name as given, without lowercasing")
    p = sub.add_parser("find")
    p.add_argument("file")
    p.add_argument("--names", required=True, help="text file, one candidate name per line")
    p.add_argument("--raw", action="store_true")
    a = ap.parse_args()

    if a.cmd == "hash":
        for n in a.names:
            print(f"{name_hash(n, not a.raw):#018x}  {n}")
        return
    with open(a.file, "rb") as fh:
        data = fh.read()
    with open(a.names, encoding="utf-8") as fh:
        names = [l.strip() for l in fh if l.strip()]
    hits = find_in(data, names, not a.raw)
    print(f"{len(hits)} of {len(names)} candidate names appear as hashes in {a.file}")
    for n in sorted(hits)[:40]:
        print(f"  {name_hash(n, not a.raw):#018x}  {n}  (x{len(hits[n])})")


if __name__ == "__main__":
    main()
