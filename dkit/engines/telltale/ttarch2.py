"""Read Telltale ttarch2 archives, as shipped in Poker Night at the Inventory Remastered.

  python -m dkit.engines.telltale.ttarch2 header  <archive.ttarch2>
  python -m dkit.engines.telltale.ttarch2 list    <archive.ttarch2> [--exe game.exe --key-va VA]
  python -m dkit.engines.telltale.ttarch2 extract <archive.ttarch2> <dir> [--match GLOB] [--exe ... --key-va VA]
  python -m dkit.engines.telltale.ttarch2 stream  <archive.ttarch2> <out.bin> [--exe ... --key-va VA]
  python -m dkit.engines.telltale.ttarch2 pack    <dir> <out.ttarch2> [--recurse]      # writes NCTT

Containers (read off the engine's own writer at 0x14014eb80 and reader at 0x14014f480, 2026-12-03):

    "NCTT"  plain. 12-byte wrapper, then the inner archive.
    "ZCTT"  blocks raw-deflated.                        "zCTT" = same, with a compression-type u32 after the magic.
    "ECTT"  blocks raw-deflated, then Blowfish.         "eCTT" = same, with that extra u32.

The reader sets its "encrypted" flag for exactly the magics where `(magic + 0xababbcbb) & 0xffffffdf == 0`,
i.e. ECTT and eCTT; the lowercase pair is the one that carries the extra type field, and the reader rejects a
type above 1.

NCTT header:

    char   magic[4]      "NCTT"
    u64    inner_size     12 + inner_size == file size

ECTT / ZCTT header:

    char   magic[4]
    u32    comp_type      ONLY for the lowercase magics; 0 or 1
    u32    block_size     the DECOMPRESSED size of every block but the last; 0x10000 in these files
    u32    nBlocks        1 .. 0xfffff
    u64    offset[nBlocks + 1]    block boundaries; offset[0] == 8 * nBlocks + 20 + 4 * has_comp_type
                                  == end of header, and offset[nBlocks] == file size

A block decodes as decrypt-then-inflate: Blowfish over whole 8-byte blocks (tail in the clear) when the magic
says encrypted, then raw deflate with no zlib header. A block that deflate would not shrink is **stored
verbatim** instead, and its raw size is then exactly block_size - that is the only way to tell, and blocks
13112 and 15737 of CP_pc_Common_compressed are the two in this game. Independently confirmed by
blazebsc/ttmod's engine notes ("a chunk whose stored size equals the window size is stored raw", checked
across 174 archives); LucasSaragosa/TelltaleToolLib has no such path, so do not take its reader as the
last word here. Concatenated, the blocks are the inner
archive; since every block but the last decodes to exactly block_size, a single file can be read by decoding
only the blocks it spans (`Archive.inner`).

Inner archive, "4ATT" (= "TTA4" little-endian), verified against all seven archives of Poker Night:

    char   magic[4]      "4ATT"
    u32    names_size     bytes of names[]; always a multiple of 0x10000 (0x10000 in six archives here,
                          0x50000 in CP_pc_Common_compressed). NOT a version - it was misread as one at
                          first because every small archive has exactly one 64 KB page of names.
    u32    nEntries
    entry  entries[nEntries]     28 bytes each, sorted by hash ascending (the engine binary-searches them)
    char   names[names_size]     NUL-terminated names, addressed as 64 KB pages
    u8     data[]                payloads, contiguous, in offset order

    entry:  u64 hash          Telltale name hash, unique within the archive
            u64 offset        from the start of data[]
            u64 size
            u16 name_page     which 64 KB page of names[] the name is in
            u16 name_offset   its offset inside that page; the name starts at name_page * 0x10000 + name_offset

The engine imports OodleLZ_Decompress and ships oo2core_5_win64.dll, but no container here uses it - see
`.oodle` and `tools/oodle_dec` for when one does.
"""
import argparse
import fnmatch
import os
import struct
import zlib

MAGIC_NCTT = b"NCTT"
MAGIC_INNER = b"4ATT"
# magic -> (encrypted, has comp_type field); the lowercase pair carries the extra u32
BLOCKED = {b"ZCTT": (False, False), b"zCTT": (False, True),
           b"ECTT": (True, False), b"eCTT": (True, True)}
LUA_MAGIC = (b"LEo", b"LEn")  # Telltale's stand-in for Lua's own signature
NAME_PAGE = 0x10000  # the name block is addressed as 64 KB pages (entry carries page + offset)
ENTRY = 28


class NotTelltale(ValueError):
    pass


class NeedsKey(ValueError):
    """The container is encrypted and no cipher was supplied."""


class Entry:
    __slots__ = ("name", "hash", "offset", "size")

    def __init__(self, name, hash_, offset, size):
        self.name, self.hash, self.offset, self.size = name, hash_, offset, size

    def __repr__(self):
        return f"<{self.name} {self.size}B @{self.offset:#x}>"


def parse_directory(inner):
    """(names_size, entries) of an inner "4ATT" archive. Entry offsets are relative to `inner`."""
    if inner[:4] in (b"2ATT", b"3ATT"):
        raise ValueError(f"{inner[:4].decode()} is an older archive version (TTA2/TTA3); only TTA4 is read "
                         f"here. TTA2 entries are 32 bytes and both carry an extra u32 after the magic")
    if inner[:4] != MAGIC_INNER:
        raise ValueError(f"not a 4ATT archive: {inner[:4]!r}")
    names_size, n = struct.unpack_from("<II", inner, 4)
    table = 12
    names = inner[table + n * ENTRY:table + n * ENTRY + names_size]
    data = table + n * ENTRY + names_size
    out = []
    for i in range(n):
        # size is a u32 and the word after it is the PRELOAD SIZE, not part of a u64 size. The split is
        # TelltaleToolLib's TTArchive2.cpp; the field's meaning is blazebsc/ttmod's engine notes, verified
        # there across 174 archives. All 12,967 entries here carry 0 in it, which is why reading a u64
        # happened to agree on these files.
        h, off, size, _preload, page, lo = struct.unpack_from("<QQIIHH", inner, table + i * ENTRY)
        name_off = page * NAME_PAGE + lo
        end = names.find(b"\0", name_off)
        out.append(Entry(names[name_off:end].decode("utf-8", "replace"), h, data + off, size))
    return names_size, out


class Archive:
    """Any of the containers. `stream()` gives the inner archive; `entries` its directory."""

    def __init__(self, data, cipher=None):
        self.data = data
        self.magic = data[:4]
        self.cipher = cipher
        self.comp_type = None
        self._cache = {}
        if self.magic == MAGIC_NCTT:
            self.encrypted = False
            self.block_size = None
            inner_size = struct.unpack_from("<Q", data, 4)[0]
            if 12 + inner_size != len(data):
                raise ValueError(f"inner size {inner_size:#x} + 12 != file size {len(data):#x}")
            self.nblocks = 1
            self.offsets = [12, len(data)]
        elif self.magic in BLOCKED:
            self.encrypted, has_type = BLOCKED[self.magic]
            o = 4
            if has_type:
                self.comp_type = struct.unpack_from("<I", data, o)[0]
                if self.comp_type > 1:
                    raise ValueError(f"compression type {self.comp_type} > 1 (the engine rejects it too)")
                o += 4
            self.block_size, self.nblocks = struct.unpack_from("<II", data, o)
            o += 8
            self.offsets = list(struct.unpack_from(f"<{self.nblocks + 1}Q", data, o))
            header_end = o + (self.nblocks + 1) * 8
            if self.offsets[0] != header_end:
                raise ValueError(f"offset[0] {self.offsets[0]:#x} != header end {header_end:#x}")
            if self.offsets[-1] != len(data):
                raise ValueError(f"offset[-1] {self.offsets[-1]:#x} != file size {len(data):#x}")
        else:
            raise NotTelltale(f"not a Telltale container: {data[:4]!r}")

    @classmethod
    def load(cls, path, cipher=None):
        with open(path, "rb") as f:
            return cls(f.read(), cipher)

    def raw_block(self, i):
        return self.data[self.offsets[i]:self.offsets[i + 1]]

    def block(self, i):
        """Block i, decrypted and inflated. Cached, because the Blowfish here is pure Python."""
        if i in self._cache:
            return self._cache[i]
        b = self.raw_block(i)
        if self.magic == MAGIC_NCTT:
            return b
        if self.encrypted:
            if self.cipher is None:
                raise NeedsKey(f"{self.magic.decode()} is encrypted: pass the game exe and its key VA")
            b = self.cipher.decrypt_ecb(b)
        # A block that would not get smaller is stored verbatim: measured on blocks 13112 and 15737 of
        # CP_pc_Common_compressed, whose raw size is exactly block_size and which are not deflate streams.
        if len(b) < self.block_size:
            b = zlib.decompressobj(-15).decompress(b)  # raw deflate, no zlib header
        if i < self.nblocks - 1 and len(b) != self.block_size:
            raise ValueError(f"block {i} decoded to {len(b)}, expected block_size {self.block_size}")
        if len(self._cache) >= 8:
            self._cache.pop(next(iter(self._cache)))
        self._cache[i] = b
        return b

    def inner(self, offset, size):
        """`size` bytes at `offset` of the inner archive, decoding only the blocks that cover them.

        Every block but the last decodes to exactly block_size, so the mapping is arithmetic - which is what
        makes an 866 MB archive listable without inflating all 1.5 GB of it."""
        if self.magic == MAGIC_NCTT:
            return self.data[12 + offset:12 + offset + size]
        lo, hi = offset // self.block_size, (offset + max(size, 1) - 1) // self.block_size
        out = b"".join(self.block(i) for i in range(lo, min(hi, self.nblocks - 1) + 1))
        start = offset - lo * self.block_size
        return out[start:start + size]

    def stream(self):
        """The whole inner archive. Large archives are better read through inner()."""
        return b"".join(self.block(i) for i in range(self.nblocks))

    def _load_directory(self):
        head = self.inner(0, 12)
        if head[:4] != MAGIC_INNER:
            raise ValueError(f"not a 4ATT archive: {head[:4]!r}")
        names_size, n = struct.unpack_from("<II", head, 4)
        need = 12 + n * ENTRY + names_size
        self._names_size, self._entries = parse_directory(self.inner(0, need))

    @property
    def entries(self):
        if not hasattr(self, "_entries"):
            self._load_directory()
        return self._entries

    @property
    def names_size(self):
        self.entries
        return self._names_size

    def read(self, entry):
        return self.inner(entry.offset, entry.size)

    def describe(self):
        bits = [self.magic.decode("ascii", "replace")]
        if self.comp_type is not None:
            bits.append(f"comp_type {self.comp_type}")
        if self.block_size:
            bits.append(f"block {self.block_size:#x}")
        bits.append(f"{self.nblocks} block{'s' if self.nblocks != 1 else ''}")
        bits.append("encrypted" if self.encrypted else "plain")
        return ", ".join(bits)


def pack(files, out_path):
    """Write an NCTT archive from [(name, payload)]. NCTT because the engine reads it with no key and no
    deflate, so a mod archive needs none of the write side of either - it ships three of them itself.

    Entries go in ascending hash order, as the engine binary-searches them. Names are packed contiguously and
    the block padded to a multiple of 0x10000, which is what every shipped archive does; an entry addresses its
    name as (page, offset within page), and since the block is contiguous any absolute offset is representable.
    """
    from .namehash import name_hash
    seen = set()
    for n, _d in files:
        h = name_hash(n)
        if h in seen:
            raise ValueError(f"two entries hash the same: {n}")
        seen.add(h)

    # Names and payloads are laid out in the order `files` gives, and only the entry TABLE is sorted by hash.
    # Measured on the shipped archives: the name-blob order always equals the payload order, and neither
    # follows the hash order - it is the order the archive was built in. Keeping the caller's order is what
    # lets an archive be repacked byte for byte.
    names = bytearray()
    name_at = {}
    data = bytearray()
    data_at = {}
    for n, d in files:
        name_at[n] = len(names)
        names += n.encode("utf-8") + b"\0"
        data_at[n] = len(data)
        data += d
    pad = (-len(names)) % NAME_PAGE
    names += b"\0" * pad
    if not names:
        names = bytearray(NAME_PAGE)

    sizes = {n: len(d) for n, d in files}
    table = bytearray()
    for h, n in sorted(((name_hash(n), n) for n, _d in files), key=lambda t: t[0]):
        off = name_at[n]
        # preload size 0: every shipped entry uses 0, and writing 0 is what reproduces them byte for byte
        table += struct.pack("<QQIIHH", h, data_at[n], sizes[n], 0, off // NAME_PAGE, off % NAME_PAGE)

    inner = b"4ATT" + struct.pack("<II", len(names), len(files)) + bytes(table) + bytes(names) + bytes(data)
    with open(out_path, "wb") as fh:
        fh.write(MAGIC_NCTT + struct.pack("<Q", len(inner)) + inner)
    return len(files), len(inner) + 12


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    cmds = {c: sub.add_parser(c) for c in ("header", "list", "extract", "stream")}
    for c, p in cmds.items():
        p.add_argument("archive")
        if c != "header":
            p.add_argument("--exe", help="the game exe, for the Blowfish key of an encrypted container")
            p.add_argument("--key-va", type=lambda s: int(s, 0),
                           help="VA of the key string in that exe (Poker Night: 0x1408F0E20)")
    cmds["extract"].add_argument("outdir")
    cmds["extract"].add_argument("--match", default="*", help="only names matching this glob")
    cmds["extract"].add_argument("--raw", action="store_true",
                                 help="write payloads byte for byte; without it, encrypted Lua is decrypted")
    cmds["stream"].add_argument("outfile")
    p = sub.add_parser("pack")
    p.add_argument("indir", help="directory of files to put in the archive, named as the engine will ask")
    p.add_argument("outfile")
    p.add_argument("--recurse", action="store_true", help="keep relative paths as the entry names")
    a = ap.parse_args()
    if a.cmd == "pack":
        names = []
        for root, _dirs, fs in os.walk(a.indir):
            if not a.recurse and root != a.indir:
                continue
            for f in sorted(fs):
                full = os.path.join(root, f)
                rel = os.path.relpath(full, a.indir).replace("\\", "/") if a.recurse else f
                with open(full, "rb") as fh:
                    names.append((rel, fh.read()))
        n, size = pack(names, a.outfile)
        print(f"packed {n} entries, {size} bytes -> {a.outfile}")
        return

    cipher = None
    if getattr(a, "exe", None):
        if a.key_va is None:
            raise SystemExit("--exe needs --key-va")
        from .blowfish import from_exe
        cipher = from_exe(a.exe, a.key_va)
    ar = Archive.load(a.archive, cipher)
    name = os.path.basename(a.archive)

    if a.cmd == "header":
        print(f"{name}: {ar.describe()}, {len(ar.data)} bytes")
        for i in range(min(ar.nblocks, 8)):
            s, e = ar.offsets[i], ar.offsets[i + 1]
            print(f"  [{i:>6}] {s:#011x}..{e:#011x}  {e - s} bytes")
        if ar.nblocks > 8:
            print(f"  ... {ar.nblocks - 8} more")
        return

    try:
        if a.cmd == "stream":
            data = ar.stream()
            with open(a.outfile, "wb") as f:
                f.write(data)
            print(f"{name}: {ar.describe()} -> {len(data)} bytes in {a.outfile}")
        elif a.cmd == "list":
            print(f"{name}: {ar.describe()}, names {ar.names_size:#x}, {len(ar.entries)} entries")
            for e in ar.entries:
                print(f"  {e.hash:#018x} {e.offset:#011x} {e.size:>10} {e.name}")
        elif a.cmd == "extract":
            os.makedirs(a.outdir, exist_ok=True)
            n = lua = 0
            for e in ar.entries:
                if not fnmatch.fnmatch(e.name, a.match):
                    continue
                payload = ar.read(e)
                if not a.raw and cipher is not None and payload[:4] in LUA_MAGIC:
                    from .blowfish import decrypt_lua
                    payload = decrypt_lua(cipher, payload)
                    lua += 1
                dst = os.path.join(a.outdir, os.path.basename(e.name.replace("\\", "/")))
                with open(dst, "wb") as f:
                    f.write(payload)
                n += 1
            extra = f", {lua} Lua decrypted" if lua else ""
            print(f"{name}: extracted {n} of {len(ar.entries)} entries to {a.outdir}{extra}")
    except NeedsKey as e:
        raise SystemExit(f"{name}: {e}")


if __name__ == "__main__":
    main()
