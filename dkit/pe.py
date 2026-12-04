"""Minimal PE reader shared by the kit's tools (no dependencies).

  pe = PE.load(path)
  pe.machine, pe.is64, pe.image_base, pe.sections, pe.imports, pe.pdb, pe.rich
  pe.off(va), pe.va(offset), pe.section_of(va), pe.is_exec(va), pe.cstr(va)
"""
import struct
from dataclasses import dataclass

MACHINES = {0x14C: "x86", 0x8664: "x64", 0xAA64: "arm64", 0x1C0: "arm", 0x1C4: "armnt"}
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_WRITE = 0x80000000


@dataclass
class Section:
    name: str
    va: int          # absolute (image base included)
    vsize: int
    raw: int
    rsize: int
    flags: int

    @property
    def exec(self):
        return bool(self.flags & IMAGE_SCN_MEM_EXECUTE)

    @property
    def writable(self):
        return bool(self.flags & IMAGE_SCN_MEM_WRITE)


class PE:
    def __init__(self, data):
        self.data = data
        if data[:2] != b"MZ":
            raise ValueError("not an MZ file")
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            raise ValueError("no PE header")
        self.machine_id, count = struct.unpack_from("<HH", data, pe + 4)
        self.timestamp = struct.unpack_from("<I", data, pe + 8)[0]
        opt_size = struct.unpack_from("<H", data, pe + 20)[0]
        opt = pe + 24
        magic = struct.unpack_from("<H", data, opt)[0]
        self.is64 = magic == 0x20B
        if self.is64:
            self.image_base = struct.unpack_from("<Q", data, opt + 24)[0]
            dirs = opt + 112
        else:
            self.image_base = struct.unpack_from("<I", data, opt + 28)[0]
            dirs = opt + 96
        self.entry = self.image_base + struct.unpack_from("<I", data, opt + 16)[0]
        ndirs = struct.unpack_from("<I", data, dirs - 4)[0]
        self.dirs = [struct.unpack_from("<II", data, dirs + 8 * i) for i in range(min(ndirs, 16))]
        self.sections = []
        o = opt + opt_size
        for _ in range(count):
            name = data[o:o + 8].rstrip(b"\0").decode("latin-1")
            vsize, rva, rsize, raw = struct.unpack_from("<IIII", data, o + 8)
            flags = struct.unpack_from("<I", data, o + 36)[0]
            self.sections.append(Section(name, self.image_base + rva, vsize, raw, rsize, flags))
            o += 40
        self.ptr = 8 if self.is64 else 4

    @classmethod
    def load(cls, path):
        with open(path, "rb") as f:
            return cls(f.read())

    @property
    def machine(self):
        return MACHINES.get(self.machine_id, hex(self.machine_id))

    def section_of(self, va):
        for s in self.sections:
            if s.va <= va < s.va + max(s.vsize, s.rsize):
                return s
        return None

    def off(self, va):
        s = self.section_of(va)
        if s is None or va - s.va >= s.rsize:
            return None
        return s.raw + va - s.va

    def va(self, offset):
        for s in self.sections:
            if s.raw <= offset < s.raw + s.rsize:
                return s.va + offset - s.raw
        return None

    def is_exec(self, va):
        s = self.section_of(va)
        return s is not None and s.exec

    def cstr(self, va, limit=256):
        o = self.off(va)
        if o is None:
            return None
        end = self.data.find(b"\0", o, o + limit)
        return None if end < 0 else self.data[o:end]

    def rva_off(self, rva):
        return self.off(self.image_base + rva)

    @property
    def relocs(self):
        """VAs whose bytes the loader rewrites, so a signature must wildcard them.

        Each base-relocation entry is 2 bytes: the high nibble is the type, the low 12 bits an offset into the
        block's 4 KB page. Only the absolute types matter here - HIGHLOW (3) patches 4 bytes, DIR64 (10) patches
        8 - and the set returned is every individual VA those cover."""
        out = set()
        if len(self.dirs) < 6 or not self.dirs[5][0]:
            return out
        rva, size = self.dirs[5]
        o = self.rva_off(rva)
        if o is None:
            return out
        end = o + size
        while o < end - 8:
            page, block = struct.unpack_from("<II", self.data, o)
            if block < 8 or o + block > end:
                break
            for i in range(o + 8, o + block, 2):
                v = struct.unpack_from("<H", self.data, i)[0]
                kind, off = v >> 12, v & 0xFFF
                width = {3: 4, 10: 8}.get(kind)
                if width:
                    base = self.image_base + page + off
                    out.update(range(base, base + width))
            o += block
        return out

    @property
    def imports(self):
        """Imported DLL names, lower case."""
        if len(self.dirs) < 2 or not self.dirs[1][0]:
            return []
        o = self.rva_off(self.dirs[1][0])
        out = []
        while o is not None:
            name_rva = struct.unpack_from("<I", self.data, o + 12)[0]
            if not name_rva:
                break
            n = self.rva_off(name_rva)
            if n is not None:
                out.append(self.data[n:self.data.index(b"\0", n)].decode("latin-1").lower())
            o += 20
        return out

    @property
    def pdb(self):
        """PDB path from the CodeView (RSDS) debug entry, if any."""
        if len(self.dirs) < 7 or not self.dirs[6][0]:
            return None
        o = self.rva_off(self.dirs[6][0])
        if o is None:
            return None
        for i in range(self.dirs[6][1] // 28):
            typ, size, _, raw = struct.unpack_from("<IIII", self.data, o + 28 * i + 12)
            if typ == 2 and self.data[raw:raw + 4] == b"RSDS":
                return self.data[raw + 24:self.data.index(b"\0", raw + 24)].decode("latin-1")
        return None

    @property
    def rich(self):
        """Rich header entries [(prodid, build, count)], or [] when there is none (non-MSVC linker)."""
        end = self.data.find(b"Rich", 0x80, struct.unpack_from("<I", self.data, 0x3C)[0])
        if end < 0:
            return []
        key = self.data[end + 4:end + 8]
        words = []
        o = end - 4
        while o >= 0x80:
            w = bytes(a ^ b for a, b in zip(self.data[o:o + 4], key))
            if w == b"DanS":
                break
            words.append(struct.unpack("<I", w)[0])
            o -= 4
        words.reverse()
        out = []
        for i in range(3, len(words) - 1, 2):  # skip the three zero pads after DanS
            comp, cnt = words[i], words[i + 1]
            out.append((comp >> 16, comp & 0xFFFF, cnt))
        return out
