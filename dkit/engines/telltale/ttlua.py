"""Decrypt Telltale-encrypted Lua (\\x1bLEo / \\x1bLEn) from Poker Night at the Inventory Remastered.

  python ttlua.py <CelebrityPoker.exe> <in.lua> [out.lua]

The key and the Blowfish tables are read from your own exe (never stored here): the key is the NUL-terminated
string the engine passes to its Blowfish set-up (0x1400e7200) from 0x1408f0e20; the S-boxes are found by their
first word. Blocks are 8 bytes, words little-endian; a tail shorter than 8 bytes is left as is.
"""
import struct
import sys

KEY_VA = 0x1408F0E20
P_INIT = [0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344, 0xA4093822, 0x299F31D0, 0x082EFA98, 0xEC4E6C89,
          0x452821E6, 0x38D01377, 0xBE5466CF, 0x34E90C6C, 0xC0AC29B7, 0xC97C50DD, 0x3F84D5B5, 0xB5470917,
          0x9216D5D9, 0x8979FB1B]
DATA_ORDER = [0, 3, 4, 1, 2] + list(range(5, 18))


def va_to_offset(b, va):
    pe = struct.unpack_from("<I", b, 0x3C)[0]
    count = struct.unpack_from("<H", b, pe + 6)[0]
    opt = struct.unpack_from("<H", b, pe + 20)[0]
    base = struct.unpack_from("<Q", b, pe + 24 + 24)[0]
    o = pe + 24 + opt
    for _ in range(count):
        _, sva, rsize, raw = struct.unpack_from("<IIII", b, o + 8)
        if base + sva <= va < base + sva + rsize:
            return raw + va - base - sva
        o += 40
    raise ValueError(hex(va))


class Blowfish:
    def __init__(self, key, sboxes):
        self.p = list(P_INIT)
        self.s = [list(s) for s in sboxes]
        n = len(key)
        j = 0
        for i in range(18):
            w = 0
            for _ in range(4):
                w = (w << 8) | key[j % n]
                j += 1
            self.p[i] ^= w
        l = r = 0
        for i in range(0, 18, 2):
            l, r = self.encrypt(l, r)
            self.p[i], self.p[i + 1] = l, r
        for s in self.s:
            for i in range(0, 256, 2):
                l, r = self.encrypt(l, r)
                s[i], s[i + 1] = l, r

    def f(self, x):
        s = self.s
        return ((((s[0][x >> 24] + s[1][(x >> 16) & 255]) & 0xFFFFFFFF) ^ s[2][(x >> 8) & 255]) + s[3][x & 255]) \
            & 0xFFFFFFFF

    def encrypt(self, l, r):
        for i in range(16):
            l ^= self.p[i]
            r ^= self.f(l)
            l, r = r, l
        l, r = r, l
        return l ^ self.p[17], r ^ self.p[16]

    def decrypt(self, l, r, p=None):
        p = p or self.p
        for i in range(17, 1, -1):
            l ^= p[i]
            r ^= self.f(l)
            l, r = r, l
        l, r = r, l
        return l ^ p[0], r ^ p[1]

    def decrypt_ecb(self, data):
        # Telltale's change: data blocks use the P-array in the order 0,3,4,1,2,5..17 (the engine's
        # 0x1400e5c60 / 0x1400e60d0); the key schedule (0x1400e6540) uses the standard order.
        p = [self.p[i] for i in DATA_ORDER]
        out = bytearray(data)
        for o in range(0, len(data) - len(data) % 8, 8):
            l, r = struct.unpack_from("<II", data, o)
            struct.pack_into("<II", out, o, *self.decrypt(l, r, p))
        return bytes(out)

    def decrypt_ecb_standard(self, data):
        out = bytearray(data)
        for o in range(0, len(data) - len(data) % 8, 8):
            l, r = struct.unpack_from("<II", data, o)
            struct.pack_into("<II", out, o, *self.decrypt(l, r))
        return bytes(out)


def from_exe(exe):
    b = open(exe, "rb").read()
    k = va_to_offset(b, KEY_VA)
    key = b[k:b.index(b"\0", k)]
    s0 = b.find(struct.pack("<I", 0xD1310BA6))
    if s0 < 0:
        raise ValueError("Blowfish S-boxes not found")
    words = struct.unpack_from("<1024I", b, s0)
    return Blowfish(key, [words[i * 256:(i + 1) * 256] for i in range(4)])


def decrypt_lua(bf, data):
    """\\x1bLEo: encrypted Lua source (checked on the _resdesc files). \\x1bLEn: not seen yet, decrypted the same way."""
    if data[:4] in (b"\x1bLEo", b"\x1bLEn"):
        return bf.decrypt_ecb(data[4:])
    return data


def main():
    bf = from_exe(sys.argv[1])
    data = open(sys.argv[2], "rb").read()
    out = decrypt_lua(bf, data)
    if len(sys.argv) > 3:
        open(sys.argv[3], "wb").write(out)
    else:
        sys.stdout.buffer.write(out[:400])


if __name__ == "__main__":
    main()
