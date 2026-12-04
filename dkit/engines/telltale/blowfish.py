"""Telltale's modified Blowfish, with the key and tables read from the game's own exe at run time.

  python -m dkit.engines.telltale.blowfish <game.exe> --key-va 0x1408F0E20 <in> [out]

Telltale encrypt both their Lua (`\\x1bLEo` / `\\x1bLEn`) and their ttarch2 container blocks with this. Two
deviations from textbook Blowfish, both read off the Poker Night exe:

* the key schedule uses the standard P order, but **data** blocks use P in the order 0,3,4,1,2,5..17
  (engine functions 0x1400e5c60 encrypt / 0x1400e60d0 decrypt);
* only whole 8-byte blocks are processed - the engine passes `size & 0xfffffff8`, so a tail shorter than
  8 bytes is left in the clear.

Nothing about the key is stored in this repo: `from_exe` reads the NUL-terminated key string out of the
caller's own copy of the game and finds the S-boxes by their first word (0xD1310BA6, the standard Blowfish
table). `key_va` is the address the engine passes to its Blowfish set-up and is per-game; for Poker Night at
the Inventory Remastered it is 0x1408F0E20 (passed from 0x1400e5a20 to the set-up at 0x1400e7200).
"""
import argparse
import struct

P_INIT = [0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344, 0xA4093822, 0x299F31D0, 0x082EFA98, 0xEC4E6C89,
          0x452821E6, 0x38D01377, 0xBE5466CF, 0x34E90C6C, 0xC0AC29B7, 0xC97C50DD, 0x3F84D5B5, 0xB5470917,
          0x9216D5D9, 0x8979FB1B]
DATA_ORDER = [0, 3, 4, 1, 2] + list(range(5, 18))
SBOX_FIRST_WORD = 0xD1310BA6
LUA_MAGIC = (b"\x1bLEo", b"\x1bLEn")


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
    raise ValueError(f"VA {va:#x} is in no section")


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
        """Telltale's data-block order; the tail shorter than 8 bytes is left as is."""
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


def from_exe(exe, key_va):
    """Build the cipher from the player's own game exe. Neither key nor tables are kept in this repo."""
    with open(exe, "rb") as f:
        b = f.read()
    k = va_to_offset(b, key_va)
    key = b[k:b.index(b"\0", k)]
    if not key:
        raise ValueError(f"no NUL-terminated key string at {key_va:#x}")
    s0 = b.find(struct.pack("<I", SBOX_FIRST_WORD))
    if s0 < 0:
        raise ValueError("Blowfish S-boxes not found in the exe")
    words = struct.unpack_from("<1024I", b, s0)
    return Blowfish(key, [words[i * 256:(i + 1) * 256] for i in range(4)])


LUAC_52 = bytes.fromhex("52 00 01 04 04 04 04 00 19 93 0d 0a 1a 0a")


def decrypt_lua(bf, data, signature=True):
    """`\\x1bLEo` / `\\x1bLEn`: encrypted Lua. Anything else is returned untouched.

    The magic covers BOTH compiled bytecode and plain source - the `_resdesc_50_*.lua` files decrypt to readable
    source, while the scripts inside the archives are bytecode. Only the bytecode ones are missing a signature:
    the 4-byte Telltale magic stands in for Lua's own `\\x1bLua`, so putting it back (the default) gives a file a
    stock Lua reader or decompiler will take. Source is returned as it decrypts, with nothing prepended.

    The bytecode is a standard Lua 5.2 header except that sizeof(lua_Number) is 4, not 8 - Telltale build Lua
    with 32-bit floats, and a decompiler has to be told:

        52 00 01 04 04 04 04 00 19 93 0d 0a 1a 0a
        ^ 5.2                ^ lua_Number = 4 bytes
    """
    if data[:4] not in LUA_MAGIC:
        return data
    out = bf.decrypt_ecb(data[4:])
    return b"\x1bLua" + out if signature and out[:len(LUAC_52)] == LUAC_52 else out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("exe")
    ap.add_argument("infile")
    ap.add_argument("outfile", nargs="?")
    ap.add_argument("--key-va", type=lambda s: int(s, 0), required=True,
                    help="VA of the key string the engine passes to its Blowfish set-up (per game)")
    a = ap.parse_args()
    bf = from_exe(a.exe, a.key_va)
    with open(a.infile, "rb") as f:
        out = decrypt_lua(bf, f.read())
    if a.outfile:
        with open(a.outfile, "wb") as f:
            f.write(out)
        print(f"{len(out)} bytes -> {a.outfile}")
    else:
        import sys
        sys.stdout.buffer.write(out[:400])


if __name__ == "__main__":
    main()
