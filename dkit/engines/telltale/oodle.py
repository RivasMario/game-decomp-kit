"""Oodle decompression backend.

NOT used by the Poker Night ttarch2 containers: those turned out to be deflate (plus Blowfish for ECTT), and
`ttarch2` reads them with no help from here. The engine does import OodleLZ_Decompress and ships oo2core, so
some payload inside the archives uses it; this is the backend for when one turns up.

  from dkit.engines.telltale.oodle import Oodle
  oz = Oodle()                          # loads oo2core from the game folder or $OO2CORE
  raw = oz.decompress(comp, out_size)

OodleLZ_Decompress lives in a per-game DLL (Poker Night ships oo2core_5_win64.dll, x64). ctypes can only load a DLL
of the host's own architecture, so this works on x64 (and x86 with the matching 32-bit core), NOT on win-arm64 in
process. On a host where it cannot load, construction raises OodleUnavailable; run the decompress step on the x86
box, or build the x64 helper in `tools/oodle_dec` - on win-arm64 that cross-compiles with MSVC's
HostArm64/x64 cl.exe and runs under the OS's x64 emulation, so no second machine is needed.

Signature (stable across oo2core 5..9):
    OodleLZ_Decompress(const void *src, intptr_t srcLen, void *dst, intptr_t dstLen,
                       int fuzz=0, int check=0, int verbose=0,
                       void *dstBase=0, intptr_t e=0, void *cb=0, void *cbCtx=0,
                       void *scratch=0, intptr_t scratchLen=0, int threadPhase=3) -> intptr_t (bytes written)
"""
import ctypes
import glob
import os
import sys


class OodleUnavailable(RuntimeError):
    pass


def _find_core():
    if os.environ.get("OO2CORE"):
        return os.environ["OO2CORE"]
    roots = [
        r"C:\Program Files (x86)\Steam\steamapps\common\Poker Night at the Inventory Remastered",
        os.getcwd(),
    ]
    for root in roots:
        hits = glob.glob(os.path.join(root, "**", "oo2core_*_win64.dll"), recursive=True)
        if hits:
            return hits[0]
    return None


class Oodle:
    def __init__(self, path=None):
        path = path or _find_core()
        if not path or not os.path.exists(path):
            raise OodleUnavailable("oo2core DLL not found; set $OO2CORE")
        try:
            self.lib = ctypes.CDLL(path)
        except OSError as e:  # wrong architecture (e.g. x64 DLL on win-arm64) lands here
            raise OodleUnavailable(f"cannot load {os.path.basename(path)} on this host: {e}")
        self.fn = self.lib.OodleLZ_Decompress
        self.fn.restype = ctypes.c_ssize_t
        self.fn.argtypes = ([ctypes.c_void_p, ctypes.c_ssize_t] * 2 + [ctypes.c_int] * 3 +
                            [ctypes.c_void_p, ctypes.c_ssize_t] + [ctypes.c_void_p] * 3 +
                            [ctypes.c_ssize_t, ctypes.c_int])
        self.path = path

    def decompress(self, comp, out_size):
        dst = ctypes.create_string_buffer(out_size)
        n = self.fn(comp, len(comp), dst, out_size, 0, 0, 0, None, 0, None, None, None, 0, 3)
        if n <= 0:
            raise RuntimeError(f"OodleLZ_Decompress failed ({n}) on {len(comp)} bytes")
        return dst.raw[:n]


if __name__ == "__main__":
    # Offline helper: decompress a dump-job directory's sections and concatenate (run on an x64/x86 host).
    import argparse
    from .ttarch2 import PAGE

    ap = argparse.ArgumentParser()
    ap.add_argument("jobdir", help="directory of sec_*.oz from ttarch2 dump-job")
    ap.add_argument("out", help="concatenated decompressed stream")
    ap.add_argument("--page", type=lambda x: int(x, 0), default=PAGE)
    a = ap.parse_args()
    try:
        oz = Oodle()
    except OodleUnavailable as e:
        sys.exit(str(e))
    secs = sorted(glob.glob(os.path.join(a.jobdir, "sec_*.oz")))
    with open(a.out, "wb") as f:
        for i, p in enumerate(secs):
            comp = open(p, "rb").read()
            f.write(oz.decompress(comp, a.page))
    print(f"decompressed {len(secs)} sections -> {a.out} (via {os.path.basename(oz.path)})")
