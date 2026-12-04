"""Capture OutputDebugString from any process on this machine - a log channel for a game that has no log file.

  python tools/dbgwin.py [--out trace.log] [--pid N] [--pattern REGEX] [--seconds N]

Many engines send their own logging to OutputDebugString and nowhere else, so there is no file to tail. This
is the documented DBWIN mechanism a debug viewer uses: a 4 KB shared section `DBWIN_BUFFER` whose first DWORD
is the writing process id and whose remainder is an ANSI string, plus two events - the writer waits for
`DBWIN_BUFFER_READY` before filling the buffer and signals `DBWIN_DATA_READY` when it has.

Only one capturer can hold these objects at a time, and an attached debugger takes the output instead, so run
this with no debugger on the target. It is architecture-independent: the mechanism goes through the kernel, so
an ARM64 Python captures an x64 process running under emulation.
"""
import argparse
import ctypes
import re
import struct
import sys
import time
from ctypes import wintypes

k32 = ctypes.WinDLL("kernel32", use_last_error=True)

PAGE_READWRITE = 0x04
FILE_MAP_READ = 0x0004
SYNCHRONIZE = 0x00100000
EVENT_MODIFY_STATE = 0x0002
WAIT_OBJECT_0 = 0
WAIT_TIMEOUT = 0x102
BUF = 4096

k32.CreateFileMappingW.restype = wintypes.HANDLE
k32.CreateFileMappingW.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD,
                                   wintypes.DWORD, wintypes.DWORD, wintypes.LPCWSTR]
k32.MapViewOfFile.restype = wintypes.LPVOID
k32.MapViewOfFile.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
                              wintypes.DWORD, ctypes.c_size_t]
k32.CreateEventW.restype = wintypes.HANDLE
k32.CreateEventW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
k32.SetEvent.argtypes = [wintypes.HANDLE]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", help="append captured lines here as well as printing them")
    ap.add_argument("--pid", type=int, help="only this process")
    ap.add_argument("--pattern", help="only lines matching this regex")
    ap.add_argument("--seconds", type=float, default=0, help="stop after this long; 0 means run until killed")
    a = ap.parse_args()
    pat = re.compile(a.pattern) if a.pattern else None

    ready = k32.CreateEventW(None, True, True, "DBWIN_BUFFER_READY")   # manual reset, starts signalled
    data = k32.CreateEventW(None, False, False, "DBWIN_DATA_READY")    # auto reset
    if not ready or not data:
        sys.exit(f"cannot create the DBWIN events ({ctypes.get_last_error()}); "
                 "another debug viewer or a debugger already holds them")
    section = k32.CreateFileMappingW(wintypes.HANDLE(-1), None, PAGE_READWRITE, 0, BUF, "DBWIN_BUFFER")
    if not section:
        sys.exit(f"cannot create DBWIN_BUFFER ({ctypes.get_last_error()})")
    view = k32.MapViewOfFile(section, FILE_MAP_READ, 0, 0, BUF)
    if not view:
        sys.exit(f"cannot map DBWIN_BUFFER ({ctypes.get_last_error()})")

    out = open(a.out, "a", encoding="utf-8") if a.out else None
    t0 = time.time()
    n = 0
    print(f"capturing OutputDebugString; {'pid ' + str(a.pid) if a.pid else 'all processes'}", flush=True)
    try:
        while True:
            k32.SetEvent(ready)
            if k32.WaitForSingleObject(data, 500) != WAIT_OBJECT_0:
                if a.seconds and time.time() - t0 > a.seconds:
                    break
                continue
            raw = ctypes.string_at(view, BUF)
            pid = struct.unpack_from("<I", raw, 0)[0]
            text = raw[4:].split(b"\0", 1)[0].decode("utf-8", "replace").rstrip("\r\n")
            if a.pid and pid != a.pid:
                continue
            if pat and not pat.search(text):
                continue
            line = f"[{pid}] {text}"
            print(line, flush=True)
            if out:
                out.write(line + "\n")
                out.flush()
            n += 1
            if a.seconds and time.time() - t0 > a.seconds:
                break
    except KeyboardInterrupt:
        pass
    finally:
        if out:
            out.close()
    print(f"captured {n} lines in {time.time() - t0:.1f}s", flush=True)


if __name__ == "__main__":
    main()
