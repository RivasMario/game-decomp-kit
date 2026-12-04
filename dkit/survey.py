"""First look at a game: what the main exe is, what engine and middleware it uses, what the data files are.

  python -m dkit.survey <game dir or exe> [--exe NAME] [--json out.json]

Reads only; prints a summary. With a directory it picks the largest .exe (or --exe) as the main binary and scans
the DLLs and data files next to it.
"""
import argparse
import collections
import json
import os
import re
import sys

from .pe import PE

# (label, kind, needles). A needle matches a DLL file name (lower case, "dll:" prefix) or bytes in the exe/DLLs.
FINGERPRINTS = [
    ("Lua", "scripting", [b"$LuaVersion: ", b"attempt to call a %s value", b"'__index' chain too long"]),
    ("LuaJIT", "scripting", [b"LuaJIT", "dll:lua51.dll"]),
    ("Python", "scripting", ["dll:python", b"Py_Initialize"]),
    ("Squirrel", "scripting", [b"squirrel", b"sq_newclosure"]),
    ("Papyrus", "scripting", [b"Papyrus"]),
    ("Mono / Unity", "engine", ["dll:unityplayer.dll", "dll:mono-2.0-bdwgc.dll", b"UnityEngine"]),
    ("Unreal Engine", "engine", [b"/Script/Engine", b"UnrealEngine", b"FEngineLoop"]),
    ("Gamebryo / Creation", "engine", [b"NiNode", b"Gamebryo", b"BSFadeNode"]),
    ("Source", "engine", ["dll:tier0.dll", "dll:vstdlib.dll", b"CBaseEntity"]),
    ("id Tech", "engine", [b"idTech", b"idCommon"]),
    ("CryEngine", "engine", [b"CryEngine", b"CrySystem"]),
    ("Godot", "engine", [b"Godot Engine"]),
    ("RenderWare", "engine", [b"RwEngine", b"RenderWare"]),
    ("Telltale Tool", "engine", [b"ttarch", b"TelltaleTool", b".ttarch2"]),
    ("GameMaker", "engine", [b"GameMaker", b"YoYo"]),
    ("FMOD", "audio", ["dll:fmod", b"FMOD_"]),
    ("Wwise", "audio", [b"AK::SoundEngine", b"Wwise"]),
    ("Miles", "audio", ["dll:mss32.dll", "dll:mss64.dll", b"AIL_startup"]),
    ("Bink", "video", ["dll:bink", b"BinkOpen"]),
    ("Oodle", "compression", ["dll:oo2core", b"Oodle"]),
    ("zlib", "compression", [b"inflate 1.", b"deflate 1."]),
    ("Havok", "physics", [b"hkBaseObject", b"Havok"]),
    ("PhysX", "physics", ["dll:physx", b"PxCreatePhysics"]),
    ("Scaleform", "ui", [b"Scaleform", b"GFxMovie"]),
    ("Steamworks", "platform", ["dll:steam_api", b"SteamAPI_Init"]),
    ("EOS", "platform", ["dll:eossdk", b"EOS_Platform_Create"]),
]
RENDERERS = {"d3d9.dll": "D3D9", "d3d10.dll": "D3D10", "d3d11.dll": "D3D11", "d3d12.dll": "D3D12",
             "opengl32.dll": "OpenGL", "vulkan-1.dll": "Vulkan", "ddraw.dll": "DirectDraw", "d3d8.dll": "D3D8"}
PROTECTION_SECTIONS = {".bind": "SteamStub (strip before Ghidra: Steamless)", ".themida": "Themida",
                       ".winlice": "Themida/WinLicense", ".vmp0": "VMProtect", ".vmp1": "VMProtect",
                       ".enigma1": "Enigma", "UPX0": "UPX", ".arch": "possibly Denuvo", ".xpdata": "possibly Denuvo"}
SKIP_DATA = {".exe", ".dll", ".pdb", ".txt", ".ini", ".cfg", ".log", ".json", ".xml", ".url", ".ico", ".vdf"}


def scan(blob, needles):
    return [n for n in needles if isinstance(n, bytes) and n in blob]


def exe_report(path):
    pe = PE.load(path)
    d = pe.data
    rich = pe.rich
    lua = re.search(rb"Lua (5\.\d)", d)
    return {
        "file": os.path.basename(path),
        "size": len(d),
        "machine": pe.machine,
        "image_base": hex(pe.image_base),
        "sections": [s.name for s in pe.sections],
        "protection": sorted({v for s in pe.sections for k, v in PROTECTION_SECTIONS.items() if s.name == k}),
        "imports": pe.imports,
        "renderer": sorted({v for k, v in RENDERERS.items() if k in pe.imports}),
        "pdb": pe.pdb,
        "compiler": f"MSVC (Rich header, newest build {max(b for _, b, _ in rich)})" if rich else "no Rich header",
        "rtti_classes": len(set(re.findall(rb"\.\?A[VU][^\0]{1,200}?@@", d))),
        "lua_version": lua.group(1).decode() if lua else None,
    }


def data_report(root, top=25):
    by_ext = collections.defaultdict(lambda: [0, 0, collections.Counter()])
    for dp, _, files in os.walk(root):
        for f in files:
            ext = os.path.splitext(f)[1].lower() or "(none)"
            if ext in SKIP_DATA:
                continue
            p = os.path.join(dp, f)
            try:
                size = os.path.getsize(p)
                with open(p, "rb") as h:
                    head = h.read(4)
            except OSError:
                continue
            e = by_ext[ext]
            e[0] += 1
            e[1] += size
            e[2][head] += 1
    rows = sorted(by_ext.items(), key=lambda kv: -kv[1][1])[:top]
    return [{"ext": ext, "files": n, "bytes": size,
             "magic": [m.hex() + (f" '{m.decode('latin-1')}'" if m.isascii() and m.decode().isprintable() else "")
                       for m, _ in magic.most_common(3)]}
            for ext, (n, size, magic) in rows]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--exe", help="main exe name when the directory has several")
    ap.add_argument("--json", help="also write the report here")
    a = ap.parse_args()

    if os.path.isdir(a.path):
        root = a.path
        exes = [os.path.join(dp, f) for dp, _, fs in os.walk(root) for f in fs if f.lower().endswith(".exe")]
        if a.exe:
            exes = [e for e in exes if os.path.basename(e).lower() == a.exe.lower()]
        if not exes:
            sys.exit("no .exe found")
        main_exe = max(exes, key=os.path.getsize)
    else:
        main_exe, root = a.path, os.path.dirname(os.path.abspath(a.path))

    rep = exe_report(main_exe)
    dlls = sorted(f.lower() for dp, _, fs in os.walk(os.path.dirname(main_exe)) for f in fs if f.lower().endswith(".dll"))
    blobs = [open(main_exe, "rb").read()]
    for f in dlls:
        p = os.path.join(os.path.dirname(main_exe), f)
        if os.path.exists(p) and os.path.getsize(p) < 64 << 20:
            blobs.append(open(p, "rb").read())
    found = []
    for label, kind, needles in FINGERPRINTS:
        hits = [n for n in needles if isinstance(n, str) and any(d.startswith(n[4:]) for d in dlls)]
        for b in blobs:
            hits += [n.decode("latin-1") for n in scan(b, needles)]
        if hits:
            found.append({"name": label, "kind": kind, "evidence": sorted(set(hits))[:4]})
    rep["dlls"] = dlls
    rep["middleware"] = found
    rep["data"] = data_report(root) if os.path.isdir(a.path) else []

    print(f"{rep['file']}: {rep['machine']}, {rep['size'] / 1e6:.1f} MB, base {rep['image_base']}, {rep['compiler']}")
    print(f"  sections   {' '.join(rep['sections'])}")
    print(f"  protection {', '.join(rep['protection']) or 'none seen'}")
    print(f"  renderer   {', '.join(rep['renderer']) or '?'}")
    print(f"  RTTI       {rep['rtti_classes']} class names" + (f", PDB {rep['pdb']}" if rep["pdb"] else ""))
    if rep["lua_version"]:
        print(f"  Lua        {rep['lua_version']}")
    print("  middleware")
    for m in found:
        print(f"    {m['kind']:<12} {m['name']:<20} {', '.join(m['evidence'])}")
    if rep["data"]:
        print("  data files (largest first)")
        for r in rep["data"]:
            print(f"    {r['ext']:<10} {r['files']:>6} files {r['bytes'] / 1e6:>10.1f} MB  {'; '.join(r['magic'])}")
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(rep, f, indent=1)


if __name__ == "__main__":
    main()
