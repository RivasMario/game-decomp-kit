"""Headless Ghidra pipeline: import + analyze once, then export or apply names.

  python -m dkit.ghidra analyze <exe> <workdir>            # copy exe to <workdir>/bin, import, full analysis
  python -m dkit.ghidra export  <workdir>                  # decomp.jsonl (+ vtables.jsonl) in <workdir>/out
  python -m dkit.ghidra apply   <workdir> <names.jsonl> [--replace]
  python -m dkit.ghidra structs <workdir> <metaclasses.jsonl> [--replace]   # engine class/member structures

Ghidra comes from $GHIDRA_HOME, else the newest ~/tools/ghidra_*. The exe is copied first because Ghidra's
launcher fails on paths like "Program Files (x86)". Logs go to <workdir>/out/*.log. Strip DRM first (SteamStub:
Steamless); `python -m dkit.survey` says if there is any.
"""
import argparse
import glob
import os
import shutil
import subprocess
import sys

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(KIT, "ghidra_scripts")


def ghidra_home():
    home = os.environ.get("GHIDRA_HOME")
    if not home:
        found = sorted(glob.glob(os.path.expanduser("~/tools/ghidra_*")))
        home = found[-1] if found else None
    if not home or not os.path.isdir(home):
        sys.exit("Ghidra not found: set GHIDRA_HOME")
    return home


def find_project(workdir, name):
    """The project to open. Default to the one already in <workdir>/ghidra, so a project made by hand
    (or by an earlier kit version) is reused instead of a new empty one being created beside it."""
    if name:
        return name
    found = glob.glob(os.path.join(workdir, "ghidra", "*.gpr"))
    return os.path.splitext(os.path.basename(found[0]))[0] if len(found) == 1 else "project"


def headless(workdir, args, log, project=None):
    tool = os.path.join(ghidra_home(), "support", "analyzeHeadless" + (".bat" if os.name == "nt" else ""))
    os.makedirs(os.path.join(workdir, "out"), exist_ok=True)
    cmd = [tool, os.path.join(workdir, "ghidra"), find_project(workdir, project), *args,
           "-scriptPath", SCRIPTS, "-log", os.path.join(workdir, "out", log + ".log")]
    print(" ".join(f'"{c}"' if " " in c else c for c in cmd), flush=True)
    with open(os.path.join(workdir, "out", log + ".txt"), "w") as out:
        r = subprocess.run(cmd, stdout=out, stderr=subprocess.STDOUT)
    tail = open(os.path.join(workdir, "out", log + ".txt"), errors="replace").read().splitlines()
    print("\n".join(l for l in tail if "SCRIPT" in l or "ERROR" in l)[-3000:])
    if r.returncode:
        sys.exit(f"analyzeHeadless exited {r.returncode}; see {workdir}/out/{log}.txt")


def program(workdir):
    exes = glob.glob(os.path.join(workdir, "bin", "*"))
    if len(exes) != 1:
        sys.exit(f"expected one binary in {workdir}/bin")
    return os.path.basename(exes[0])


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    subs = []
    p = sub.add_parser("analyze")
    p.add_argument("exe")
    p.add_argument("workdir")
    p.add_argument("--max-cpu", default=str(os.cpu_count() or 4))
    subs.append(p)
    p = sub.add_parser("export")
    p.add_argument("workdir")
    p.add_argument("--unnamed-only", action="store_true", help="only FUN_* functions (libtag needs them all)")
    subs.append(p)
    p = sub.add_parser("apply")
    p.add_argument("workdir")
    p.add_argument("names")
    p.add_argument("--replace", action="store_true", help="also replace names an earlier apply set")
    subs.append(p)
    p = sub.add_parser("structs")
    p.add_argument("workdir")
    p.add_argument("metaclasses", help="dkit.names.metaclasses output")
    p.add_argument("--replace", action="store_true", help="rebuild structures an earlier run created")
    subs.append(p)
    for p in subs:
        p.add_argument("--project", help="Ghidra project name; the default is the .gpr already in "
                                         "<workdir>/ghidra, else 'project'")
    a = ap.parse_args()
    wd = os.path.abspath(a.workdir)

    if a.cmd == "analyze":
        os.makedirs(os.path.join(wd, "bin"), exist_ok=True)
        os.makedirs(os.path.join(wd, "ghidra"), exist_ok=True)
        dst = os.path.join(wd, "bin", os.path.basename(a.exe))
        shutil.copy2(a.exe, dst)
        headless(wd, ["-import", dst, "-overwrite", "-max-cpu", a.max_cpu], "analyze", a.project)
    elif a.cmd == "export":
        out = os.path.join(wd, "out")
        # vtables first: it creates functions for vtable slots Ghidra missed, so the export includes them
        headless(wd, ["-process", program(wd), "-noanalysis",
                      "-postScript", "ExportVtables.java", os.path.join(out, "vtables.jsonl"),
                      "-postScript", "ExportDecomp.java", os.path.join(out, "decomp.jsonl"),
                      *(["unnamed"] if a.unnamed_only else [])], "export", a.project)
    elif a.cmd == "apply":
        headless(wd, ["-process", program(wd), "-noanalysis",
                      "-postScript", "ApplyNames.java", os.path.abspath(a.names),
                      *(["replace"] if a.replace else [])], "apply", a.project)
    elif a.cmd == "structs":
        headless(wd, ["-process", program(wd), "-noanalysis",
                      "-postScript", "ApplyStructs.java", os.path.abspath(a.metaclasses),
                      *(["replace"] if a.replace else [])], "structs", a.project)


if __name__ == "__main__":
    main()
