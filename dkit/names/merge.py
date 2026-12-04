"""Merge every name source into one file for ghidra_scripts/ApplyNames.java.

  python -m dkit.names.merge <out names.jsonl> SOURCE [SOURCE ...] [--libtags libtag.jsonl] [--vtables vtables.jsonl]
                             [--min-confidence medium]

SOURCE is a jsonl file whose lines have "addr" and "name"; list them strongest first (the first name for an
address wins). An optional ":Prefix_" after the path prefixes its names, e.g. regstubs.jsonl:Lua_. AI results
(dkit/ainame, overnight describe.py) can have several lines per address: the last line wins inside a file, and
lines below --min-confidence are dropped. Library tags and vtable classes go into the comment.
Output lines: {"addr", "name", "comment", "source"}.
"""
import argparse
import collections
import json
import os
import re

RANK = {"low": 0, "medium": 1, "high": 2}
IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def clean(name):
    """Ghidra names: identifiers; Class::Method becomes Class_Method (ApplyNames keeps one namespace)."""
    name = name.replace("::", "_").replace(".", "_")
    return name if IDENT.fullmatch(name) and not name.startswith(("FUN_", "DAT_", "LAB_")) else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("sources", nargs="+")
    ap.add_argument("--libtags")
    ap.add_argument("--vtables")
    ap.add_argument("--min-confidence", default="medium", choices=RANK)
    a = ap.parse_args()

    merged = {}
    per_source = collections.Counter()
    for spec in a.sources:
        path, sep, prefix = spec.rpartition(":")
        if not sep or not path or "/" in prefix or "\\" in prefix:  # no prefix (or only a drive letter)
            path, prefix = spec, ""
        latest = {}
        for l in open(path, encoding="utf-8"):
            if not l.strip():
                continue
            r = json.loads(l)
            if RANK.get(r.get("confidence", "high"), 0) < RANK[a.min_confidence]:
                latest.pop(r["addr"].lstrip("0"), None)
                continue
            if r.get("name"):
                latest[r["addr"].lstrip("0")] = r
        for addr, r in latest.items():
            name = clean(prefix + r["name"])
            if name and addr not in merged:
                merged[addr] = {"addr": addr, "name": name, "comment": r.get("summary", ""),
                                "source": os.path.basename(path)}
                per_source[path] += 1

    notes = collections.defaultdict(list)
    if a.libtags:
        for l in open(a.libtags, encoding="utf-8"):
            r = json.loads(l)
            notes[r["addr"]].append(f"library: {r['lib']} ({r['how']})")
    if a.vtables:
        classes = collections.defaultdict(set)
        for l in open(a.vtables, encoding="utf-8"):
            r = json.loads(l)
            classes[r["addr"].lstrip("0")].add(r["class"])
        for addr, cs in classes.items():
            notes[addr].append("vtable of " + ", ".join(sorted(cs)[:4]) + (" ..." if len(cs) > 4 else ""))

    with open(a.out, "w", encoding="utf-8") as out:
        for addr in sorted(set(merged) | set(notes), key=lambda x: int(x, 16)):
            r = merged.get(addr, {"addr": addr, "name": "", "comment": "", "source": ""})
            r["comment"] = "\n".join(filter(None, [r["comment"]] + notes.get(addr, [])))
            out.write(json.dumps(r) + "\n")
    for path, n in per_source.items():
        print(f"{n:>7} names from {path}")
    print(f"{len(merged)} names, {len(notes)} comments -> {a.out}")


if __name__ == "__main__":
    main()
