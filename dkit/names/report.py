"""Quality report over an AI naming run (describe.py / dkit ainame output).

  python -m dkit.names.report results.jsonl [--decomp decomp.jsonl] [--libtags libtag.jsonl]
                              [--baseline first-run.jsonl] [--examples N]

results.jsonl has one or more lines per function {addr, name, summary, confidence}; the last line per addr wins
(a redo appends). Reports coverage, confidence spread, a junk estimate, and the worst duplicate names. With
--decomp it also reports how many functions are still unnamed; with --libtags, how much of the named set is library
code the AI need not have touched; with --baseline (the pre-redo file) it reports what the redo changed.
"""
import argparse
import collections
import json
import re

# A name is "junk" when it carries no specific meaning the AI could act on.
JUNK = [
    ("unknown", re.compile(r"unknown|unnamed|^(sub|func|fun|proc)\d*$|^f\d+$", re.I)),
    ("generic", re.compile(r"^(process|handle|do|update|get|set|call|run|execute|check)"
                           r"(data|value|buffer|object|item|resource|state|thing|stuff|func\w*)?\d*$", re.I)),
    ("placeholder", re.compile(r"todo|fixme|dummy|temp\d*$|example|placeholder", re.I)),
]


def last_per_addr(path):
    latest = {}
    for l in open(path, encoding="utf-8"):
        if l.strip():
            r = json.loads(l)
            latest[r["addr"].lstrip("0")] = r
    return latest


def junk_kind(name):
    if not name:
        return "empty"
    for kind, pat in JUNK:
        if pat.search(name):
            return kind
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("results")
    ap.add_argument("--decomp")
    ap.add_argument("--libtags")
    ap.add_argument("--baseline", help="the pre-redo results file, to measure what the redo changed")
    ap.add_argument("--examples", type=int, default=8)
    ap.add_argument("--overused", type=int, default=10, help="a name on this many functions counts as weak")
    a = ap.parse_args()

    latest = last_per_addr(a.results)
    names = {k: r.get("name", "") for k, r in latest.items()}
    total = len(latest)
    conf = collections.Counter(r.get("confidence", "?") for r in latest.values())
    junk = collections.Counter()
    for n in names.values():
        k = junk_kind(n)
        if k:
            junk[k] += 1
    junk_total = sum(junk.values())

    print(f"results: {total} functions named")
    print(f"  confidence  " + ", ".join(f"{k} {conf[k]}" for k in ("high", "medium", "low") if conf.get(k))
          + (f", other {sum(v for kk, v in conf.items() if kk not in ('high', 'medium', 'low'))}"
             if any(kk not in ('high', 'medium', 'low') for kk in conf) else ""))
    print(f"  junk        {junk_total} ({junk_total / total * 100:.1f}%)  "
          + ", ".join(f"{k} {v}" for k, v in junk.most_common()))

    dups = collections.Counter(n for n in names.values() if n and not junk_kind(n))
    # a real name is near-unique; a name shared by many functions is a weak guess (e.g. a leading-label cluster)
    overused = sum(c for n, c in dups.items() if c >= a.overused)
    print(f"  over-used   {overused} functions ({overused / total * 100:.1f}%) share a name used by "
          f">= {a.overused} functions; with junk that is {(overused + junk_total) / total * 100:.1f}% weak")
    many = [(n, c) for n, c in dups.most_common(a.examples) if c > 1]
    if many:
        print(f"  top duplicate names (a name on many functions is usually a weak guess):")
        for n, c in many:
            print(f"    {c:>5}  {n}")

    if a.decomp:
        addrs = {json.loads(l)["addr"].lstrip("0") for l in open(a.decomp, encoding="utf-8") if l.strip()}
        unnamed = {json.loads(l)["addr"].lstrip("0") for l in open(a.decomp, encoding="utf-8")
                   if l.strip() and json.loads(l)["unnamed"]}
        covered = len(unnamed & set(latest))
        print(f"  coverage    {covered}/{len(unnamed)} unnamed functions have an AI name "
              f"({covered / max(len(unnamed), 1) * 100:.1f}%); {len(addrs)} functions total")

    if a.libtags:
        lib = {json.loads(l)["addr"].lstrip("0") for l in open(a.libtags, encoding="utf-8") if l.strip()}
        overlap = len(lib & set(latest))
        print(f"  library     {overlap} named functions are tagged library code "
              f"({overlap / total * 100:.1f}% of names) — skip these before the next AI run")

    if a.baseline:
        base = {k: r.get("name", "") for k, r in last_per_addr(a.baseline).items()}
        shared = set(base) & set(names)
        changed = [k for k in shared if base[k] != names[k]]
        fixed = sum(1 for k in changed if junk_kind(base[k]) and not junk_kind(names[k]))
        broke = sum(1 for k in changed if not junk_kind(base[k]) and junk_kind(names[k]))
        base_junk = sum(1 for k in shared if junk_kind(base[k]))
        now_junk = sum(1 for k in shared if junk_kind(names[k]))
        print(f"  redo        {len(changed)} of {len(shared)} names changed; "
              f"junk {base_junk} -> {now_junk} ({fixed} junk->good, {broke} good->junk)")
        for k in changed[:a.examples]:
            print(f"    {k}: {base[k]!r} -> {names[k]!r}")


if __name__ == "__main__":
    main()
