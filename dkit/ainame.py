"""Name unknown functions with a local LLM. The generic form of the per-game overnight job.

  python -m dkit.ainame decomp.jsonl results.jsonl [--model M] [--host URL]
         [--names merged.jsonl]   known names (free passes) used for neighbours; never re-asked
         [--skip libtag.jsonl]    addresses to leave alone (library code)
         [--shard i/N]            this worker takes every Nth function; run N workers in parallel
         [--redo REGEX]           re-run functions whose latest name matches
         [--order bottom-up|size] bottom-up (default) names callees before callers
         [--limit N] [--num-ctx N] [--timeout S]

Resumable: skips addresses already in the output. A re-run appends, and readers take the LAST line per address.
Output: {"addr", "ghidra_name", "name", "summary", "confidence", "model"}.

Never name the game or product in the prompt. Doing so in the first Poker Night run made the model stamp 6,494
functions ProcessInventoryItem; the prompt gives the engine and libraries only.
"""
import argparse
import collections
import json
import re
import sys
import time
import urllib.request

DEFAULT_HOST = "http://127.0.0.1:11434/api/chat"  # override with --host

SYSTEM = (
    "You read Ghidra decompiler output from a game engine binary (C++ compiled with MSVC, with scripting, "
    "graphics and audio middleware). Reply with JSON only: "
    '{"name": "<PascalCase name, or Class_Method when the class is known>", '
    '"summary": "<one sentence: what it does, naming the data it reads or writes>", '
    '"confidence": "high|medium|low"}. '
    "Use callee names, strings and class names as evidence. high = a string or a named callee settles it; "
    "medium = the behaviour is clear, the purpose inferred; low = only the shape is known. "
    "Never put FUN_, DAT_ or an address in a name. "
    "If nothing identifies the purpose, describe the operation (CopyBuffer, FreeIfOwned), never UnknownFunction."
)

FUN = re.compile(r"\bFUN_([0-9a-f]+)\b")


def with_names(text, names):
    return FUN.sub(lambda m: names.get(m.group(1).lstrip("0"), m.group(0)), text)


def ask(host, model, fn, timeout, names, classes, num_ctx, usage=None):
    cls = sorted(classes.get(fn["addr"].lstrip("0"), ()))
    head = f"Method of class: {', '.join(cls)}\n" if cls else ""
    u = (usage or {}).get(fn["addr"].lstrip("0"))
    if u:
        # deliberately short: tier A runs at num_ctx 2048, where an over-long prompt was silently truncated
        if not cls and u.get("classes"):
            head += f"Class: {', '.join(u['classes'][:1])}\n"
        if u.get("subsystems"):
            head += f"Engine areas that reach it: {', '.join(u['subsystems'][:3])}\n"
        if u.get("scripts"):
            head += f"Driven by script: {', '.join(u['scripts'][:2])}\n"
    prompt = (f"Function: {fn['name']}\n{head}"
              f"Called by: {with_names(', '.join(fn['callers']), names) or 'none'}\n"
              f"Calls: {with_names(', '.join(fn['callees']), names) or 'none'}\n\n"
              f"{with_names(fn['c'], names)}")
    body = json.dumps({"model": model, "stream": False, "format": "json",
                       "options": {"temperature": 0.2, "num_ctx": num_ctx},
                       "messages": [{"role": "system", "content": SYSTEM},
                                    {"role": "user", "content": prompt}]}).encode()
    req = urllib.request.Request(host, body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(json.loads(r.read())["message"]["content"])


def load_addr_set(path):
    out = set()
    if path:
        for l in open(path, encoding="utf-8"):
            if l.strip():
                out.add(json.loads(l)["addr"].lstrip("0"))
    return out


def order_bottom_up(todo):
    """Callees before callers, so a caller's prompt can use real callee names.

    Depth = longest callee chain inside the set, by iterative post-order DFS with a memo (recursion and a
    per-path 'seen' set are far too slow at ~30k functions). A back edge (cycle) contributes 0.
    """
    by_addr = {f["addr"].lstrip("0"): f for f in todo}
    callees = {a: [m.group(1).lstrip("0") for m in (FUN.fullmatch(c) for c in f["callees"]) if m]
               for a, f in by_addr.items()}
    depth, on_stack = {}, set()
    for root in by_addr:
        if root in depth:
            continue
        stack = [(root, False)]
        while stack:
            addr, expanded = stack.pop()
            if expanded:
                on_stack.discard(addr)
                depth[addr] = max((1 + depth[c] for c in callees[addr] if c in depth), default=0)
                continue
            if addr in depth or addr in on_stack:
                continue
            on_stack.add(addr)
            stack.append((addr, True))
            for c in callees[addr]:
                if c in by_addr and c not in depth and c not in on_stack:
                    stack.append((c, False))
    return sorted(todo, key=lambda f: (depth.get(f["addr"].lstrip("0"), 0), f["size"]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("decomp")
    ap.add_argument("out")
    ap.add_argument("--model", default="qwen2.5-coder:14b")
    ap.add_argument("--host", default=DEFAULT_HOST)
    ap.add_argument("--names", help="jsonl of known good names {addr,name} from the free passes")
    ap.add_argument("--prev", action="append", default=[],
                    help="earlier results file(s) for resume/redo state; use when sharded workers each write "
                         "their own output. Repeatable. The output file is always read too.")
    ap.add_argument("--skip", help="jsonl of addresses to leave alone (e.g. libtag.jsonl)")
    ap.add_argument("--shard", help="i/N: this worker takes functions where index %% N == i")
    ap.add_argument("--redo", help="regex: re-run functions whose latest name matches")
    ap.add_argument("--order", default="bottom-up", choices=("bottom-up", "size"))
    ap.add_argument("--vtables")
    ap.add_argument("--usage", help="dkit.names.usage output: adds the subsystems that reach a function, its "
                                     "class and the scripts that drive it. Kept to a few short lines, because "
                                     "a small num_ctx tier has little room to spare")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--max-chars", type=int, default=12000)
    ap.add_argument("--min-chars", type=int, default=0,
                    help="skip functions whose C is shorter than this; with --max-chars it selects a size "
                         "tier, so each run can use a context that fits its tier")
    ap.add_argument("--min-size", type=int, default=24)
    ap.add_argument("--min-callers", type=int, default=0,
                    help="skip functions with fewer callers than this. Measured on Poker Night: 5,307 of "
                         "27,240 named functions (19.5%%) were under 64 bytes with no callers at all - "
                         "compiler-generated thunks, including all 658 the model called FreeResourceWrapper "
                         "and all 424 it called UpdateMemoryBlock. --min-callers 1 drops that work entirely")
    ap.add_argument("--num-ctx", type=int, default=8192)
    ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("--dry-run", action="store_true", help="print what this worker would do, then exit")
    a = ap.parse_args()

    latest = {}
    for src in list(a.prev) + [a.out]:  # the output last: this worker's own lines win
        try:
            for l in open(src, encoding="utf-8"):
                if l.strip():
                    r = json.loads(l)
                    latest[r["addr"].lstrip("0")] = r.get("name", "")
        except FileNotFoundError:
            pass
    redo = re.compile(a.redo, re.I) if a.redo else None

    names = {addr: n for addr, n in latest.items() if n and not (redo and redo.search(n))}
    if a.names:
        for l in open(a.names, encoding="utf-8"):
            if l.strip():
                r = json.loads(l)
                if r.get("name"):
                    names[r["addr"].lstrip("0")] = r["name"]
    usage = {}
    if a.usage:
        for l in open(a.usage, encoding="utf-8"):
            if l.strip():
                r = json.loads(l)
                usage[r["addr"].lstrip("0")] = r
    classes = collections.defaultdict(set)
    if a.vtables:
        for l in open(a.vtables, encoding="utf-8"):
            if l.strip():
                r = json.loads(l)
                classes[r["addr"].lstrip("0")].add(r["class"])

    skip = load_addr_set(a.skip)
    known = set(a.names and names or ())
    # an empty name means a failed/truncated call - never treat it as done
    done = {addr for addr, n in latest.items() if n and not (redo and redo.search(n))}
    todo = []
    for l in open(a.decomp, encoding="utf-8"):
        if not l.strip():
            continue
        f = json.loads(l)
        addr = f["addr"].lstrip("0")
        if not f["unnamed"] or addr in done or addr in skip or f["size"] < a.min_size \
                or not (a.min_chars <= len(f["c"]) <= a.max_chars):
            continue
        if a.names and addr in known and not (redo and redo.search(names.get(addr, ""))):
            continue  # a free pass already named it; no model call
        todo.append(f)

    todo = order_bottom_up(todo) if a.order == "bottom-up" else sorted(todo, key=lambda f: f["size"])
    if a.shard:
        i, n = (int(x) for x in a.shard.split("/"))
        todo = [f for k, f in enumerate(todo) if k % n == i]
    if a.limit:
        todo = todo[:a.limit]
    print(f"{time.strftime('%F %T')} {len(done)} done, {len(todo)} to go "
          f"(model {a.model}{', shard ' + a.shard if a.shard else ''})", flush=True)

    if a.dry_run:
        return
    t0 = time.time()
    with open(a.out, "a", encoding="utf-8") as out:
        for i, fn in enumerate(todo, 1):
            try:
                r = ask(a.host, a.model, fn, a.timeout, names, classes, a.num_ctx, usage)
            except Exception as e:
                print(f"{fn['addr']} failed: {e}", file=sys.stderr, flush=True)
                time.sleep(5)
                continue
            name = str(r.get("name", ""))
            out.write(json.dumps({"addr": fn["addr"], "ghidra_name": fn["name"], "name": name,
                                  "summary": str(r.get("summary", "")),
                                  "confidence": r.get("confidence", "low"), "model": a.model}) + "\n")
            out.flush()
            if name:
                names[fn["addr"].lstrip("0")] = name  # later callers see it
            if i % 50 == 0:
                print(f"{time.strftime('%F %T')} {i}/{len(todo)} {i / (time.time() - t0) * 3600:.0f}/h "
                      f"last={name}", flush=True)
    print(f"{time.strftime('%F %T')} finished {len(todo)}", flush=True)


if __name__ == "__main__":
    main()
