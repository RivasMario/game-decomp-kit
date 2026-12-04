"""Names and source modules from the strings a function uses (assert/log messages, __FUNCTION__, __FILE__).

  python -m dkit.names.strnames <decomp.jsonl> <out.jsonl>

  "CPlayer::Update: bad state"   -> name CPlayer::Update
  "DrawLines2D: %s"              -> name DrawLines2D (CamelCase prefix before ": ")
  "...\\Engine\\SaveLoadManager.cpp" -> module SaveLoadManager (kept as a hint, not a name)

A name is taken only when the function's strings give exactly one candidate. Shipping builds strip most of this
(Poker Night: a few dozen); debug-heavy builds give thousands. Output: {"addr", "name"?, "module"?, "evidence"}.
"""
import argparse
import json
import re

STR = re.compile(r'"((?:[^"\\]|\\.)*)"')
QUALIFIED = re.compile(r"([A-Za-z_]\w*(?:::~?[A-Za-z_]\w*)+)(?=[:(\s]|$)")
PREFIX = re.compile(r"([A-Z][a-z0-9]+(?:[A-Z][A-Za-z0-9]*)+)(?:\(\))?: ")  # CamelCase with two or more words
SOURCE = re.compile(r"([A-Za-z_]\w*)\.(?:cpp|cc|cxx|c)\b")
NOT_OURS = re.compile(r"^(std|ios_base|boost|Concurrency|stdext)::")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("decomp")
    ap.add_argument("out")
    a = ap.parse_args()
    names = modules = 0
    with open(a.out, "w", encoding="utf-8") as out:
        for l in open(a.decomp, encoding="utf-8"):
            f = json.loads(l)
            if not f["unnamed"]:
                continue
            strs = STR.findall(f["c"])
            cands, evidence, mods = set(), [], set()
            for s in strs:
                m = QUALIFIED.match(s) or PREFIX.match(s)
                if m and not NOT_OURS.match(m.group(1)):
                    cands.add(m.group(1))
                    evidence.append(s[:80])
                mods.update(SOURCE.findall(s))
            row = {}
            if len(cands) == 1:
                row["name"] = cands.pop()
                names += 1
            if len(mods) == 1:
                row["module"] = mods.pop()
                modules += 1
            if row:
                row = {"addr": f["addr"].lstrip("0"), **row, "evidence": evidence[:2], "source": "strings"}
                out.write(json.dumps(row) + "\n")
    print(f"{names} names, {modules} source modules -> {a.out}")


if __name__ == "__main__":
    main()
