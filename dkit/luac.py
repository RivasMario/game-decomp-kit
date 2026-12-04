"""Read and disassemble Lua 5.2 bytecode - the layer game logic usually actually lives in.

  python -m dkit.luac dump  <file.luac> [--depth N]      header, protos, constants, upvalues
  python -m dkit.luac dis   <file.luac> [--func PATH]    disassembly, constants resolved to names
  python -m dkit.luac calls <file.luac> [--json]         globals read/written, methods and fields used

Why this is in the kit: when a game scripts its rules, naming native functions will never label a rule, because
no native function implements it. Poker Night is the clean case - 1,453 native Lua bindings exist and not one of
them mentions a bet, a fold or a card; all of that is in 124 compiled scripts. `calls` is the map from a script
to the engine API it drives, which is the join against the registration-stub names from `dkit.names.regstubs`.

The format is Lua 5.2's own `luaU_dump` output and this reader takes the header's word for the widths rather
than assuming them, because a game may build Lua with different ones - Telltale build it with
sizeof(lua_Number) == 4 (32-bit float), not the stock 8.

Telltale encrypt their scripts; `dkit.engines.telltale.blowfish` decrypts them and restores the `\\x1bLua`
signature this reader expects.
"""
import argparse
import collections
import json
import os
import struct
import sys

SIGNATURE = b"\x1bLua"

# name, operand mode. Lua 5.2 has exactly these 40, in this order - the opcode is the low 6 bits.
OPCODES = [
    ("MOVE", "ABC"), ("LOADK", "ABx"), ("LOADKX", "ABx"), ("LOADBOOL", "ABC"), ("LOADNIL", "ABC"),
    ("GETUPVAL", "ABC"), ("GETTABUP", "ABC"), ("GETTABLE", "ABC"), ("SETTABUP", "ABC"), ("SETUPVAL", "ABC"),
    ("SETTABLE", "ABC"), ("NEWTABLE", "ABC"), ("SELF", "ABC"), ("ADD", "ABC"), ("SUB", "ABC"), ("MUL", "ABC"),
    ("DIV", "ABC"), ("MOD", "ABC"), ("POW", "ABC"), ("UNM", "ABC"), ("NOT", "ABC"), ("LEN", "ABC"),
    ("CONCAT", "ABC"), ("JMP", "AsBx"), ("EQ", "ABC"), ("LT", "ABC"), ("LE", "ABC"), ("TEST", "ABC"),
    ("TESTSET", "ABC"), ("CALL", "ABC"), ("TAILCALL", "ABC"), ("RETURN", "ABC"), ("FORLOOP", "AsBx"),
    ("FORPREP", "AsBx"), ("TFORCALL", "ABC"), ("TFORLOOP", "AsBx"), ("SETLIST", "ABC"), ("CLOSURE", "ABx"),
    ("VARARG", "ABC"), ("EXTRAARG", "Ax"),
]
BITRK = 1 << 8  # an ABC operand with this bit set is a constant index, not a register


class Proto:
    def __init__(self):
        self.source = ""
        self.linedefined = self.lastlinedefined = 0
        self.numparams = self.is_vararg = self.maxstack = 0
        self.code = []
        self.constants = []
        self.protos = []
        self.upvalues = []        # [(instack, idx)]
        self.upvalue_names = []
        self.lineinfo = []
        self.locvars = []         # [(name, startpc, endpc)]

    def name(self, i=None):
        where = self.source or "?"
        return f"{where}:{self.linedefined}-{self.lastlinedefined}" if i is None else \
            f"{where}:{self.linedefined} #{i}"


class Reader:
    def __init__(self, data):
        self.d = data
        self.o = 0
        if self.d[:4] != SIGNATURE:
            raise ValueError(f"not Lua bytecode: {self.d[:4]!r} (Telltale scripts need decrypting first)")
        (self.version, self.fmt, self.endian, self.size_int, self.size_size_t,
         self.size_instr, self.size_number, self.integral) = struct.unpack_from("<BBBBBBBB", self.d, 4)
        if self.version != 0x52:
            raise ValueError(f"Lua version {self.version:#x}; this reader is 5.2 (0x52) only")
        if self.endian != 1:
            raise ValueError("big-endian chunks are not supported")
        tail = self.d[12:18]
        if tail != bytes.fromhex("19930d0a1a0a"):
            raise ValueError(f"bad LUAC_TAIL {tail.hex()}")
        self.o = 18
        self.num_fmt = {4: "<f", 8: "<d"}.get(self.size_number)
        if self.integral:
            self.num_fmt = {4: "<i", 8: "<q"}.get(self.size_number)
        if not self.num_fmt:
            raise ValueError(f"sizeof(lua_Number) == {self.size_number} is not supported")

    def u8(self):
        v = self.d[self.o]
        self.o += 1
        return v

    def integer(self):
        v = int.from_bytes(self.d[self.o:self.o + self.size_int], "little", signed=True)
        self.o += self.size_int
        return v

    def size(self):
        v = int.from_bytes(self.d[self.o:self.o + self.size_size_t], "little")
        self.o += self.size_size_t
        return v

    def number(self):
        v = struct.unpack_from(self.num_fmt, self.d, self.o)[0]
        self.o += self.size_number
        return v

    def string(self):
        n = self.size()
        if n == 0:
            return None
        s = self.d[self.o:self.o + n - 1]  # the stored length counts the NUL
        self.o += n
        return s.decode("utf-8", "replace")

    def instruction(self):
        v = int.from_bytes(self.d[self.o:self.o + self.size_instr], "little")
        self.o += self.size_instr
        return v

    def function(self):
        f = Proto()
        f.linedefined = self.integer()
        f.lastlinedefined = self.integer()
        f.numparams, f.is_vararg, f.maxstack = self.u8(), self.u8(), self.u8()
        f.code = [self.instruction() for _ in range(self.integer())]
        for _ in range(self.integer()):
            t = self.u8()
            if t == 0:
                f.constants.append(None)
            elif t == 1:
                f.constants.append(bool(self.u8()))
            elif t == 3:
                f.constants.append(self.number())
            elif t == 4:
                f.constants.append(self.string())
            else:
                raise ValueError(f"constant type {t} at {self.o:#x}")
        f.protos = [self.function() for _ in range(self.integer())]
        f.upvalues = [(self.u8(), self.u8()) for _ in range(self.integer())]
        f.source = self.string() or ""
        f.lineinfo = [self.integer() for _ in range(self.integer())]
        f.locvars = [(self.string(), self.integer(), self.integer()) for _ in range(self.integer())]
        f.upvalue_names = [self.string() for _ in range(self.integer())]
        return f


def load(path):
    with open(path, "rb") as fh:
        r = Reader(fh.read())
    return r, r.function()


def decode(instr):
    op = instr & 0x3F
    a = (instr >> 6) & 0xFF
    c = (instr >> 14) & 0x1FF
    b = (instr >> 23) & 0x1FF
    bx = (instr >> 14) & 0x3FFFF
    return op, a, b, c, bx, bx - 131071


def kstr(f, idx):
    """A constant rendered for a listing."""
    if 0 <= idx < len(f.constants):
        v = f.constants[idx]
        return f'"{v}"' if isinstance(v, str) else repr(v)
    return f"K{idx}?"


def rk(f, x):
    """An ABC operand: a register, or a constant when the BITRK bit is set."""
    return kstr(f, x & (BITRK - 1)) if x & BITRK else f"R{x}"


def upval(f, i):
    if 0 <= i < len(f.upvalue_names) and f.upvalue_names[i]:
        return f.upvalue_names[i]
    return f"U{i}"


def disassemble(f):
    """[(pc, line, text)] for one proto."""
    out = []
    for pc, instr in enumerate(f.code):
        op, a, b, c, bx, sbx = decode(instr)
        name, mode = OPCODES[op] if op < len(OPCODES) else (f"OP{op}", "ABC")
        if name in ("GETTABUP", "SETTABUP"):
            # the global table is upvalue _ENV, so this is how a script reads or writes a global
            tbl = upval(f, b if name == "GETTABUP" else a)
            key = rk(f, c if name == "GETTABUP" else b)
            text = f"{name:<9} R{a} {tbl}[{key}]" if name == "GETTABUP" else \
                f"{name:<9} {tbl}[{key}] := {rk(f, c)}"
        elif name in ("GETTABLE", "SELF"):
            text = f"{name:<9} R{a} R{b}[{rk(f, c)}]"
        elif name == "SETTABLE":
            text = f"{name:<9} R{a}[{rk(f, b)}] := {rk(f, c)}"
        elif name in ("LOADK", "CLOSURE"):
            text = f"{name:<9} R{a} " + (kstr(f, bx) if name == "LOADK" else f"proto#{bx}")
        elif mode == "AsBx":
            text = f"{name:<9} R{a} -> {pc + 1 + sbx}"
        elif mode == "Ax":
            text = f"{name:<9} {bx}"
        elif name in ("CALL", "TAILCALL"):
            text = f"{name:<9} R{a} nargs={b - 1 if b else 'all'} nres={c - 1 if c else 'all'}"
        elif name in ("GETUPVAL", "SETUPVAL"):
            text = f"{name:<9} R{a} {upval(f, b)}"
        else:
            text = f"{name:<9} R{a} {rk(f, b)} {rk(f, c)}"
        out.append((pc, f.lineinfo[pc] if pc < len(f.lineinfo) else 0, text))
    return out


def walk(f, path="main"):
    yield path, f
    for i, p in enumerate(f.protos):
        yield from walk(p, f"{path}/{i}")


def proto_names(f):
    """{proto index: the name the source gave it}, read from how the parent stores each CLOSURE.

    `local function Foo` stores into a local declared at that pc, `function Foo` into _ENV, and
    `function T.Foo`/`T:Foo` into a table with the name as a constant key. That covers every form these
    scripts use, so a proto almost always recovers its real name instead of an index."""
    out = {}
    for pc, instr in enumerate(f.code):
        op, a, b, c, bx, _ = decode(instr)
        if (OPCODES[op][0] if op < len(OPCODES) else "") != "CLOSURE":
            continue
        name = None
        for nxt in f.code[pc + 1:pc + 3]:
            nop, na, nb, nc, _, _ = decode(nxt)
            nname = OPCODES[nop][0] if nop < len(OPCODES) else ""
            if nname == "SETTABUP" and nc == a and upval(f, na) == "_ENV" and nb & BITRK:
                name = f.constants[nb & (BITRK - 1)]
            elif nname == "SETTABLE" and nc == a and nb & BITRK:
                name = f.constants[nb & (BITRK - 1)]
            if name:
                break
        if not name:  # local function: the local is declared right after the CLOSURE
            for vn, start, _end in f.locvars:
                if vn and start in (pc + 1, pc + 2):
                    name = vn
                    break
        out[bx] = name if isinstance(name, str) else None
    return out


def symbols(root, script=""):
    """One record per function: its real name, line range, parameters, locals and upvalues."""
    rows = []
    for path, f in walk(root):
        parent_path = path.rsplit("/", 1)[0] if "/" in path else None
        idx = int(path.rsplit("/", 1)[1]) if "/" in path else None
        name = None
        if parent_path is not None:
            parent = root
            for step in parent_path.split("/")[1:]:
                parent = parent.protos[int(step)]
            name = proto_names(parent).get(idx)
        rows.append({"script": script, "path": path, "name": name or ("main" if idx is None else None),
                     "source": f.source, "line_from": f.linedefined, "line_to": f.lastlinedefined,
                     "params": f.numparams, "vararg": bool(f.is_vararg),
                     "locals": [v[0] for v in f.locvars if v[0]],
                     "upvalues": [u for u in f.upvalue_names if u]})
    return rows


def collect_calls(root):
    """What the chunk touches by name: globals read and written, methods invoked, table fields used."""
    got = collections.Counter()
    setg = collections.Counter()
    methods = collections.Counter()
    fields = collections.Counter()
    for _, f in walk(root):
        for instr in f.code:
            op, a, b, c, bx, _ = decode(instr)
            name = OPCODES[op][0] if op < len(OPCODES) else ""
            if name == "GETTABUP" and upval(f, b) == "_ENV" and c & BITRK:
                v = f.constants[c & (BITRK - 1)]
                if isinstance(v, str):
                    got[v] += 1
            elif name == "SETTABUP" and upval(f, a) == "_ENV" and b & BITRK:
                v = f.constants[b & (BITRK - 1)]
                if isinstance(v, str):
                    setg[v] += 1
            elif name == "SELF" and c & BITRK:
                v = f.constants[c & (BITRK - 1)]
                if isinstance(v, str):
                    methods[v] += 1
            elif name in ("GETTABLE", "SETTABLE"):
                k = c if name == "GETTABLE" else b
                if k & BITRK:
                    v = f.constants[k & (BITRK - 1)]
                    if isinstance(v, str):
                        fields[v] += 1
    return {"globals_read": got, "globals_written": setg, "methods": methods, "fields": fields}


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("dump")
    p.add_argument("file")
    p.add_argument("--depth", type=int, default=1, help="how deep to list nested protos")
    p = sub.add_parser("dis")
    p.add_argument("file")
    p.add_argument("--func", help="one proto path, e.g. main/3/0; the default is all of them")
    p = sub.add_parser("calls")
    p.add_argument("file")
    p.add_argument("--json", action="store_true")
    p.add_argument("--top", type=int, default=25)
    p = sub.add_parser("symbols")
    p.add_argument("file")
    p.add_argument("--out", help="append the records as jsonl instead of printing them")
    a = ap.parse_args()
    opt = a

    r, root = load(a.file)
    if a.cmd == "dump":
        print(f"Lua {r.version:#x} fmt {r.fmt} int {r.size_int} size_t {r.size_size_t} "
              f"instr {r.size_instr} number {r.size_number}"
              f"{' (integral)' if r.integral else ''}")
        for path, f in walk(root):
            if path.count("/") > opt.depth:
                continue
            print(f"{path:<14} {f.name()} params={f.numparams} vararg={f.is_vararg} "
                  f"stack={f.maxstack} code={len(f.code)} consts={len(f.constants)} "
                  f"protos={len(f.protos)} upvals={[n for n in f.upvalue_names]}")
            names = [v for v in f.constants if isinstance(v, str)]
            if names:
                print(f"{'':14} strings: {names[:12]}")
    elif a.cmd == "dis":
        for path, f in walk(root):
            if opt.func and path != opt.func:
                continue
            print(f"=== {path}  {f.name()}  params={f.numparams} stack={f.maxstack}")
            for pc, line, text in disassemble(f):
                print(f"  {pc:>5} [{line:>5}] {text}")
            if opt.func:
                return
    elif a.cmd == "symbols":
        rows = symbols(root, os.path.basename(a.file))
        if opt.out:
            with open(opt.out, "a", encoding="utf-8") as fh:
                for r in rows:
                    fh.write(json.dumps(r) + "\n")
            named = sum(1 for r in rows if r["name"])
            print(f"{len(rows)} functions ({named} named), "
                  f"{sum(len(r['locals']) for r in rows)} locals -> {opt.out}")
        else:
            for r in rows:
                print(f"{r['path']:<12} {r['name'] or '?':<36} lines {r['line_from']}-{r['line_to']} "
                      f"params={r['params']}")
                if r["locals"]:
                    print(f"{'':12} locals: {', '.join(r['locals'][:14])}"
                          f"{' ...' if len(r['locals']) > 14 else ''}")
    elif a.cmd == "calls":
        res = collect_calls(root)
        if opt.json:
            json.dump({k: dict(v) for k, v in res.items()}, sys.stdout, indent=1)
            print()
        else:
            for k, v in res.items():
                print(f"--- {k} ({len(v)} distinct)")
                for n, cnt in v.most_common(opt.top):
                    print(f"   {cnt:>5}  {n}")


if __name__ == "__main__":
    main()
