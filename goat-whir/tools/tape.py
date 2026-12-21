"""Fixed-width straight-line program, split at explicit transaction boundaries."""

import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.append(str(ROOT.parent / "risc0-succinct/tools"))
from gsr import Script, assemble, evalscript


@dataclass(eq=False)
class Wire:
    size: int
    offset: int | None = None  # input byte offset, otherwise computed
    label: str = ""


@dataclass
class Step:
    name: str
    ops: list = field(default_factory=list)
    inputs: list = field(default_factory=list)
    outputs: list = field(default_factory=list)
    tables: bool = False


class Tape:
    def __init__(self):
        self.steps = []
        self.length = 0
        self.stage("transcript")

    def stage(self, name):
        self.current = Step(name)
        self.steps.append(self.current)

    def read(self, size, label):
        v = Wire(size, self.length, label)
        self.length += size
        return v

    def emit(self, size, args, code):
        out = Wire(size) if size else None
        if isinstance(code, list):
            code = bytes(assemble(code).code)
        self.current.ops.append((args, code, out))
        return out

    def cat(self, *items):
        """Balanced concatenation keeps the interpreter's copy cost logarithmic."""
        items = [x for x in items if width(x)]
        if not items:
            return b""
        if len(items) == 1:
            return items[0]
        mid = len(items) // 2
        a, b = self.cat(*items[:mid]), self.cat(*items[mid:])
        if isinstance(a, bytes) and isinstance(b, bytes):
            return a + b
        return self.emit(width(a) + width(b), [a, b], ["CAT"])

    def part(self, v, start, size):
        assert 0 <= start and start + size <= width(v)
        if isinstance(v, bytes):
            return v[start : start + size]
        if size == v.size:
            return v
        return self.emit(size, [v], [start, size, "SUBSTR"] if start else [size, "LEFT"])

    def split(self, v, size):
        assert width(v) % size == 0
        return [self.part(v, i, size) for i in range(0, width(v), size)]

    def check(self, a, b):
        assert width(a) == width(b)
        self.emit(0, [a, b], ["EQUALVERIFY"])

    def link(self):
        """Only cross a boundary with live values. Read each proof byte exactly once."""
        seen = set()
        for step in self.steps:
            for args, _, _ in step.ops:
                for v in args:
                    if isinstance(v, Wire) and v.offset is not None and v not in seen:
                        seen.add(v)
                        step.inputs.append(v)
        assert sum(v.size for v in seen) == self.length
        live = {}
        for step in reversed(self.steps):
            step.outputs = list(live)
            for args, _, out in reversed(step.ops):
                live.pop(out, None)
                live.update((v, None) for v in args if isinstance(v, Wire))
            for v in step.inputs:
                del live[v]
        assert not live


def width(x):
    return len(x) if isinstance(x, bytes) else x.size


def gather(s, depths, check_sizes=None):
    """Copy a list of stack values into one string, leaving the originals intact."""

    def visit(lo, hi, extra):
        if hi - lo == 1:
            s.int(depths[lo] + extra).op("PICK")
            if check_sizes is not None:
                s.op("SIZE").int(check_sizes[lo]).op("NUMEQUALVERIFY")
        else:
            mid = (lo + hi) // 2
            visit(lo, mid, extra)
            visit(mid, hi, extra + 1)
            s.op("CAT")

    visit(0, len(depths), 0)


class Compiled:
    """A step's pure program. The transaction wrapper authenticates its input and output state."""

    def __init__(self, step, incoming):
        self.step, self.incoming = step, incoming
        stack = incoming + step.inputs
        self.start = Script().op("DEPTH").int(len(stack)).op("NUMEQUALVERIFY")
        for i, v in enumerate(step.inputs):
            self.start.int(len(step.inputs) - 1 - i).op("PICK", "SIZE").int(v.size).op("NUMEQUALVERIFY", "DROP")
        if incoming:
            gather(self.start, [len(stack) - 1 - i for i in range(len(incoming))], [v.size for v in incoming])

        # Absolute table addressing keeps a kernel reusable at any stack depth.
        # Keep two-use kernels inline. On the hash-heavy spend the implied
        # varops budget falls below the measured cost if we compress those too.
        freq = Counter(code for _, code, _ in step.ops)
        macros = {
            code: i
            for i, code in enumerate(
                c for c, n in freq.most_common() if n >= 3 and n * (len(c) - 2) > len(c) + 4
            )
            if i < 253
        }
        self.decls = Script()
        for code in macros:
            self.decls.macro(code)
        uses = Counter(v for args, _, _ in step.ops for v in args if isinstance(v, Wire))
        uses.update(step.outputs)
        s = self.body = Script()
        if step.tables:
            from binary_field import TABLE_SIZE, lookup_tables

            # Bottom-indexed LUTs. Install before the witness via a separate prologue.
            self.tables = lookup_tables()
        else:
            self.tables = Script()

        # Consume a last use in place if SWAP/ROT reaches it. For deeper
        # operands PICK avoids a depth-dependent ROLL charge. Clear dead slots
        # with 2DROP after gathering the live outputs.
        pos = {v: i for i, v in enumerate(stack)}
        for args, code, out in step.ops:
            for v in args:
                if isinstance(v, bytes):
                    s.data(v)
                else:
                    uses[v] -= 1
                    d = len(stack) - 1 - pos[v]
                    if not uses[v] and d <= 2:
                        if d:
                            s.op("SWAP" if d == 1 else "ROT")
                        del stack[pos[v]]
                        for i in range(len(stack) - d, len(stack)):
                            pos[stack[i]] = i
                    elif d < 2:
                        s.op("DUP" if not d else "OVER")
                    else:
                        s.int(d).op("PICK")
                stack.append(None)
            if code in macros:
                s.callmacro(macros[code])
            else:
                s.code += code
            if args:
                del stack[-len(args) :]
            if out:
                pos[out] = len(stack)
                stack.append(out)
        if step.outputs:
            gather(s, [len(stack) - 1 - pos[v] for v in step.outputs])
            s.op("TOALTSTACK")
        s.drop_n(len(stack))
        if step.tables:
            s.drop_n(TABLE_SIZE + 1)
        if step.outputs:
            s.op("FROMALTSTACK")

    def prefix(self, authenticate):
        s = Script().extend(self.decls).extend(self.start)
        if self.incoming:
            s.extend(authenticate)
        if self.step.tables:
            # Move the fixed number of inputs above the (absolute-indexed) table.
            count = len(self.incoming) + len(self.step.inputs)
            s.code += Script().op("TOALTSTACK").code * count
            s.extend(self.tables)
            s.code += Script().op("FROMALTSTACK").code * count
        return s.extend(self.body)

    def evaluate(self, witness):
        """Use Core to materialize the next witness. Every transition is checked again in the spend."""
        # Two sentinels request the final stack via evalscript's clean-stack
        # diagnostic, as in gsr.probe. The actual spends end with a single 1.
        s = self.prefix(assemble(["DROP"])).int(1).int(1)
        result = evalscript(s, witness)
        if "exactly one" not in (result["error"] or ""):
            raise ValueError(f"{self.step.name}: {result['error']}")
        items = result["stack-after"][:-2]
        if not self.step.outputs:
            assert not items
            return [], result["varops"]
        (raw,) = map(bytes.fromhex, items)
        values, p = [], 0
        for v in self.step.outputs:
            values.append(raw[p : p + v.size])
            p += v.size
        assert len(raw) == p
        return values, result["varops"]
