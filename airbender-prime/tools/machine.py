"""Straight-line GSR code generation for Proth120. Compilation never reads a proof."""

import json
import sys
from collections import Counter
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"
FIX = ROOT / "fixtures"
sys.path.append(str(ROOT.parent / "goat-whir/tools"))
sys.path.append(str(ROOT.parent / "risc0-succinct/tools"))
from gsr import OPS, Script

P = 7 * 2**120 + 1
CIRCUIT = json.loads((FIX / "circuit.json").read_text())
LAYOUT = json.loads((FIX / "layout.json").read_text())
EXTRA = {"BYTEREV": 0xCF, "NONZERO": 0x92, "GREATERTHAN": 0xA0}


@lru_cache(None)
def code(*parts):
    s = Script()
    for x in parts:
        if isinstance(x, str):
            s.code.append(EXTRA[x] if x in EXTRA else OPS[x])
        elif isinstance(x, bytes):
            s.data(x)
        else:
            s.int(x)
    return bytes(s.code)


class Value:
    __slots__ = ()


class Program:
    def __init__(self):
        self.ops = []
        self.inputs = []
        self.stages = {}
        self.seen = set()
        self.full_width = set()

    def stage(self, name):
        self.stages[len(self.ops)] = name

    def op(self, args, *ops, check=False, commute=False):
        out = None if check else Value()
        self.ops.append((args, code(*ops), out, commute))
        return out

    def require(self, args, *ops):
        self.op(args, *ops, check=True)

    def stream(self, name, count, size, bits=None):
        """The host transcodes packed runs. The script validates each resulting item."""
        assert name not in self.seen, name
        self.seen.add(name)
        rec = LAYOUT["fields"][name]
        assert rec["length"] == (count * (bits or 8 * size) + 7) // 8, name
        self.inputs.append((name, count, size, bits))
        for _ in range(count):
            yield self.op([], "FROMALTSTACK", "SIZE", size, "NUMEQUALVERIFY")

    def read(self, name, count, size, bits=None):
        return list(self.stream(name, count, size, bits))

    def field_stream(self, name, count):
        for x in self.stream(name, count, 16, None if name.endswith("_ood") else 123):
            v = self.op([x], "BYTEREV", "DUP", P, "LESSTHAN", "VERIFY")
            self.full_width.add(v)
            yield v

    def fields(self, name, count):
        return list(self.field_stream(name, count))

    def cat(self, *args):
        if not args:
            return b""
        if len(args) == 1:
            return args[0]
        i = len(args) // 2
        a, b = self.cat(*args[:i]), self.cat(*args[i:])
        if isinstance(a, bytes) and isinstance(b, bytes):
            return a + b
        return self.op([a, b], "CAT")

    def hash(self, *args):
        return self.op([self.cat(*args)], "SHA256")

    def be(self, x):
        if isinstance(x, int):
            return x.to_bytes(16, "big")
        if x in self.full_width:
            return self.op([x], "BYTEREV")
        return self.op([x], bytes(16), "CAT", 16, "LEFT", "BYTEREV")

    def add(self, x, y):
        if x == 0:
            return y
        if y == 0:
            return x
        if isinstance(x, int) and isinstance(y, int):
            return (x + y) % P
        return self.op([x, y], "ADD", P, "MOD", commute=True)

    def sub(self, x, y):
        if y == 0:
            return x
        if isinstance(x, int) and isinstance(y, int):
            return (x - y) % P
        if isinstance(y, int):
            return self.add(x, (-y) % P)
        if isinstance(x, int):
            return self.op([x + P, y], "SUB", P, "MOD")
        return self.op([x, y], "SWAP", P, "ADD", "SWAP", "SUB", P, "MOD")

    def mul(self, x, y):
        if x == 0 or y == 0:
            return 0
        if x == 1:
            return y
        if y == 1:
            return x
        if isinstance(x, int) and isinstance(y, int):
            return x * y % P
        if x is y:
            return self.op([x], "DUP", "MUL", P, "MOD")
        return self.op([x, y], "MUL", P, "MOD", commute=True)

    def madd(self, x, y, z):
        """One reduction for x*y+z."""
        if x == 0 or y == 0:
            return z
        if x == 1:
            return self.add(y, z)
        if y == 1:
            return self.add(x, z)
        if z == 0:
            return self.mul(x, y)
        return self.op([z, x, y], "MUL", "ADD", P, "MOD")

    def dot(self, xs, ys):
        acc = 0
        for a, b in zip(xs, ys, strict=True):
            if a == 0 or b == 0:
                continue
            if acc == 0:
                acc = self.op([a, b], "MUL", commute=True)
            else:
                acc = self.op([acc, a, b], "MUL", "ADD")
        return self.op([acc], P, "MOD")

    def horner(self, x, coeffs):
        acc = coeffs[-1]
        for c in reversed(coeffs[:-1]):
            acc = self.madd(acc, x, c)
        return acc

    def eq(self, x, y):
        self.require([x, y], "NUMEQUALVERIFY")

    def mix(self, x, y, r):
        # x + (y + p - x)*r. All input values are canonical.
        return self.op(
            [x, y, r],
            "TOALTSTACK",
            P,
            "ADD",
            "OVER",
            "SUB",
            "FROMALTSTACK",
            "MUL",
            "ADD",
            P,
            "MOD",
        )

    def absorb(self, *preimage):
        self.seed = self.hash(self.seed, *preimage)

    def draw(self):
        self.seed = self.hash(self.seed)
        return self.op([self.seed], 16, "LEFT", "BYTEREV", P, "MOD")

    def grind(self, nonce, bits):
        self.absorb(nonce)
        self.require(
            [self.seed], 4, "LEFT", "BYTEREV", 32 - bits, "RSHIFT", 0, "NUMEQUALVERIFY"
        )

    def witness(self, proof):
        if len(proof) != LAYOUT["bytes"]:
            raise ValueError("incorrect proof length")
        data = []
        for name, n, size, bits in self.inputs:
            rec = LAYOUT["fields"][name]
            start = rec["offset"]
            buf = proof[start : start + rec["length"]]
            if bits is None:
                data.extend(buf[j : j + size] for j in range(0, len(buf), size))
            else:
                x = int.from_bytes(buf, "big")
                pad = len(buf) * 8 - n * bits
                if x & ((1 << pad) - 1):
                    raise ValueError("noncanonical padding in " + name)
                for i in range(n):
                    v = x >> (len(buf) * 8 - (i + 1) * bits) & ((1 << bits) - 1)
                    data.append(v.to_bytes(size, "big" if bits == 123 else "little"))
        return data

    def compile(self):
        assert self.seen == set(LAYOUT["fields"]), set(LAYOUT["fields"]) - self.seen
        count = sum(row[1] for row in self.inputs)
        # Consume witness items in stream order from altstack. Local scratch
        # pushes are balanced within one operation.
        raw = bytearray(
            code("DEPTH", count, "NUMEQUALVERIFY") + code("TOALTSTACK") * count
        )
        stack = []
        uses = Counter(
            v for args, _, _, _ in self.ops for v in args if isinstance(v, Value)
        )
        self.offsets = []
        self.labels = {}
        for i, (args, body, out, commute) in enumerate(self.ops):
            self.offsets.append(len(raw))
            if i in self.stages:
                self.labels[len(raw)] = self.stages[i]
            if commute and stack and args[1] is stack[-1]:
                args = args[::-1]
            # If a suffix already occupies its final operand positions, consume
            # it in place. Otherwise roll on last use, pick when still live.
            keep = 0
            for k in range(min(len(args), len(stack)), 0, -1):
                if stack[-k:] == args[:k] and all(uses[a] == 1 for a in args[:k]):
                    keep = k
                    break
            for a in args[:keep]:
                uses[a] -= 1
            for a in args[keep:]:
                if not isinstance(a, Value):
                    raw.extend(code(a))
                else:
                    uses[a] -= 1
                    pos = stack.index(a)
                    depth = len(stack) - 1 - pos
                    if not uses[a]:
                        if depth == 1:
                            raw.extend(code("SWAP"))
                        if depth == 2:
                            raw.extend(code("ROT"))
                        if depth > 2:
                            raw.extend(code(depth, "ROLL"))
                        stack.pop(pos)
                    elif depth < 2:
                        raw.extend(code("DUP" if depth == 0 else "OVER"))
                    else:
                        raw.extend(code(depth, "PICK"))
                stack.append(None)
            raw.extend(body)
            if args:
                del stack[-len(args) :]
            if out is not None:
                if uses[out]:
                    stack.append(out)
                else:
                    raw.extend(code("DROP"))
        assert not stack
        return bytes(raw)
