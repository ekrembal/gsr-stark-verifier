"""Goldilocks cubic extension arithmetic in unsigned Tapscript v2."""

import sys
from dataclasses import dataclass

from format_v2 import ROOT, P

sys.path.append(str(ROOT.parent / "goat-whir/tools"))
from tape import Tape, Wire

# isort: split
from gsr import num

# Kronecker substitution. X^3 = 7. After the wrap the largest lane is
# a0*b0 + 7*(a1*b2 + a2*b1) < 15*p^2. Even adding a field element fits.
STRIDE = 17
SIZE = STRIDE * 3
PAD = bytes(STRIDE)
MODULI = P.to_bytes(STRIDE, "little") * 3
WRAP = ["DUP", 51, "LEFT", "SWAP", 51, 34, "SUBSTR", 7, "MUL", "ADD"]
REDUCE = [
    "DUP",
    17,
    "LEFT",
    P,
    "MOD",
    PAD,
    "OR",
    "SWAP",
    "DUP",
    17,
    17,
    "SUBSTR",
    P,
    "MOD",
    PAD,
    "OR",
    "SWAP",
    34,
    17,
    "SUBSTR",
    P,
    "MOD",
    PAD,
    "OR",
    "CAT",
    "CAT",
]
CHECK = ["DUP", P, "LESSTHAN", "VERIFY"]


def pack(a, b=0, c=0):
    return b"".join((x % P).to_bytes(STRIDE, "little") for x in (a, b, c))


@dataclass(frozen=True)
class E:
    t: Tape
    v: Wire | bytes

    @classmethod
    def decode(cls, t, raw):
        # Encoding in both proof and Fiat-Shamir is exactly three 8-byte lanes.
        code = [
            "DUP",
            8,
            "LEFT",
            *CHECK,
            bytes(9),
            "CAT",
            "SWAP",
            "DUP",
            8,
            8,
            "SUBSTR",
            *CHECK,
            bytes(9),
            "CAT",
            "SWAP",
            16,
            8,
            "SUBSTR",
            *CHECK,
            bytes(9),
            "CAT",
            "CAT",
            "CAT",
        ]
        return cls(t, t.emit(SIZE, [raw], code))

    def op(self, args, code):
        return E(self.t, self.t.emit(SIZE, args, code + REDUCE))

    def __add__(self, b):
        if isinstance(b, int) and b == 0:
            return self
        return self.op([self.v, num(b % P) if isinstance(b, int) else b.v], ["ADD"])

    __radd__ = __add__

    def __sub__(self, b):
        if isinstance(b, int):
            return self + (-b)
        return self.op([self.v, b.v], ["SWAP", MODULI, "ADD", "SWAP", "SUB"])

    def __rsub__(self, a):
        return self.op([self.v], [int.from_bytes(MODULI, "little") + a % P, "SWAP", "SUB"])

    def __mul__(self, b):
        if isinstance(b, int):
            return self if b == 1 else self.scale(num(b % P))
        return self.op([self.v, b.v], ["MUL", *WRAP])

    __rmul__ = __mul__

    def scale(self, scalar):
        return self.op([self.v, scalar], ["MUL"])

    def madd(self, b, c):
        """self * b + c with a single three-lane reduction."""
        return self.op([c.v, self.v, b.v], ["MUL", *WRAP, "ADD"])

    def check(self, b):
        self.t.check(self.v, b.v)


def poly(coeffs, x):
    y = coeffs[-1]
    for c in reversed(coeffs[:-1]):
        y = y.madd(x, c)
    return y


def eq_table(bits):
    values = [E(bits[0].t, pack(1))]
    for bit in bits:
        high = [v * bit for v in values]
        values = [v - h for v, h in zip(values, high)] + high
    return values


def eq_bit(a, b):
    return (2 * a - 1).madd(b, 1 - a)
