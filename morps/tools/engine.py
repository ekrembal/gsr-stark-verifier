"""GSR arithmetic and packed Keccak-f[1600] for MORPS' ordinary SHA3-256."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"
FIX = ROOT / "fixtures"
sys.path.append(str(ROOT.parent / "goat-whir/tools"))
from binary_field import ONE, ZERO, Field, lanes
from tape import Compiled, assemble, width

RC = (
    0x1,
    0x8082,
    0x800000000000808A,
    0x8000000080008000,
    0x808B,
    0x80000001,
    0x8000000080008081,
    0x8000000000008009,
    0x8A,
    0x88,
    0x80008009,
    0x8000000A,
    0x8000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x80000001,
    0x8000000080008008,
)
RHO = (
    0,
    1,
    62,
    28,
    27,
    36,
    44,
    6,
    55,
    20,
    3,
    10,
    43,
    25,
    39,
    41,
    45,
    15,
    21,
    8,
    18,
    2,
    61,
    56,
    14,
)


def round_body():
    # State is one 200-byte string in x+5*y order. Theta's parity and
    # lane rotation use five packed 64-bit lanes simultaneously.
    ops = ["DUP", 40, "LEFT"]
    for j in range(1, 5):
        ops += ["OVER", 40 * j, 40, "SUBSTR", "XOR"]
    low = (b"\1" + bytes(7)) * 5
    ops += [
        "DUP",
        "CAT",
        "DUP",
        32,
        40,
        "SUBSTR",
        "SWAP",
        8,
        40,
        "SUBSTR",
        "DUP",
        "2MUL",
        bytes(x ^ 255 for x in low),
        "AND",
        "SWAP",
        63,
        "RSHIFT",
        low,
        "AND",
        "XOR",
        "XOR",
        40,
        "LEFT",
        "DUP",
        "DUP",
        "CAT",
        "DUP",
        "CAT",
        "CAT",
        "XOR",
    ]
    # Rho and Pi in destination order. Duplication turns each rotation
    # into one right shift and a slice. OR restores high zero bytes.
    src = {y + 5 * ((2 * x + 3 * y) % 5): x + 5 * y for x in range(5) for y in range(5)}
    for row in range(5):
        for col in range(5):
            n = src[5 * row + col]
            depth = int(row > 0) + int(col > 0)
            ops += [["DUP"], ["OVER"], [2, "PICK"]][depth]
            ops += [8 * n, 8, "SUBSTR"]
            if RHO[n]:
                ops += ["DUP", "CAT", 64 - RHO[n], "RSHIFT", 8, "LEFT", bytes(8), "OR"]
            if col:
                ops += ["CAT"]
        # Chi on a whole row. b XOR (b OR c) is (~b AND c).
        ops += [
            "DUP",
            "DUP",
            "CAT",
            "DUP",
            8,
            40,
            "SUBSTR",
            "SWAP",
            16,
            40,
            "SUBSTR",
            "OVER",
            "OR",
            "XOR",
            "XOR",
        ]
        if row:
            ops += ["CAT"]
    return bytes(assemble(ops + ["NIP"]).code)


ROUND = round_body()
PERMUTE = b"".join(ROUND + bytes(assemble([rc, "XOR"]).code) for rc in RC)


def spread():
    # Dilate one packed binary element to 128 byte lanes for convolution.
    ops = []
    for k in [64, 32, 16, 8, 4, 2, 1]:
        mask = ((1 << k) - 1).to_bytes(k, "little")
        ops += (
            ["DUP", 7 * k, "LSHIFT", "OR", mask]
            + ["DUP", "CAT"] * (7 - (k.bit_length() - 1))
            + ["AND"]
        )
    return bytes(assemble(ops + [128, "LEFT"]).code)


def multiply():
    # Convolution then two folds by x^128 = x^7 + x^2 + x + 1.
    # No byte exceeds 128 in the convolution, or 148 after the folds.
    tail = (1 << 56) + (1 << 16) + (1 << 8) + 1
    mask = ["FROMALTSTACK", "DUP", "TOALTSTACK"]
    return bytes(
        assemble(
            [
                "MUL",
                "DUP",
                1024,
                "RSHIFT",
                *mask,
                "AND",
                tail,
                "MUL",
                "SWAP",
                128,
                "LEFT",
                "ADD",
                "DUP",
                1024,
                "RSHIFT",
                tail,
                "MUL",
                "ADD",
                128,
                "LEFT",
                *mask,
                "AND",
            ]
        ).code
    )


SPREAD = spread()
PRODUCT = multiply()


class Engine(Field):
    def __init__(self):
        super().__init__()
        self.permutations = 0
        self.products = 0
        self.expansions = 0

    def convert(self, value):
        if isinstance(value, bytes):
            return lanes(int.from_bytes(value, "little"))
        self.expansions += 1
        return self.emit(128, [value], SPREAD)

    def mul(self, x, y):
        if x == ZERO or y == ZERO:
            return ZERO
        if x == ONE:
            return y
        if y == ONE:
            return x
        self.products += 1
        if x is y:
            return self.emit(128, [x], bytes(assemble(["DUP"]).code) + PRODUCT)
        return self.emit(128, [x, y], PRODUCT)

    def sha3(self, data):
        n = 136 - width(data) % 136
        padded = self.cat(data, b"\x86" if n == 1 else b"\x06" + bytes(n - 2) + b"\x80")
        state = bytes(200)
        for block in self.split(padded, 136):
            state = self.emit(200, [state, block], b"\x86" + PERMUTE)
            self.permutations += 1
        return self.part(state, 0, 32)


class Stage(Compiled):
    """Keep a single parity mask underneath the temporary altstack slots."""

    def __init__(self, step, incoming):
        super().__init__(step, incoming)
        load = assemble([b"\1" * 128, "TOALTSTACK"])
        clear = assemble(["FROMALTSTACK", "DROP"])
        self.body = load.extend(self.body).extend(clear)
