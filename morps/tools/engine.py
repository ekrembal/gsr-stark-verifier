"""GSR SHA-256 and GF(2^128) for the MORPS clear level."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"
FIX = ROOT / "fixtures"
sys.path.append(str(ROOT.parent / "goat-whir/tools"))
from binary_field import ONE, ZERO, Field, lanes
from tape import Compiled, assemble

WIDTHS = (64, 32, 16, 8, 4, 2, 1)

CHUNK = 4
WIDE = tuple(64 << k for k in range(CHUNK.bit_length() - 1, 0, -1)) + WIDTHS


def spread(batch=1):
    if batch not in (1, CHUNK):
        raise ValueError("unexpected field expansion width")
    # The masks are shared at the bottom of the stack. This also pads
    # the extracted coefficient string out to exactly 128 lanes.
    ops = []
    steps = WIDTHS if batch == 1 else WIDE
    for i, k in enumerate(steps, 1 if batch == 1 else 1 + len(WIDTHS)):
        ops.extend(["DUP", 7 * k, "LSHIFT", "OR", "DEPTH", i, "SUB", "PICK", "AND"])
    return bytes(assemble(ops + [128 * batch, "LEFT"]).code)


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
        self.hashes = 0
        self.products = 0

    def convert(self, value):
        if isinstance(value, bytes):
            return lanes(int.from_bytes(value, "little"))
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

    def sha256(self, data):
        self.hashes += 1
        return self.emit(32, [data], ["SHA256"])


class Stage(Compiled):
    """Keep a single parity mask underneath the temporary altstack slots."""

    def __init__(self, step, incoming):
        super().__init__(step, incoming)
        count = len(incoming) + len(step.inputs)
        load = assemble(["TOALTSTACK"] * count)
        for k in WIDTHS:
            load.data(((1 << k) - 1).to_bytes(k, "little") * (128 // k))
        for k in WIDE:
            load.data(((1 << k) - 1).to_bytes(k, "little") * (128 * CHUNK // k))
        load.extend(assemble(["FROMALTSTACK"] * count + [b"\1" * 128, "TOALTSTACK"]))
        clear = assemble(["FROMALTSTACK", "DROP"])
        if step.outputs:
            clear.op("TOALTSTACK")
        clear.drop_n(len(WIDTHS) + len(WIDE))
        if step.outputs:
            clear.op("FROMALTSTACK")
        self.body = load.extend(self.body).extend(clear)
