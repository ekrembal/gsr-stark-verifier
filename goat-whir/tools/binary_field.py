"""BinaryField128 on GSR. Change basis only at tower I/O, do all arithmetic in byte lanes."""

from functools import cache

from tape import Script, Tape, assemble

# Images of Plonky3's seven Wiedemann generators, binary-field/src/clmul/basis.rs (XI_128).
XI = (
    0x295AC0B1F4731AF9676AAC9FA4B20B08,
    0x7959D70CE1EE694253B85B6402B1E849,
    0x6CFE46E8277B2E9DF1677BC1710C5C54,
    0xD7483FDAE7763B6FF501C92B7A41CC34,
    0x681C6A8C36792C0292D6DAD772F92DF5,
    0x496CB27FA3EBE72895960776EF42F90B,
    0x9CFCA25633F9993F4E1F511070B23E78,
)


def poly_mul(x, y):
    """Host arithmetic for constants in GF(2)[X]/(X^128 + X^7 + X^2 + X + 1)."""
    z = 0
    while y:
        if y & 1:
            z ^= x
        y >>= 1
        x <<= 1
        if x >> 128:
            x ^= (1 << 128) | 0x87
    return z


def inverse(x):
    assert x
    acc = x
    for _ in range(126):
        acc = poly_mul(poly_mul(acc, acc), x)
    return poly_mul(acc, acc)


def basis():
    columns = [1]
    for i, x in enumerate(XI):
        assert poly_mul(x, x ^ (XI[i - 1] if i else 1)) == 1
        columns += [poly_mul(x, a) for a in columns]
    return columns


BASIS = basis()


def image(x, columns=BASIS):
    z = 0
    while x:
        bit = x & -x
        z ^= columns[bit.bit_length() - 1]
        x ^= bit
    return z


def lanes(poly):
    return bytes((poly >> i) & 1 for i in range(128))


ZERO, ONE = lanes(0), lanes(1)


TABLE_SIZE = 4096


@cache
def lookup_tables():
    """16 byte tables. Synthesize each from its eight basis vectors to save leaf space."""
    s = Script()
    for i in range(16):
        s.data(ZERO)
        for j in range(1, 256):
            bit = j & -j
            if j == bit:
                s.data(lanes(BASIS[8 * i + j.bit_length() - 1]))
            else:
                s.int(j - 1 - bit).op("PICK").int(bit).op("PICK", "XOR")
    return s.data(b"\x01" * 128)  # parity mask


def tower_kernel():
    # OP_DEPTH counts the index byte too. After consuming the index,
    # bottom item 256*i+j is at depth DEPTH - 2 - 256*i - j.
    s = Script().int(0)
    for i in range(16):
        s.op("OVER").int(i).int(1).op("SUBSTR", "DEPTH", "SWAP", "SUB")
        s.int(2 + 256 * i).op("SUB", "PICK", "XOR")
    return bytes(s.op("NIP").code)


def product_kernel():
    # One integer product is the unreduced binary convolution: each byte is
    # <=128, so no carry can reach a neighbour. Mask the high half to parity
    # before multiplying by the four-term tail. The low lanes are then <=132.
    # Fold the at-most-six remaining high lanes once more (<=16 added per byte).
    tail = (1 << 56) + (1 << 16) + (1 << 8) + 1
    mask = ["DEPTH", TABLE_SIZE + 1, "SUB", "PICK"]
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


CONVERT = tower_kernel()
PRODUCT = product_kernel()


class Field(Tape):
    def convert(self, value):
        if isinstance(value, bytes):
            return lanes(image(int.from_bytes(value, "little")))
        assert value.size == 16
        self.current.tables = True
        return self.emit(128, [value], CONVERT)

    def add(self, x, y):
        if x == ZERO:
            return y
        if y == ZERO:
            return x
        if x == ONE:
            x, y = y, x
        if y == ONE:
            return self.emit(128, [x], [1, "XOR"])
        return self.emit(128, [x, y], ["XOR"])

    def mul(self, x, y):
        if x == ZERO or y == ZERO:
            return ZERO
        if x == ONE:
            return y
        if y == ONE:
            return x
        self.current.tables = True
        return self.emit(128, [x, y], PRODUCT)

    def total(self, xs):
        result = ZERO
        for x in xs:
            result = self.add(result, x)
        return result

    def product(self, xs):
        result = ONE
        for x in xs:
            result = self.mul(result, x)
        return result

    def fold(self, xs, draws, coefficients=False):
        """Eliminate the last variable first. Pad a short table with implicit zeroes."""
        for r in draws:
            if len(xs) % 2:
                xs = xs + [ZERO]
            xs = [
                self.add(a, self.mul(r, b if coefficients else self.add(a, b)))
                for a, b in zip(xs[::2], xs[1::2])
            ]
        (result,) = xs
        return result

    def horner(self, xs, r):
        result = ZERO
        for x in xs:
            result = self.add(self.mul(result, r), x)
        return result

    def quadratic(self, value, polys, draws):
        for (h0, inf), r in zip(polys, draws, strict=True):
            value = self.add(h0, self.mul(r, self.add(value, self.mul(self.add(r, ONE), inf))))
        return value
