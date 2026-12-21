"""The KeccakBinaryAir zerocheck, column batching and bit ring switch of whir-gc/src/stark.rs."""

from binary_field import BASIS, ONE, ZERO, image, inverse, lanes, poly_mul

# p3-keccak-air/src/constants.rs, R indexed by (x, y).
R = ((0, 36, 3, 41, 18), (1, 44, 10, 45, 2), (62, 6, 43, 15, 61), (28, 55, 25, 21, 56), (27, 20, 39, 8, 14))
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


def interpolate(t, msg, running, r):
    """Five-point Lagrange interpolation. h(1) is fixed by the running claim."""
    ys = [t.convert(x) for x in t.split(msg, 16)]
    ys.insert(1, t.add(ys[0], running))
    nodes = [image(i) for i in range(5)]
    terms = []
    for j, y in enumerate(ys):
        den = 1
        for i, x in enumerate(nodes):
            if i != j:
                den = poly_mul(den, nodes[j] ^ x)
                y = t.mul(y, t.add(r, lanes(x)))
        terms.append(t.mul(y, lanes(inverse(den))))
    return t.total(terms)


def keccak(t, tr):
    r = [t.convert(x) for x in tr.r]
    c = [t.convert(x) for x in tr.c]
    alpha = t.convert(tr.alpha)
    running = ZERO
    for msg, x in zip(tr.rounds, r, strict=True):
        running = interpolate(t, msg, running, x)
    eq = t.product(t.total((ONE, t.convert(x), y)) for x, y in zip(tr.tau, r, strict=True))
    first = t.product(t.add(x, ONE) for x in r)

    def column(i):
        return t.convert(t.part(tr.values[i // 64], 16 * (i % 64), 16))

    def combine(values):
        return t.fold(values, c[::-1])

    local = [column(i) for i in range(1625)]
    current = combine(local)
    flags = local[:25]
    nxt = [column(i + 1625) for i in range(25)]
    # Match the native AIR assertion order. All state cells are already bits
    # under the Boolean trace PCS, so this AIR skips state booleanity checks.
    checks = [t.mul(first, t.add(flags[0], ONE))]
    checks += [t.mul(first, x) for x in flags[1:]]
    checks += [t.add(nxt[i + 1], flags[i]) for i in range(23)]
    checks += [t.total((nxt[0], nxt[24], flags[23], flags[24])), t.mul(flags[0], flags[24])]
    # The output flag gates all 1,600 round-map constraints but not iota.
    # Accumulate the ungated terms separately so the gate costs one product.
    checks += [t.total(f for f, rc in zip(flags, RC) if rc >> z & 1) for z in range(64)]
    ungated = t.horner(checks, alpha)
    power = alpha
    for _ in range(9):
        power = t.mul(power, power)
    ungated = t.product((ungated, power, power, power))  # 1536 zero iota coefficients

    def a(y, x, z):
        return local[25 + 64 * (5 * y + x) + z]

    parity = [[t.total(a(y, x, z) for y in range(5)) for z in range(64)] for x in range(5)]
    delta = [[t.add(parity[x - 1][z], parity[(x + 1) % 5][z - 1]) for z in range(64)] for x in range(5)]
    gated = ZERO
    for y in range(5):
        # rho and pi map every state bit exactly once. Reuse each mapped lane in chi.
        b = []
        for x in range(5):
            sx = (x + 3 * y) % 5
            rot = R[sx][x]
            b.append([t.add(a(x, sx, (z - rot) % 64), delta[sx][(z - rot) % 64]) for z in range(64)])
        for x in range(5):
            for z in range(64):
                v = column(1625 + len(nxt))
                nxt.append(v)
                chi = t.mul(t.add(ONE, b[(x + 1) % 5][z]), b[(x + 2) % 5][z])
                gated = t.total((t.mul(gated, alpha), chi, b[x][z], v))
    g = t.add(ungated, t.mul(t.add(ONE, flags[24]), gated))
    t.check(running, t.mul(eq, g))
    return current, combine(nxt), c, r


def transpose_matrix(t, flat, bits):
    """Transpose a 128x128 matrix of either individual bits or byte lanes."""
    size = 2048 * bits
    for power in range(7):
        # Exchange positions where the row and column differ in bit 'power'.
        # A low row/high column pair is 127*stride positions below its partner.
        stride = 1 << power
        shift = bits * 127 * stride
        # 0^stride 1^stride repeated across the row. Append a full zero row
        # group, then repeat the row groups to cover all 128 rows.
        group = 1 << (bits * stride)
        row_mask = ((1 << (128 * bits)) - 1) // (group + 1) * group
        repeat = ["DUP", "CAT"] * power
        flat = t.emit(
            size,
            [flat],
            [
                "DUP",
                "DUP",
                shift,
                "RSHIFT",
                "XOR",
                row_mask,
                *repeat,
                bytes(16 * bits),
                *repeat,
                "CAT",
                *(["DUP", "CAT"] * (6 - power)),
                "AND",
                "DUP",
                shift,
                "LSHIFT",
                "XOR",
                "XOR",
                size,
                "LEFT",
            ],
        )
    return flat


def transpose(t, rows):
    matrix = transpose_matrix(t, t.cat(*rows), 8)
    # Slice in two levels so OP_PICK copies a 16 KiB item only 16 times.
    return [row for group in t.split(matrix, 1024) for row in t.split(group, 128)]


def tower_coordinates():
    """Columns of the inverse change of basis. Only used for constant wiring."""
    pivots = {}
    for i, value in enumerate(BASIS):
        coord = 1 << i
        while value.bit_length() in pivots:
            x, y = pivots[value.bit_length()]
            value ^= x
            coord ^= y
        assert value
        pivots[value.bit_length()] = value, coord
    for i in range(128):
        x, y = 1 << i, 0
        while x:
            a, b = pivots[x.bit_length()]
            x ^= a
            y ^= b
        assert image(y) == 1 << i
        yield y


def project_weights(t, batch):
    # Transform the linear functional on tower rows once, instead of
    # changing basis on every row for every tensor multiplication.
    weights = [ONE]
    for r in batch:
        new = []
        for w in weights:
            wr = t.mul(w, r)
            new += [t.add(w, wr), wr]
        weights = new
    tables = []
    for i in range(0, 128, 4):
        table = [ZERO]
        for v in weights[i : i + 4]:
            table += [t.add(w, v) for w in table]
        tables.append(table)
    return [
        t.total(table[(col >> (4 * i)) & 15] for i, table in enumerate(tables)) for col in tower_coordinates()
    ]


def ring_switch(t, tr, current, successor, c, r):
    # The received tensor is still in the tower basis on both sides.
    # Transpose its compact bits by the same delta swaps, with bit strides.
    matrix = transpose_matrix(t, tr.tensor, 1)
    cols = [t.convert(x) for x in t.split(matrix, 16)]
    low = (c + r)[-7:][::-1]
    t.check(current, t.fold(cols, low))
    # At 32 rows the two high bits select a column, and the successor
    # repeats the last row within that column, including in padding.
    t.check(successor, t.fold([cols[i if i % 32 == 31 else i + 1] for i in range(128)], low))

    batch = [t.convert(x) for x in tr.batch]
    rows = [t.convert(x) for x in t.split(tr.tensor, 16)]
    initial = t.fold(rows, batch[::-1])
    draws = [t.convert(x) for x in tr.surviving]
    polys = [[t.convert(x) for x in t.split(pair, 16)] for pair in tr.switch]
    claim = t.quadratic(initial, polys, draws)

    # In polynomial coordinates on both axes, E starts at 1 tensor 1.
    # E <- (1 + a tensor 1 + 1 tensor b) E. Scale columns by a, rows by 1+b.
    # On the first iteration E is its own transpose.
    e = [ONE] + [ZERO] * 127
    for i, (a, b) in enumerate(zip(c[:9], draws, strict=True)):
        scaled = transpose(t, [t.mul(x, a) for x in (transpose(t, e) if i else e)])
        factor = t.add(ONE, b)
        e = [t.add(x, t.mul(factor, y)) for x, y in zip(scaled, e)]
    weights = project_weights(t, batch)
    closing = t.total(t.mul(w, x) for w, x in zip(weights, e))
    t.check(claim, t.mul(closing, t.convert(tr.evaluation)))
