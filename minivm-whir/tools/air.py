"""MiniVM-v2 AIR, successor relation and WHIR weight polynomial."""

from math import prod

from goldilocks import E, eq_bit, eq_table, pack, poly


def eq(a, b):
    return prod(eq_bit(x, y) for x, y in zip(a, b, strict=True))


def shift(x, y):
    # A six-bit increment, wrapping independently in the trace and blind halves.
    acc, carry = 0, 1
    for a, b in zip(x[:6], y[:6]):
        acc = eq_bit(a, b) * acc + carry * (1 - a) * b
        carry = carry * a * (1 - b)
    return eq_bit(x[6], y[6]) * (acc + carry)


def dot(selector, values):
    return sum(s * v for s, v in zip(selector, values, strict=True) if v != 0)


def binary(bits):
    return sum(b * (1 << i) for i, b in enumerate(bits))


def air(r, col, nxt, statement, alpha):
    first = prod(1 - bit for bit in r[:6])
    last = prod(r[:6])
    transition = 1 - last
    pc, clk, halted = col[8:11]
    imm, dst, src, res, aux, zero = col[26:]
    rom = eq_table(col[11:16])
    op = eq_table(col[16:20])
    write = eq_table(col[20:23])
    read = eq_table(col[23:26])

    # Booleanity, decode, ROM fetch and register reads, in native Horner order.
    checks = [x * (x - 1) for x in [*col[10:26], zero]]
    high = col[19] * col[18]
    checks.extend(
        [
            high * col[16],
            high * col[17],
            pc - binary(col[11:16]),
            binary(col[16:26]) - dot(rom, statement.control),
            imm - dot(rom, statement.immediates),
            dst - dot(write, col[:8]),
            src - dot(read, col[:8]),
        ]
    )

    halt, add, sub, mul, addi, mov, movi, eqz, jnz, _, assert_z, shr, mix = op[:13]
    mix_arg = dst + src + imm
    keep = halt + jnz + assert_z
    diff = res - dst
    alu = (
        keep * diff
        + add * (diff - src)
        + sub * (diff + src)
        + mul * (res - dst * src)
        + addi * (diff - imm)
        + mov * (res - src)
        + movi * (res - imm)
        + eqz * (res - zero)
        + mix * (diff - aux * aux * mix_arg)
    )
    test = eqz + jnz
    rem = src - 4 * res
    checks.extend(
        [
            halted * (1 - halt),
            alu,
            test * src * zero,
            test * (src * aux - (1 - zero)),
            assert_z * src,
            shr * (aux - rem * (rem - 1)),
            shr * aux * (rem - 2) * (rem - 3),
            mix * (aux - mix_arg * mix_arg * mix_arg),
            (1 - test - shr - mix) * aux,
            (1 - test) * zero,
            zero * aux,
        ]
    )

    for i in range(8):
        target = write[i].madd(res - col[i], col[i])
        checks.append(transition * (nxt[i] - target))
    pc_next = pc + 1 - halt + jnz * (1 - zero) * (imm - (pc + 1))
    checks.extend(
        [transition * (nxt[8] - pc_next), transition * (nxt[9] - clk - 1), transition * (nxt[10] - halt)]
    )
    initial = statement.state_in + (0,) * 7
    checks.extend(first * (col[i] - v) for i, v in enumerate(initial))
    checks.extend(last * (col[i] - v) for i, v in enumerate(statement.state_out))
    checks.append(last * (1 - halt))
    assert len(checks) == 62
    return (1 - r[6]) * poly(checks[::-1], alpha)


def weight(z, r, shifted, gamma, beta, eta):
    # Columns 0..31 at r and 0..10 at the point of the shift sumcheck.
    gamma_weight = 1
    for b in z[8:]:
        gamma_weight *= 1 - b + gamma * b
        gamma = gamma * gamma
    b2 = beta * beta
    b4 = b2 * b2
    b8 = b4 * b4
    low = (1 - z[8] + beta * z[8]) * (1 - z[9] + b2 * z[9])
    first8 = (1 - z[11]) * low * (1 - z[10] + b4 * z[10])
    last3 = b8 * (1 - z[10]) * z[11] * (low - beta * b2 * z[8] * z[9])
    beta_weight = (1 - z[12]) * (first8 + last3)
    witness = (1 - z[0]) * (eq(r, z[1:8]) * gamma_weight + eta * eq(shifted, z[1:8]) * beta_weight)

    # Libra coefficients occupy three base-field lanes each. All unused
    # positions have weight zero. The last bit selects the two masks.
    u, u2 = E(eta.t, pack(0, 1)), E(eta.t, pack(0, 0, 1))
    lane = ((1 - z[1]) + u * z[1]) * (1 - z[2]) + u2 * (1 - z[1]) * z[2]
    table = eq_table(z[6:12])

    def mask(point, degree):
        acc = table[0] * (128 + eta)
        k = 1
        for x in point:
            power = x
            for _ in range(degree):
                acc += table[k] * (64 + eta * power)
                power *= x
                k += 1
        return acc

    eta2 = eta * eta
    blind = (1 - z[12]) * mask(r, 8) + z[12] * eta2 * mask(shifted, 2)
    return witness + z[0] * prod(1 - b for b in z[3:6]) * lane * eta2 * blind
