"""WHIR over Proth120, including the base coset folding and terminal identities."""

from gkr import cap
from machine import CIRCUIT, LAYOUT, P

# folds, queries, query grinding, folding grinding, OOD grinding,
# index bits, log2 expansion, primitive root for this round.
BASE = 0x04B3C478BD9CA8A0B61769D24117E8A4
MID = 0x00DEC53D5A27F17177C34CCF370F10BA
LAST = 0x06510476F9662713D6B5172425CBA5B0
ROUNDS = [
    (1, 45, 27, 10, 18, 25, 2, BASE),
    (4, 31, 25, 10, 20, 22, 3, BASE),
    (4, 15, 30, 9, 26, 21, 6, MID),
    (4, 10, 30, 10, 30, 21, 10, MID),
    (5, 8, 30, 10, 0, 19, 13, LAST),
]


def indices(t, count, bits):
    stream = []
    for _ in range((32 + bits * count + 255) // 256):
        t.seed = t.hash(t.seed)
        stream.append(t.seed)
    packed = t.cat(*stream)
    # Skip the initial u32. Each index is LSB first and fits in four bytes
    # starting at its first occupied byte, including its in-byte offset.
    for i in range(count):
        offset = 32 + bits * i
        yield t.op(
            [packed],
            offset // 8,
            4,
            "SUBSTR",
            offset % 8,
            "RSHIFT",
            (1 << bits) - 1,
            "AND",
        )


def physical(t, q, bits, cb):
    # The leaves are contiguous within each coset. The cosets themselves
    # are in bit-reversed order, including bits used to select cap entries.
    result = t.op([q], cb, "RSHIFT")
    for j in range(cb):
        result = t.op([result, q], j, "RSHIFT", 1, "AND", bits - 1 - j, "LSHIFT", "ADD")
    return result


def exponent(t, x, bits, base):
    # Powers depend only on the domain. The selection bits MUST come from
    # the transcript, not the host or a fixed execution trace.
    ops = [1, "SWAP"]
    for _ in range(bits):
        ops.extend(
            [
                "DUP",
                1,
                "AND",
                "NONZERO",
                "IF",
                "SWAP",
                base,
                "MUL",
                P,
                "MOD",
                "SWAP",
                "ENDIF",
                "2DIV",
            ]
        )
        base = base * base % P
    return t.op([x], *ops, "DROP")


def base_points(t, q, bits):
    # Compute BASE^(-q) and BASE^(2q) in one pass over the query bits.
    # Multiply the inverse accumulator by BASE^(2^i) for every unset bit.
    base = BASE
    ops = []
    for _ in range(bits):
        ops.extend(
            [
                "DUP",
                1,
                "AND",
                "NONZERO",
                "IF",
                "SWAP",
                base,
                "MUL",
                P,
                "MOD",
                "SWAP",
                "ELSE",
                "ROT",
                base,
                "MUL",
                P,
                "MOD",
                "ROT",
                "ROT",
                "ENDIF",
                "2DIV",
            ]
        )
        base = base * base % P
    inv = t.op(
        [pow(BASE, 1 - (1 << bits), P), 1, q],
        *ops,
        "DROP",
        "DUP",
        "MUL",
        P,
        "MOD",
        "TOALTSTACK",
    )
    return inv, t.op([], "FROMALTSTACK")


def path(t, name, root, index, leaf, depth):
    # Stream siblings in from the altstack. The cap is either a committed
    # 512-node setup frontier or an eight-node cap absorbed by the transcript.
    assert LAYOUT["fields"][name]["length"] == 25 * depth and name not in t.seen
    t.inputs.append((name, depth, 25, None))
    t.seen.add(name)
    pad = bytes(7)
    step = [
        "FROMALTSTACK",
        "SIZE",
        25,
        "NUMEQUALVERIFY",
        pad,
        "CAT",
        2,
        "PICK",
        1,
        "AND",
        "NONZERO",
        "IF",
        "SWAP",
        "ENDIF",
        "CAT",
        "SHA256",
        25,
        "LEFT",
        pad,
        "CAT",
        "SWAP",
        "2DIV",
        "SWAP",
    ]
    t.require(
        [root, index, leaf],
        25,
        "LEFT",
        pad,
        "CAT",
        *(step * depth),
        25,
        "LEFT",
        "ROT",
        "ROT",
        25,
        "MUL",
        25,
        "SUBSTR",
        "EQUALVERIFY",
    )


def opening(t, name, cols, root, index, depth):
    values = t.fields(name + "_leaf", cols)
    digest = t.hash(*(t.be(x) for x in values))
    path(t, name + "_path", root, index, digest, depth)
    return values


def multilinear(t, coeffs, coords):
    assert len(coeffs) == 1 << len(coords)
    for r in coords:
        coeffs = [t.madd(b, r, a) for a, b in zip(coeffs[::2], coeffs[1::2])]
    return coeffs[0]


def advance(t, powers, factors):
    if not powers:
        return []
    # Stack layout from bottom to top: (s, weight)*, (u, v)*. Consume the
    # newest pair, evolve it through the full round, then park it on the
    # altstack. This preserves operand depths across iterations.
    m = 2 * len(factors)
    args = [x for pair in powers + factors for x in pair]
    step = []
    for j in range(m, 0, -2):
        # (s,w) -> (s,w * (u + v*s)) -> (s^2,w')
        step += [
            j,
            "PICK",
            2,
            "PICK",
            "MUL",
            j + 2,
            "PICK",
            "ADD",
            "MUL",
            P,
            "MOD",
            "SWAP",
            "DUP",
            "MUL",
            P,
            "MOD",
            "SWAP",
        ]
    ops = []
    for _ in powers:
        ops.extend([m + 1, "ROLL", m + 1, "ROLL", *step, "TOALTSTACK", "TOALTSTACK"])
    t.require(args, *ops, *(["2DROP"] * len(factors)))
    return [(t.op([], "FROMALTSTACK"), t.op([], "FROMALTSTACK")) for _ in powers]


def terminal(t, mono, powers, expected):
    """Keep the coefficients at fixed depths across all 105 evaluations.

    Each iteration consumes a scalar and weight below the monomials, updates
    the running total on top, then leaves the same layout for the next call.
    Reduce once per three Horner steps. The widest intermediate is < p^4.
    """
    inputs = [v for s, w in reversed(powers) for v in (w, s)] + mono + [expected]
    step = [65, "ROLL", 2, "PICK"]
    for k in range(1, 64):
        step += ["OVER", "MUL", k + 3, "PICK", "ADD"]
        if k % 3 == 0:
            step += [P, "MOD"]
    step += ["NIP", 66, "ROLL", "MUL", "ADD", P, "MOD"]
    return t.op(
        inputs, *(step * len(powers)), "TOALTSTACK", *(["2DROP"] * 32), "FROMALTSTACK"
    )


def verify_whir(t, memory, z, claim, gamma):
    frontier = t.op([], bytes.fromhex(CIRCUIT["frontier"]))
    pref = 1
    powers = []
    active = memory
    offset = 0
    for rnd, (fold, count, pow_bits, fold_bits, ood_bits, qib, cb, root) in enumerate(
        ROUNDS
    ):
        prefix = f"whir_{rnd}"
        t.stage(prefix + "_sumcheck")
        coeff = t.fields(prefix + "_sumcheck", 2 * fold)
        nonces = t.read(prefix + "_folding_nonces", fold, 8)
        challenges = []
        factors = []
        for c0, c2, nonce in zip(coeff[::2], coeff[1::2], nonces):
            c1 = t.sub(claim, t.add(t.add(c0, c0), c2))
            t.absorb(t.be(c0), t.be(c1), t.be(c2))
            t.grind(nonce, fold_bits)
            r = t.draw()
            challenges.append(r)
            claim = t.madd(t.madd(c2, r, c1), r, c0)
            u = t.sub(1, r)
            v = t.sub(t.add(r, r), 1)
            pref = t.mul(pref, t.madd(v, z[offset], u))
            offset += 1
            factors.append((u, v))
        powers = advance(t, powers, factors)
        final = rnd == len(ROUNDS) - 1
        if final:
            mono = t.fields(prefix + "_monomials", 64)
            t.absorb(*(t.be(x) for x in mono))
        else:
            next_cap, serialized = cap(t, prefix + "_cap")
            t.absorb(serialized)
            t.grind(t.read(prefix + "_ood_nonce", 1, 8)[0], ood_bits)
            point = t.draw()
            (value,) = t.fields(prefix + "_ood", 1)
            t.absorb(t.be(value))
        t.grind(t.read(prefix + "_pow_nonce", 1, 8)[0], pow_bits)
        query = list(indices(t, count, qib))
        if not final:
            scale = weight = t.draw()
            powers.append((point, scale))
            claim = t.madd(value, weight, claim)
        t.stage(prefix + "_queries")
        for i, q in enumerate(query):
            name = f"{prefix}_query_{i}"
            idx = physical(t, q, qib, cb)
            if rnd == 0:
                vals = opening(t, name + "_memory", 24, memory, idx, qib - 3)
                vals += opening(t, name + "_setup", 4, frontier, idx, qib - 9)
                a, b = t.dot(vals[::2], gamma), t.dot(vals[1::2], gamma)
                inv, scalar = base_points(t, q, qib)
                delta = t.mul(t.sub(a, b), challenges[0])
                folded = t.mul(t.madd(delta, inv, t.add(a, b)), (P + 1) // 2)
            else:
                vals = opening(t, name, 1 << fold, active, idx, qib - 3)
                folded = multilinear(t, vals, challenges)
                scalar = exponent(t, q, qib, pow(root, 1 << fold, P))
            if final:
                t.eq(t.horner(scalar, mono), folded)
            else:
                weight = t.mul(weight, scale)
                powers.append((scalar, weight))
                claim = t.madd(folded, weight, claim)
        if not final:
            active = next_cap
    t.stage("terminal")
    expected = t.mul(pref, multilinear(t, mono, z[offset:]))
    assert len(powers) == 105
    t.eq(terminal(t, mono, powers, expected), claim)
