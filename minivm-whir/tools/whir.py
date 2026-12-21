"""Compile MiniVM-v2 verification to a single GSR leaf without seeing the proof."""

from air import air, eq, shift, weight
from format_v2 import HEIGHT, LEAF, QUERIES, P, initial_state, rounds
from goldilocks import CHECK, MODULI, REDUCE, SIZE, WRAP, E, Tape, poly

# Reject a third consecutive noncanonical draw. No reduction or biased fallback.
DRAW = [b"\1", "CAT", "SHA256"]
VALID = [
    "DUP",
    8,
    "LEFT",
    P,
    "LESSTHAN",
    "OVER",
    8,
    8,
    "SUBSTR",
    P,
    "LESSTHAN",
    "MUL",
    "OVER",
    16,
    8,
    "SUBSTR",
    P,
    "LESSTHAN",
    "MUL",
]
SAMPLE = DRAW + (VALID + ["NOTIF"] + DRAW) * 2 + ["ENDIF", "ENDIF"]


def transcript(t, statement):
    state = initial_state(statement)
    messages, draws = {}, {}
    for name, size, bits, count in rounds():
        if size:
            raw = t.read(size, name)
            state = t.emit(32, [state, raw], [b"\0", "SWAP", "CAT", "CAT", "SHA256"])
            messages[name] = raw if name == "root" else [E.decode(t, value) for value in t.split(raw, 24)]
        if bits:
            nonce = t.read(8, name + "_pow")
            state = t.emit(
                32,
                [state, nonce],
                [
                    b"\3",
                    "SWAP",
                    "CAT",
                    "CAT",
                    "SHA256",
                    "DUP",
                    4,
                    "LEFT",
                    1 << (32 - bits),
                    "LESSTHAN",
                    "VERIFY",
                ],
            )
        draws[name] = []
        for _ in range(count):
            state = t.emit(32, [state], SAMPLE)
            draws[name].append(E.decode(t, state))
    indices = []
    for i in range(3):
        block = t.emit(32, [state], [bytes([2, i]), "CAT", "SHA256"])
        for j in range(min(8, QUERIES - i * 8)):
            indices.append(t.emit(3, [block], [4 * j, 4, "SUBSTR", 1 << HEIGHT, "MOD"]))
    return messages, draws, indices


def sumcheck(messages, draws, name, n, claim):
    point = []
    for i in range(n):
        key = f"{name}{i}"
        c0, *higher = messages[key]
        c1 = claim - 2 * c0 - sum(higher)
        (x,) = draws[key]
        point.append(x)
        claim = poly([c0, c1, *higher], x)
    return point, claim


def constraints(m, d, statement):
    alpha, *tau, rho = d["h_zc"]
    (h,) = m["h_zc"]
    r, claim = sumcheck(m, d, "zc", 7, rho * h)
    outer = m["outer"]
    col, nxt, mask = outer[:32], outer[32:43], outer[43]
    claim.check(eq(tau, r[:6]) * air(r, col, nxt, statement, alpha) + rho * mask)

    beta, rho_sh = d["h_sh"]
    (h_sh,) = m["h_sh"]
    target = poly(nxt, beta) + rho_sh * h_sh
    shifted, claim = sumcheck(m, d, "shift", 7, target)
    sigma, mask_sh = m["shift_evals"]
    claim.check(shift(r, shifted) * sigma + rho_sh * mask_sh)

    gamma, eta = d["shift_evals"]
    combined = poly([poly(col, gamma), sigma, h, mask, h_sh, mask_sh], eta)
    alphas, claim = sumcheck(m, d, "fold", 6, combined)
    final, claim = sumcheck(m, d, "final", 7, claim)
    # Final coefficients use the monomial basis with variable zero at the LSB.
    values = m["poly"]
    for x in final:
        values = [b.madd(x, a) for a, b in zip(values[::2], values[1::2])]
    claim.check(values[0] * weight(alphas + final, r, shifted, gamma, beta, eta))
    return alphas


def merkle():
    # Stack invariant [index, full_path, current_digest]. Low index bit first.
    code = ["SHA256"]
    for j in range(HEIGHT):
        code += [
            "OVER",
            j * 32,
            32,
            "SUBSTR",
            3,
            "PICK",
            j,
            "RSHIFT",
            2,
            "MOD",
            "IF",
            "SWAP",
            "ENDIF",
            "CAT",
            "SHA256",
        ]
    return code + ["NIP", "NIP"]


def omega(log_n):
    return pow(7, (P - 1) >> log_n, P)


def power_table(base):
    # Five small constant lookups per exponent, sharing one macro across queries.
    code = []
    for j in range(0, HEIGHT, 4):
        n = 1 << min(4, HEIGHT - j)
        table = b"".join(pow(base, i << j, P).to_bytes(8, "little") for i in range(n))
        code += ["DUP", j, "RSHIFT", n, "MOD", 8, "MUL", table, "SWAP", 8, "SUBSTR", "SWAP"]
        if j:
            code += ["ROT", "ROT", "MUL", P, "MOD", "SWAP"]
    return code + ["DROP"]


MERKLE = merkle()
Y_INV = power_table(pow(omega(25), -1, P))
Z = power_table(omega(HEIGHT))


def fold_code():
    """One reusable kernel. Stack starts with six factors followed by the leaf.

    Leave each layer on the stack until all 63 butterflies have run. This
    keeps every PICK relative to the same seven inputs for all 17 queries.
    """
    code, nodes = [], 0
    for step in range(6):
        bits = 5 - step
        root = pow(omega(bits + 1), -1, P)
        pairs = 1 << bits
        for i in range(pairs):
            rev = int(f"{i:0{bits}b}"[::-1], 2)
            rot = pow(root, rev, P)
            code += [nodes + 6 - step, "PICK"]  # alpha_s * y^(-2^s)
            if step == 0:
                # First layer uses base-field values. Apply rot to the
                # difference before scaling, saving two lane reductions.
                code += [
                    nodes + 1,
                    "PICK",
                    16 * i,
                    16,
                    "SUBSTR",
                    "DUP",
                    8,
                    "LEFT",
                    *CHECK,
                    "SWAP",
                    8,
                    "RIGHT",
                    *CHECK,
                    "2DUP",
                    "ADD",
                    "TOALTSTACK",
                    "SWAP",
                    P,
                    "ADD",
                    "SWAP",
                    "SUB",
                ]
                if rot != 1:
                    code += [rot, "MUL", P, "MOD"]
                code += ["MUL"]
            else:
                if rot != 1:
                    code += [rot, "MUL", *REDUCE]
                # Adjacent nodes in the previous layer. Picking the first
                # increases the second's depth by one, so the depths match.
                depth = 2 * pairs - i
                code += [
                    depth,
                    "PICK",
                    depth,
                    "PICK",
                    "2DUP",
                    "ADD",
                    "TOALTSTACK",
                    "SWAP",
                    MODULI,
                    "ADD",
                    "SWAP",
                    "SUB",
                    "MUL",
                    *WRAP,
                ]
            code += ["FROMALTSTACK", "ADD", *REDUCE]
            nodes += 1
    return code + ["TOALTSTACK"] + ["2DROP"] * 34 + ["DROP", "FROMALTSTACK"]


FOLD = fold_code()


def fold(t, leaf, index, alphas):
    # Each butterfly computes (a+b) + factor*(a-b). Move all six divisions
    # by two to the comparison with the final polynomial. A nonnegative
    # (a+p-b) < 2p makes the largest wrapped coefficient < 30p^2 + 2p.
    y_inv = t.emit(8, [index], Y_INV)
    factors = []
    for step, alpha in enumerate(alphas):
        if step:
            y_inv = t.emit(8, [y_inv], ["DUP", "MUL", P, "MOD"])
        factors.append(alpha.scale(y_inv).v)
    return E(t, t.emit(SIZE, [*factors, leaf], FOLD))


def evaluate_blocks(t, blocks, z):
    """Evaluate 128 coefficients with 16 reductions instead of 127.

    Stack above the coefficient blocks is z, z², ..., z⁸, accumulator.
    Each block adds c[0] + c[1]*z + ... + c[7]*z⁷ to accumulator*z⁸.
    Each lane stays below 9*p², including the scaled accumulator.
    """
    code = []
    for j in range(7):
        code += ["DUP", j + 1, "PICK", "MUL", P, "MOD"]
    code += [0]
    for i in range(len(blocks)):
        code += ["OVER", "MUL", 9 + i, "PICK", "SWAP"]
        # [powers, block, accumulator]. The extracted coefficient pushes
        # z⁸ to depth 3, so z^j is at depth 11-j.
        for j in reversed(range(8)):
            code += ["OVER", j * SIZE, SIZE, "SUBSTR"]
            if j:
                code += [11 - j, "PICK", "MUL"]
            code += ["ADD"]
        code += ["NIP", *REDUCE]
    code += ["TOALTSTACK"] + ["2DROP"] * ((len(blocks) + 8) // 2) + ["FROMALTSTACK"]
    return E(t, t.emit(SIZE, [*blocks, z], code))


def program(statement):
    t = Tape()
    m, d, queries = transcript(t, statement)
    alphas = constraints(m, d, statement)
    blocks = [t.cat(*(c.v for c in m["poly"][i : i + 8])) for i in range(0, 128, 8)]
    for i, index in enumerate(queries):
        leaf = t.read(LEAF, f"leaf{i}")
        path = t.read(HEIGHT * 32, f"path{i}")
        t.check(t.emit(32, [index, path, leaf], MERKLE), m["root"])
        actual = fold(t, leaf, index, alphas)
        z = t.emit(8, [index], Z)
        expected = evaluate_blocks(t, blocks, z)
        actual.check(64 * expected)
    t.link()
    return t
