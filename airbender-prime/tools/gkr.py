"""Airbender Prime's single-chunk GKR relations and SHA-256 transcript."""

from machine import CIRCUIT, P


def cap(t, name):
    (raw,) = t.read(name, 1, 200)
    # Big-endian digest slots, zero-filled to 32 bytes, absorbed as LE u32s.
    digests = []
    for i in range(8):
        d = t.op([raw], 25 * i, 25, "SUBSTR", bytes(7), "CAT")
        digests.extend(t.op([d], 4 * j, 4, "SUBSTR", "BYTEREV") for j in range(8))
    return raw, t.cat(*digests)


def init(t, statement):
    if len(statement) != 64:
        raise ValueError("expected both public words")
    regs = t.read("gkr_registers", 32, 4) + [CIRCUIT["final_pc"].to_bytes(4, "little")]
    stamps = t.read("gkr_timestamps", 66, 4, 19)
    for x in stamps:
        t.require([x], 1 << 19, "LESSTHAN", "VERIFY")
    t.require([t.cat(*regs[10:26]), statement], "EQUALVERIFY")
    t.eq(regs[28], 1)
    # Milestones 14 and 15 have three and four set bits respectively.
    # Their popcount equals the milestone minus 11. The three counters plus
    # that popcount must be at most 16.
    t.require(
        [regs[29]],
        "DUP",
        14,
        "NUMEQUAL",
        "SWAP",
        15,
        "NUMEQUAL",
        "ADD",
        1,
        "NUMEQUALVERIFY",
    )
    t.require(regs[26:30], "ADD", "ADD", "ADD", 28, "LESSTHAN", "VERIFY")
    memory, absorbed = cap(t, "gkr_memory_cap")
    boundary = [(v, *stamps[2 * i : 2 * i + 2]) for i, v in enumerate(regs)]
    t.seed = t.hash(
        *(x for row in boundary for x in row),
        bytes.fromhex("0000000001000000"),
        bytes.fromhex(CIRCUIT["setup_cap"]),
        absorbed,
    )
    t.grind(t.read("gkr_external_pow_nonce", 1, 8)[0], 20)
    return memory, boundary, [t.draw() for _ in range(9)]


def identities(t, boundary, m, out):
    read = write = 1
    for i, (val, lo, hi) in enumerate(boundary):
        a = t.madd(m[0], i, m[6]) if i < 32 else t.add(m[6], 2)
        b = t.dot(
            [lo, hi, t.op([val], 65535, "AND"), t.op([val], 16, "RSHIFT")], m[2:6]
        )
        read = t.mul(read, t.add(a, b))
        write = t.mul(write, a if i < 32 else t.madd(m[2], 4, a))
    for j in range(4):
        read = t.mul(read, t.mul(out[j], out[32 + j]))
        write = t.mul(write, t.mul(out[4 + j], out[36 + j]))
    t.eq(read, write)
    for k in range(8, 32, 8):
        num, den = 0, 1
        for i in range(k, k + 4):
            num = t.madd(num, out[i + 4], t.mul(den, out[i]))
            den = t.mul(den, out[i + 4])
        t.eq(num, 0)
        t.require([den], 0, "GREATERTHAN", "VERIFY")


def sumcheck(t, name, point, claim):
    fields = t.field_stream(name + "_rounds", 2 * len(point))
    result = []
    for z in point:
        b, c = next(fields), next(fields)
        a = t.sub(claim, t.mul(z, t.add(b, c)))
        u = t.sub(1, z)
        v = t.sub(t.add(z, z), 1)
        coeff = [
            t.mul(u, a),
            t.madd(u, b, t.mul(v, a)),
            t.madd(u, c, t.mul(v, b)),
            t.mul(v, c),
        ]
        t.absorb(*(t.be(x) for x in coeff))
        r = t.draw()
        result.append(r)
        claim = t.madd(r, t.madd(r, c, b), a)
    return result, claim


def compress(t, point, claims, alpha):
    for layer in range(23, 4, -1):
        name = f"gkr_dr_{layer}"
        t.stage(name)
        point, claim = sumcheck(t, name, point, t.horner(alpha, claims))
        vals = t.fields(name + "_lines", 20)
        pairs = list(zip(vals[::2], vals[1::2]))
        ordered = pairs if layer != 5 else pairs[2:4] + pairs[:2] + pairs[4:]
        gates = [t.mul(*ordered[i]) for i in [0, 1]]
        for i in (2, 4, 6):
            a, b = ordered[i]
            c, d = ordered[i + 1]
            gates.extend((t.madd(a, d, t.mul(b, c)), t.mul(c, d)))
        gates.extend(t.mul(*ordered[i]) for i in (8, 9))
        t.eq(t.horner(alpha, gates), claim)
        t.absorb(*(t.be(x) for x in vals))
        r = t.draw()
        alpha = t.draw()
        point.insert(0, r)
        claims = [t.mix(a, b, r) for a, b in pairs]
    return point, claims, alpha


def circuit(t, ch, point, claims, alpha):
    for i in range(4, -1, -1):
        name = f"gkr_layer_{i}"
        t.stage(name)
        point, claim = sumcheck(t, name, point, t.horner(alpha, claims))
        vals = t.fields(name + "_evals", [106, 74, 26, 18, 12][i])
        layer = CIRCUIT["layers"][i]
        refs = {"alpha": alpha}
        for prefix, values in [("m", ch[:7]), ("l", ch[7:]), ("z", point), ("v", vals)]:
            refs.update({prefix + str(k): x for k, x in enumerate(values)})

        def get(x, refs=refs):
            return refs[x] if isinstance(x, str) else x % P

        for j, (op, x, y) in enumerate(layer["ops"]):
            refs["t" + str(j)] = {"add": t.add, "sub": t.sub, "mul": t.mul}[op](
                get(x), get(y)
            )
        t.eq(claim, get(layer["rhs"]))
        cache = list(map(get, layer["cache"]))
        # The last two layers include recomputed caches in transcript order.
        if i == 1:
            lanes = vals[:8] + vals[48:] + cache + vals[8:48]
        elif i == 0:
            lanes = (
                vals[38:96]
                + vals[2:4]
                + vals[5:12]
                + vals[14:38]
                + cache[16:]
                + cache[:16]
                + vals[:2]
                + vals[4:5]
                + vals[12:14]
                + vals[96:]
            )
        else:
            lanes = vals
        t.absorb(*(t.be(x) for x in lanes))
        alpha = t.draw()
        claims = vals
    return point, claims


def verify_gkr(t, statement):
    t.stage("boundary")
    memory, boundary, ch = init(t, statement)
    out = t.fields("gkr_output_evals", 40)
    identities(t, boundary, ch, out)
    t.absorb(*(t.be(x) for x in out))
    point = [t.draw(), t.draw()]
    alpha = t.draw()
    factors = [[t.sub(1, z), z] for z in point]
    eq = [t.mul(factors[0][j % 2], factors[1][j // 2]) for j in range(4)]
    claims = [t.dot(out[i : i + 4], eq) for i in range(0, 40, 4)]
    point, claims, alpha = compress(t, point, claims, alpha)
    point, vals = circuit(t, ch, point, claims, alpha)
    t.stage("handoff")
    extra = [t.draw() for _ in range(3)]
    merged = []
    for start in range(0, len(vals), 8):
        group = vals[start : start + 8]
        group = group + [0] * (8 - len(group))
        for r in extra:
            group = [t.mix(a, b, r) for a, b in zip(group[::2], group[1::2])]
        merged.append(group[0])
    t.grind(t.read("gkr_batching_pow_nonce", 1, 8)[0], 8)
    gamma = t.draw()
    powers = [1, gamma]
    for _ in range(12):
        powers.append(t.mul(gamma, powers[-1]))
    return memory, point + extra, t.dot(merged, powers), powers
