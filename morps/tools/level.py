"""Lower a MORPS verifier tape, its circuit leaves and Ligero opening to GSR."""

import hashlib

from engine import ONE, SPREAD, ZERO, Engine, lanes


def calls(profile, messages, cat, sha3, half):
    digests = []
    for layout in profile["hashes"]:
        data = [
            messages[x]
            if isinstance(x, int)
            else digests[-1]
            if x == "digest"
            else bytes.fromhex(x)
            for x in layout
        ]
        digests.append(sha3(cat(*data)))
    return [half(digests[i], j) for i, j in profile["challenges"]]


def expand(profile, proof):
    prefix = bytes.fromhex(profile["header"])
    if not proof.startswith(prefix):
        raise ValueError("wrong MORPS header, public item or domain")
    n = profile["messages"] * 16
    stream = proof[len(prefix) : len(prefix) + n]
    if len(stream) != n:
        raise ValueError("short message stream")
    if "opening" not in profile:
        if len(proof) != n:
            raise ValueError("trailing bytes")
        return stream
    spec = profile["opening"]
    words = [stream[i : i + 16] for i in range(0, n, 16)]
    draws = calls(
        profile,
        words,
        lambda *xs: b"".join(xs),
        lambda msg: hashlib.sha3_256(msg).digest(),
        lambda d, j: d[16 * j : 16 * (j + 1)],
    )
    positions = [
        int.from_bytes(draws[i], "little") & ((1 << spec["bits"]) - 1)
        for i in spec["queries"]
    ]
    wire = sorted(set(positions))
    tail = proof[len(prefix) + n :]
    if len(tail) < 4 or int.from_bytes(tail[:4], "little") != len(wire):
        raise ValueError("column count")
    size = 16 * spec["rows"]
    path = 32 * spec["levels"]
    offset = 4 + size * len(wire)
    if len(tail) != offset + path * len(wire):
        raise ValueError("wrong advice length")
    out = bytearray(stream)
    for pos in positions:
        k = wire.index(pos)
        out += tail[4 + size * k : 4 + size * (k + 1)]
        out += tail[offset + path * k : offset + path * (k + 1)]
    return bytes(out)


def absorb(t, profile):
    messages = [t.read(16, "message") for _ in range(profile["messages"])]
    draws = calls(profile, messages, t.cat, t.sha3, lambda v, k: t.part(v, 16 * k, 16))
    return messages, draws


def low_corner(t, values, coords):
    for c in coords:
        if len(values) == 1:
            values = [t.mul(values[0], t.add(c, ONE))]
        else:
            values = [
                t.add(a, t.mul(c, t.add(a, b)))
                for a, b in zip(values[::2], values[1::2], strict=True)
            ]
    (v,) = values
    return v


def queries(t, o, msgs, ch):
    # Nonces are widened u64. The high half of each corresponding squeeze
    # supplies the grinding bits, independent of the position bits.
    for index in o["nonces"]:
        t.check(t.part(msgs[index], 8, 8), bytes(8))
    for index, bits in o["grind"]:
        if bits:
            t.emit(
                0,
                [ch[index]],
                [64, "RSHIFT", (1 << bits) - 1, "AND", 0, "NUMEQUALVERIFY"],
            )
    root = t.cat(*(msgs[i] for i in o["root"]))
    point = [t.convert(ch[i]) for i in o["point"]]
    message = [t.convert(msgs[i]) for i in o["message"]]
    for q in o["queries"]:
        pos = ch[q]
        column = t.read(16 * o["rows"], "column")
        assert column.size <= 128
        digest = t.sha3(t.cat(column, bytes(128 - column.size) + b"\x10"))
        for i in range(o["levels"]):
            sibling = t.read(32, "sibling")
            # All decisions come from the in-script transcript.
            pair = t.emit(
                64,
                [digest, sibling, pos],
                [i, "RSHIFT", 1, "AND", 0, "NUMEQUAL", "NOTIF", "SWAP", "ENDIF", "CAT"],
            )
            digest = t.sha3(t.cat(pair, bytes(64) + b"\x11"))
        cap = t.emit(
            32,
            [root, pos],
            [
                (1 << o["bits"]) - 1,
                "AND",
                o["levels"],
                "RSHIFT",
                32,
                "MUL",
                32,
                "SUBSTR",
            ],
        )
        t.check(digest, cap)
        folded = low_corner(t, [t.convert(x) for x in t.split(column, 16)], point)
        buf = message
        for i, (offset, row) in enumerate(zip(o["offsets"], o["tables"], strict=True)):
            if len(buf) == 1:
                break
            # W_i(w_pos) is affine in the high query bits.
            ops = [offset]
            for j, coeff in enumerate(row):
                ops += [
                    "OVER",
                    i + j,
                    "RSHIFT",
                    1,
                    "AND",
                    0,
                    "NUMEQUAL",
                    "NOTIF",
                    coeff,
                    "XOR",
                    "ENDIF",
                ]
            w = t.convert(t.emit(16, [pos], ops + ["NIP", bytes(16), "OR"]))
            if len(buf) % 2:
                buf = buf + [ZERO]
            buf = [
                t.add(a, t.mul(b, w)) for a, b in zip(buf[::2], buf[1::2], strict=True)
            ]
        (value,) = buf
        t.check(folded, value)


def tape(t, profile, msgs, ch):
    public = bytes.fromhex(profile["public"]) + bytes(32)
    values = []
    leaves = {}

    def leaf(index):
        if index in leaves:
            return leaves[index]
        kind, params, args, count, matrix = profile["calls"][index]
        inputs = []
        for a in args:
            if a[0] == "node":
                inputs.append(values[a[1]])
            else:
                inputs.extend(leaf(a[1])[a[2] : a[3]])
        if kind == "level.matrix_mle" and "identity" in profile:
            n = profile["identity"]
            val = t.product(
                t.total([ONE, a, b])
                for a, b in zip(inputs[:n], inputs[n : 2 * n], strict=True)
            )
            outputs = [t.mul(val, t.product(t.add(ONE, x) for x in inputs[2 * n :]))]
        else:
            outputs = leaf_call(t, profile, kind, params, inputs, matrix, msgs)
        assert len(outputs) == count
        leaves[index] = outputs
        return outputs

    for node in profile["nodes"]:
        kind, i, *args = node
        if kind == "const":
            value = lanes(i)
        elif kind == "input":
            value = t.convert(public[16 * i : 16 * (i + 1)])
        elif kind == "msg":
            value = t.convert(msgs[i])
        elif kind == "challenge":
            value = t.convert(ch[i])
        elif kind == "leaf":
            value = leaf(i)[args[0]]
        elif kind == "lin":
            value = t.total(t.mul(values[j], lanes(c)) for j, c in i)
        elif kind == "mul":
            value = t.mul(values[i], values[args[0]])
        elif kind in ("sq", "frob"):
            value = values[i]
            for _ in range(args[0] if args else 1):
                value = t.mul(value, value)
        else:
            raise ValueError(kind)
        values.append(value)
    assert len(leaves) == len(profile["calls"])
    for c in profile["checks"]:
        t.check(values[c], ZERO)
    return [values[c] for c in profile["outputs"]]


def eq_table(t, coords):
    eq = [ONE]
    for c in coords:
        hi = [t.mul(x, c) for x in eq]
        eq = [t.add(x, y) for x, y in zip(eq, hi, strict=True)] + hi
    return eq


def leaf_call(t, p, kind, params, inputs, matrix, msgs):
    if kind == "level.matrix_mle":
        r, c, *lift = params
        row, col = inputs[:r], inputs[r:]
        if matrix == 3:
            a, b = eq_table(t, row), eq_table(t, col)
            assert all(v == 1 for i, j, v in p["sparse"])
            return [t.total(t.mul(a[i], b[j]) for i, j, _ in p["sparse"])]
        nr, nc, offset = lift if lift else (r, c, 0)
        assert offset == 0
        raw = p["dense"][matrix]
        # Store large dense constants compactly. One dilation kernel is
        # shared by all entries. Fold column coordinates first (row-major).
        rows = []
        for i in range(1 << nr):
            # Split where a row has just finished, so only its folded
            # result and the rest of the live tape cross the boundary.
            if matrix == 0 and i == 2:
                t.stage("matrices")
            cells = []
            for k, v in enumerate(raw[i << nc : (i + 1) << nc]):
                # Spend available script bytes on pre-expanded constants
                # before falling back to a 16-byte push and in-script spread.
                if matrix == 0 and i == 0 and k < 768:
                    cells.append(t.emit(128, [lanes(v)], []))
                else:
                    cells.append(t.emit(128, [v.to_bytes(16, "little")], SPREAD))
            rows.append(low_corner(t, cells, col[:nc]))
        folded = low_corner(t, rows, row[:nr])
        return [t.mul(folded, t.product(t.add(ONE, x) for x in row[nr:] + col[nc:]))]
    if kind in ("level.coeff_mle", "level.sent_mle"):
        l, n = params
        return [low_corner(t, inputs[:n] + [ZERO] * ((1 << l) - n), inputs[n:])]
    if kind == "pcs.row_mle":
        assert params == [7, 0, 0, 128]
        u = [t.convert(msgs[i]) for i in p["opening"]["message"]]
        return [low_corner(t, u, inputs)]
    if kind == "core.linear_map":
        # Untwisted duals. Each row of the 128x128 matrix is the
        # componentwise square of the next (cyclically).
        assert matrix == 4 and params == [128, 128]
        row = [t.emit(128, [lanes(c)], []) for c in p["dual"]]
        out = [None] * 128
        for i in range(128):
            # The split after 54 rows keeps both spends below their
            # unrolling and varops limits for this verifier artifact.
            if i == 54:
                t.stage("decide")
            if i:
                row = [t.mul(x, x) for x in row]
            out[-i] = t.total(t.mul(x, y) for x, y in zip(row, inputs, strict=True))
        return out
    raise ValueError(kind)


def program(profile):
    t = Engine()
    messages, draws = absorb(t, profile)
    if "opening" in profile:
        queries(t, profile["opening"], messages, draws)
    outputs = tape(t, profile, messages, draws)
    packed = t.cat(*outputs)
    t.link()
    t.current.outputs = [packed]
    return t
