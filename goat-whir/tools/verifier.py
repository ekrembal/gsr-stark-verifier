"""GOAT whir-gc's 2^5 Keccak-f STARK profile, compiled without access to the proof."""

import json
from dataclasses import dataclass

import blake
from binary_field import ONE, Field, image, lanes
from tape import ROOT, Wire, width

# The only inputs to compilation are this pinned profile and the verifier.
PROFILE = json.loads((ROOT / "fixtures/profile.json").read_text())
SEEDS = PROFILE["seeds"]
ELEMENT = 16
BYTEREV = bytes([0xCF])  # OP_BYTEREV on Tapleaf 0xc2


class Sponge:
    """BinaryChallenger<HashChallenger<u8, Blake3, 32>> with the output consumed backwards."""

    def __init__(self, t, trace=None):
        self.trace = trace
        self.t = t
        self.buffer = []
        self.left = 0

    def absorb(self, *xs):
        for x in xs:
            if isinstance(x, str):
                x = bytes.fromhex(SEEDS[x])
            if width(x):
                self.buffer.append(x)
                self.left = 0

    def draw(self, n=ELEMENT):
        parts = []
        while n:
            if not self.left:
                self.buffer = [blake.digest(self.t, self.buffer)]
                self.left = 32
            take = min(self.left, n)
            self.left -= take
            part = self.t.part(self.buffer[0], self.left, take)
            parts.append(self.t.emit(take, [part], BYTEREV))
            n -= take
        result = self.t.cat(*parts)
        if self.trace is not None:
            self.trace.append(result)
        return result

    def grind(self, bits, witness):
        self.absorb(witness)
        self.t.emit(0, [self.draw(8)], [(1 << bits) - 1, "AND", 0, "NUMEQUALVERIFY"])


def nonzero(t, x):
    # OP_VERIFY alone would treat the bit pattern for negative zero as false.
    t.emit(0, [x], [0, "NUMEQUAL", 0, "EQUALVERIFY"])


def queries(t, s):
    # 40 stratified draws: 32 strata of 32 positions, then 8 of 128.
    result = []
    remaining = PROFILE["queries"]
    while remaining:
        depth = remaining.bit_length() - 1
        bits = PROFILE["index_width"] - depth
        for i in range(1 << depth):
            result.append(t.emit(8, [s.draw(8)], [(1 << bits) - 1, "AND", i << bits, "OR"]))
        remaining -= 1 << depth
    return result


@dataclass
class Transcript:
    cap: Wire
    alpha: Wire
    tau: list
    rounds: list
    r: list
    values: list
    c: list
    tensor: Wire
    batch: list
    switch: list
    surviving: list
    evaluation: Wire
    points: list
    ood: list
    mix: Wire
    initial: list
    poly: Wire
    indices: list
    final: list


def transcript(t, trace=None):
    s = Sponge(t, trace)
    cap = t.read(32 << PROFILE["cap_height"], "cap")
    s.absorb("commitment", cap, "zerocheck")
    alpha = s.draw()
    s.draw()  # beta, unused in the no-lookup profile
    tau = [s.draw() for _ in range(5)]
    for x in tau:
        nonzero(t, x)  # fixed schedule never silently skips a draw
    claim = t.read(16, "claimed_sum")
    t.check(claim, bytes(16))
    s.absorb("generic_degree", claim)
    rounds, r = [], []
    for _ in range(5):
        rounds.append(t.read(64, "zerocheck"))
        s.absorb(rounds[-1])
        r.append(s.draw())
    # 1,625 current and 1,625 successor column evaluations.
    values = [t.read(16 * min(64, 3250 - i), "columns") for i in range(0, 3250, 64)]
    s.absorb("columns", *r, *values)
    c = [s.draw() for _ in range(11)]
    # Match the fixed-shape guards of whir-gc/src/stark_circuit.rs.
    for x in c[:9]:
        nonzero(t, x)
        t.emit(0, [x], [1, "NUMEQUAL", 0, "EQUALVERIFY"])
    tensor = t.read(2048, "tensor")
    s.absorb("switch", *c, *r, tensor)
    batch = [s.draw() for _ in range(7)]
    s.absorb("quadratic")
    switch, surviving = [], []
    for _ in range(9):
        switch.append(t.read(32, "ring_switch"))
        s.absorb(switch[-1])
        surviving.append(s.draw())
    evaluation = t.read(16, "final_eval")
    s.absorb(evaluation)

    points, ood = [], []
    for seed in SEEDS["virtual"]:
        s.absorb(bytes.fromhex(seed))
        points.append(s.draw())
        ood.append(t.read(16, "ood"))
        s.absorb(ood[-1])
    # Reuse the actual surviving evaluation as the sole opening claim.
    s.absorb("claim", evaluation, "batching")
    mix = s.draw()
    s.absorb("initial")
    initial = []
    for _ in range(4):
        pair = t.read(32, "initial_sumcheck")
        s.absorb(pair)
        s.grind(PROFILE["fold_pow"], t.read(16, "fold_pow"))
        initial.append((pair, s.draw()))
    poly = t.read(512, "final_poly")
    s.absorb(poly)
    s.grind(PROFILE["final_pow"], t.read(16, "final_pow"))
    indices = queries(t, s)
    s.absorb("final")
    final = []
    for _ in range(5):
        pair = t.read(32, "final_sumcheck")
        s.absorb(pair)
        final.append((pair, s.draw()))
    return Transcript(
        cap,
        alpha,
        tau,
        rounds,
        r,
        values,
        c,
        tensor,
        batch,
        switch,
        surviving,
        evaluation,
        points,
        ood,
        mix,
        initial,
        poly,
        indices,
        final,
    )


def authenticate(t, tr):
    rows, paths = [], []
    depth = PROFILE["index_width"] - PROFILE["cap_height"]
    for _ in tr.indices:
        rows.append(t.read(256, "row"))
        paths.append(t.read(32 * depth, "path"))
    nodes = blake.hash_many(t, rows)
    for level in range(depth):
        messages = []
        for q, node, path in zip(tr.indices, nodes, paths, strict=True):
            sibling = t.part(path, 32 * level, 32)
            # IF requires a minimal boolean. NUMEQUAL canonicalizes the extracted bit.
            messages.append(
                t.emit(
                    64,
                    [node, sibling, q],
                    [1 << level, "AND", 1 << level, "NUMEQUAL", "IF", "SWAP", "ENDIF", "CAT"],
                )
            )
        nodes = blake.hash_many(t, messages)
    for q, node in zip(tr.indices, nodes, strict=True):
        root = t.emit(32, [tr.cap, q], [depth, "RSHIFT", 32, "MUL", 32, "SUBSTR"])
        t.check(node, root)
    return rows


def whir(t, tr, rows):
    """No intermediate round at nine packed variables. SuffixProver binds low coordinates first."""

    def fields(v):
        return [t.convert(x) for x in t.split(v, 16)]

    first = [t.convert(x) for _, x in tr.initial]
    last = [t.convert(x) for _, x in tr.final]
    poly = fields(tr.poly)
    # Cantor vectors satisfy v_j^2 + v_j = v_(j-1).
    cantor = (1, 2, 0xC, 6, 0x66, 0xBE, 0x36, 0xAC, 0x1444, 0x28F6)
    # Two five-bit lookups replace an index-dependent sum of Cantor vectors.
    tables = [b"".join(lanes(image(image(i << shift, cantor))) for i in range(32)) for shift in (0, 5)]
    for row, q in zip(rows, tr.indices, strict=True):
        point = t.add(
            *(
                t.emit(128, [q], [shift, "RSHIFT", 31, "AND", 128, "MUL", lut, "SWAP", 128, "SUBSTR"])
                for lut, shift in zip(tables, (0, 5))
            )
        )
        coords = [point]
        for _ in range(4):
            coords.append(t.add(t.mul(coords[-1], coords[-1]), coords[-1]))
        t.check(t.fold(fields(row), first), t.fold(poly, coords, coefficients=True))

    alpha = t.convert(tr.mix)
    claim = t.horner([t.convert(x) for x in reversed([tr.evaluation] + tr.ood)], alpha)
    for rounds, draws in ((tr.initial, first), (tr.final, last)):
        claim = t.quadratic(claim, [fields(pair) for pair, _ in rounds], draws)

    points = [[t.convert(x) for x in tr.surviving]]
    for raw in tr.points:
        powers = [t.convert(raw)]
        for _ in range(8):
            powers.append(t.mul(powers[-1], powers[-1]))
        points.append(powers[::-1])
    r = (first + last)[::-1]
    weights = [t.product(t.total([ONE, a, b]) for a, b in zip(p, r, strict=True)) for p in points]
    weight = t.horner(reversed(weights), alpha)
    value = t.fold(poly, last)
    t.check(claim, t.mul(weight, value))
    return claim, weight, value


def program():
    from stark import keccak, ring_switch

    t = Field()
    tr = transcript(t)
    rows = authenticate(t, tr)
    whir(t, tr, rows)
    t.stage("keccak")
    ring_switch(t, tr, *keccak(t, tr))
    t.link()
    return t
