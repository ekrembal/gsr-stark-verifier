"""Pinned MiniVM-v2 PROD_128 framing and native pruned-path expansion."""

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
P = 2**64 - 2**32 + 1
HEIGHT = 19
QUERIES = 17
LEAF = 64 * 8 + 16
FOLD_BITS, QUERY_BITS = 27, 28
DOMAIN = b"minivm-d13-v02" + bytes([13, 12, 6, QUERIES, 7, 16, 3, FOLD_BITS, QUERY_BITS, 8])


def sha(data):
    return hashlib.sha256(data).digest()


def lanes(data, size=8):
    return tuple(int.from_bytes(data[i : i + size], "little") for i in range(0, len(data), size))


@dataclass(frozen=True)
class Statement:
    """Public parameters supplied by the party creating the lock."""

    rom: bytes
    state_in: tuple[int, ...]
    state_out: tuple[int, ...]
    ctx: tuple[int, ...]

    def __post_init__(self):
        if len(self.rom) != 320 or any(c >= 1024 or (c & 15) > 12 for c in self.control):
            raise ValueError("invalid MiniVM program")
        if any(v >= P for v in self.immediates):
            raise ValueError("noncanonical immediate")
        for fields, limit in [(self.state_in, P), (self.state_out, P), (self.ctx, 2**56)]:
            if len(fields) != 4 or any(not 0 <= x < limit for x in fields):
                raise ValueError("invalid statement lanes")

    @property
    def control(self):
        return lanes(self.rom[:64], 2)

    @property
    def immediates(self):
        return lanes(self.rom[64:])

    def encode(self):
        values = self.state_in + self.state_out + self.ctx
        return sha(self.rom) + b"".join(x.to_bytes(8, "little") for x in values)

    @classmethod
    def load(cls, path):
        meta = json.loads(path.read_text())
        if (meta["foldPow"], meta["queryPow"]) != (FOLD_BITS, QUERY_BITS):
            raise ValueError("expected MiniVM-v2 PROD_128")
        result = cls(
            bytes.fromhex(meta["progBytesHex"]),
            *(tuple(map(int, meta[k])) for k in ["stateIn", "stateOut", "ctxLanes"]),
        )
        if sha(result.rom).hex() != meta["progHashHex"]:
            raise ValueError("program hash mismatch")
        if "ctxHex" in meta:
            ctx = bytes.fromhex(meta["ctxHex"])
            if len(ctx) != 32 or lanes(ctx[:28], 7) != result.ctx:
                raise ValueError("context does not match the four 56-bit lanes")
        return result


def rounds():
    """Each frame absorbs one message, optionally checks a nonce, then draws EFs."""
    yield "root", 32, 0, 0
    yield "h_zc", 24, 0, 8
    for i in range(7):
        yield f"zc{i}", 8 * 24, 0, 1
    yield "outer", 44 * 24, 0, 0
    yield "h_sh", 24, 0, 2
    for i in range(7):
        yield f"shift{i}", 48, 0, 1
    yield "shift_evals", 48, 0, 2
    for i in range(6):
        yield f"fold{i}", 48, FOLD_BITS, 1
    yield "poly", 128 * 24, 0, 0
    for i in range(7):
        yield f"final{i}", 48, 0, 1
    yield "query", 0, QUERY_BITS, 0


HEAD = sum(size + (8 if bits else 0) for _, size, bits, _ in rounds())


def initial_state(statement):
    return sha(sha(DOMAIN) + b"\0" + statement.encode())


def indices(statement, head):
    """Host replay for expanding siblings only. Script independently derives these."""
    if len(head) != HEAD:
        raise ValueError("truncated proof header")
    state, pos = initial_state(statement), 0
    for _, size, bits, count in rounds():
        if size:
            state = sha(state + b"\0" + head[pos : pos + size])
            pos += size
        if bits:
            state = sha(state + b"\3" + head[pos : pos + 8])
            pos += 8
        for _ in range(count):
            while True:
                state = sha(state + b"\1")
                if max(lanes(state[:24])) < P:
                    break
    stream = b"".join(sha(state + bytes([2, i])) for i in range(3))
    return [v % (1 << HEIGHT) for v in lanes(stream, 4)[:QUERIES]]


def expand(statement, proof):
    """Undo sibling pruning and sorting. Keep repeated queries in transcript order."""
    head = proof[:HEAD]
    queries = indices(statement, head)
    unique = sorted(set(queries))
    pos = HEAD + LEAF * len(unique)
    if pos + 2 > len(proof):
        raise ValueError("truncated openings")
    leaves = {q: proof[HEAD + i * LEAF : HEAD + (i + 1) * LEAF] for i, q in enumerate(unique)}
    count = int.from_bytes(proof[pos : pos + 2], "little")
    pos += 2
    if pos + count * 32 != len(proof):
        raise ValueError("incorrect sibling count or trailing bytes")
    paths = {q: bytearray() for q in unique}
    level = {q: sha(leaf) for q, leaf in leaves.items()}
    for depth in range(HEIGHT):
        for i in sorted(level):
            if (i ^ 1) not in level:
                if pos + 32 > len(proof):
                    raise ValueError("missing sibling")
                level[i ^ 1] = proof[pos : pos + 32]
                pos += 32
        for q in unique:
            paths[q].extend(level[(q >> depth) ^ 1])
        level = {i >> 1: sha(level[i] + level[i + 1]) for i in level if i % 2 == 0}
    if pos != len(proof) or level != {0: head[:32]}:
        raise ValueError("unused siblings or root mismatch")
    return head + b"".join(leaves[q] + paths[q] for q in queries)
