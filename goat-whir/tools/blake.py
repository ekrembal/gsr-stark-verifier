"""BLAKE3 in Script, parallelizing independent chunks and Merkle paths in 64-bit lanes."""

import struct
from functools import cache

from tape import assemble, width

# isort: split
from gsr import Asm, V

IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
IV_BYTES = b"".join(x.to_bytes(4, "little") for x in IV)
PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
START, END, PARENT, ROOT = 1, 2, 4, 8
BATCH = 20


def splat(word, n):
    return word.to_bytes(8, "little") * n


@cache
def compression(n):
    """n chaining values, n blocks, low counters, lengths, flags -> n chaining values."""
    cv, blocks, counters, lengths, flags = (V() for _ in range(5))
    m = Asm([cv, blocks, counters, lengths, flags])
    mask = m.push(splat(0xFFFFFFFF, n))
    scale = m.push((1 << 32) + 1)

    def pack(source, stride, column):
        for i in range(n):
            m.pick(source)
            m.raw(assemble([stride * i + 4 * column, 4, "SUBSTR", bytes(4), "CAT"]), 1, V())
            if i:
                m.op("CAT", 2, V())
        return m.top()

    def add(a, b, msg=None):
        m.roll(a)
        m.pick(b)
        m.op("ADD", 2, V())
        if msg is not None:
            m.pick(msg)
            m.op("ADD", 2, V())
        m.pick(mask)
        return m.op("AND", 2, V()).top()

    def rotate(a, b, bits):
        # x * (2^32 + 1) puts two copies of x in each lane. Shifting
        # across lane boundaries affects only discarded high halves.
        m.roll(a)
        m.pick(b)
        m.op("XOR", 2, V())
        m.pick(scale)
        m.raw(assemble(["MUL", bits, "RSHIFT"]), 2, V())
        m.pick(mask)
        return m.op("AND", 2, V()).top()

    msg = [pack(blocks, 64, j) for j in range(16)]
    state = [pack(cv, 32, j) for j in range(8)]
    state += [m.push(splat(x, n)) for x in IV[:4]]
    state += [counters, m.push(0), lengths, flags]
    for _ in range(7):
        for g in range(8):
            idx = [(4 * j + (g + (g // 4) * j) % 4) for j in range(4)]
            a, b, c, d = (state[i] for i in idx)
            for k, (rd, rb) in enumerate(((16, 12), (8, 7))):
                a = add(a, b, msg[2 * g + k])
                d = rotate(d, a, rd)
                c = add(c, d)
                b = rotate(b, c, rb)
            for i, v in zip(idx, (a, b, c, d)):
                state[i] = v
        msg = [msg[i] for i in PERM]
    out = []
    for i in range(8):
        m.roll(state[i])
        m.roll(state[i + 8])
        out.append(m.op("XOR", 2, V()).top())
    for i in range(n):
        for j, v in enumerate(out):
            m.pick(v)
            m.raw(assemble([8 * i, 4, "SUBSTR"]), 1, V())
            if i or j:
                m.op("CAT", 2, V())
    m.s.op("TOALTSTACK").drop_n(len(m.st) - 1).op("FROMALTSTACK")
    return bytes(m.s.code)


def constant_cv(cv, block, counter, length, flags):
    """Fold compression calls that depend only on the pinned domain separator."""
    v = [*struct.unpack("<8I", cv), *IV[:4], counter, 0, length, flags]
    msg = struct.unpack("<16I", block)
    for _ in range(7):
        for g in range(8):
            a, b, c, d = [4 * j + (g + (g // 4) * j) % 4 for j in range(4)]
            for k, (rd, rb) in enumerate(((16, 12), (8, 7))):
                v[a] = (v[a] + v[b] + msg[2 * g + k]) & 0xFFFFFFFF
                x = v[d] ^ v[a]
                v[d] = ((x >> rd) | (x << (32 - rd))) & 0xFFFFFFFF
                v[c] = (v[c] + v[d]) & 0xFFFFFFFF
                x = v[b] ^ v[c]
                v[b] = ((x >> rb) | (x << (32 - rb))) & 0xFFFFFFFF
        msg = [msg[i] for i in PERM]
    return struct.pack("<8I", *(x ^ y for x, y in zip(v, v[8:])))


def compress(t, cvs, blocks, start, length, flags, independent=False):
    n = len(blocks)
    if isinstance(cvs, bytes) and all(isinstance(b, bytes) for b in blocks):
        return b"".join(
            constant_cv(cvs[32 * i : 32 * i + 32], b, 0 if independent else start + i, length, flags)
            for i, b in enumerate(blocks)
        )
    counters = b"" if independent else b"".join(i.to_bytes(8, "little") for i in range(start, start + n))
    return t.emit(n * 32, [cvs, t.cat(*blocks), counters, splat(length, n), splat(flags, n)], compression(n))


def hash_many(t, messages):
    """Independent, equal-length, single-chunk hashes (including the Merkle compressor)."""
    size = width(messages[0])
    assert 0 < size <= 1024 and all(width(m) == size for m in messages)
    out = []
    for i in range(0, len(messages), BATCH):
        group = messages[i : i + BATCH]
        cv = IV_BYTES * len(group)
        for off in range(0, size, 64):
            length = min(64, size - off)
            flags = (START if not off else 0) | (END | ROOT if off + length == size else 0)
            blocks = [t.cat(t.part(m, off, length), bytes(64 - length)) for m in group]
            cv = compress(t, cv, blocks, 0, length, flags, independent=True)
        out.extend(t.split(cv, 32))
    return out


def digest(t, parts):
    """Chunk tree of a byte stream. Chunk counters and flags are part of the compression input."""
    size = sum(map(width, parts))
    if size <= 1024:
        return hash_many(t, [t.cat(*parts)])[0]
    # Reblock once. Do not PICK a 52 kB string for every 64-byte slice.
    chunks, pending, used = [], [], 0
    for part in parts:
        pos = 0
        while pos < width(part):
            take = min(width(part) - pos, 1024 - used)
            pending.append(t.part(part, pos, take))
            used += take
            pos += take
            if used == 1024:
                chunks.append(t.cat(*pending))
                pending, used = [], 0
    if pending:
        chunks.append(t.cat(*pending))
    leaves = []
    i = 0
    while i < len(chunks):
        n = min(BATCH, len(chunks) - i)
        if isinstance(chunks[i], bytes):
            n = 1
        if n > 1 and width(chunks[i + n - 1]) != 1024:
            n -= 1
        count = width(chunks[i])
        cv = IV_BYTES * n
        for off in range(0, count, 64):
            length = min(64, count - off)
            flags = (START if off == 0 else 0) | (END if off + length == count else 0)
            blocks = [t.cat(t.part(c, off, length), bytes(64 - length)) for c in chunks[i : i + n]]
            cv = compress(t, cv, blocks, i, length, flags)
        leaves.extend(t.split(cv, 32))
        i += n

    while len(leaves) > 1:
        parents = []
        pairs = [t.cat(a, b) for a, b in zip(leaves[::2], leaves[1::2])]
        for i in range(0, len(pairs), BATCH):
            group = pairs[i : i + BATCH]
            flags = PARENT | (ROOT if len(leaves) == 2 else 0)
            cv = compress(t, IV_BYTES * len(group), group, 0, 64, flags, independent=True)
            parents.extend(t.split(cv, 32))
        leaves = parents + (leaves[-1:] if len(leaves) % 2 else [])
    return leaves[0]
