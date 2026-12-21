"""Batch grammar compression over opcode boundaries with exact expansion checks."""

from collections import Counter

import machine  # noqa: F401  # Load the shared GSR tool directories.

# isort: split
from compress import Compressor, unroll
from gsr import op_success_offsets


def pack(raw, limit=2800):
    c = Compressor(raw, 1)
    for n in [8, 12, 16, 8, 6, 5, 4, 3, 2] * 3:
        sizes = [c.cost(i) for i in range(len(c.toks))]
        cost = 2 if len(c.new) < 200 else 4
        counts = Counter(
            tuple(s[i : i + n]) for s in c.seqs.values() for i in range(len(s) - n + 1)
        )

        def score(w, sizes=sizes, cost=cost, counts=counts):
            return (sum(sizes[i] for i in w) - cost) * (counts[w] - 1) - cost - 2

        keys = sorted(
            [w for w in counts if counts[w] >= 2 and score(w) >= 8],
            key=score,
            reverse=True,
        )
        available = min(limit - len(c.new), 140)
        keys = keys[: max(0, available)]
        if not keys:
            continue
        selected = set(keys)
        pending = {}
        for name, s in list(c.seqs.items()):
            if len(s) < n:
                continue
            out = []
            i = 0
            while i < len(s):
                w = tuple(s[i : i + n])
                if w in selected:
                    if w not in pending:
                        label = "g" + str(len(c.new))
                        pending[w] = (label, c.tid(("N", label)))
                        c.new.append(label)
                    out.append(pending[w][1])
                    i += n
                else:
                    out.append(s[i])
                    i += 1
            c.seqs[name] = out
        for w, (label, _) in pending.items():
            c.seqs[label] = list(w)
    # Inlining sparsely used declarations also reduces macro unrolling charges.
    while True:
        freq = Counter(i for seq in c.seqs.values() for i in seq)
        enc, _ = c.assemble()
        inline = {}
        for name in c.new:
            idx = c.ids[("N", name)]
            width = sum(c.cost(i) for i in c.seqs[name])
            if (width - 2) * freq[idx] <= width + 2:
                inline[idx] = c.seqs[name]
        if not inline:
            break
        for idx in inline:
            key = c.toks[idx][1]
            c.new.remove(key)
            del c.seqs[key]

        def expand(s, inline=inline):
            for k in s:
                if k in inline:
                    yield from expand(inline[k])
                else:
                    yield k

        for key, s in c.seqs.items():
            c.seqs[key] = list(expand(s))
    if unroll(enc) != raw or op_success_offsets(enc):
        raise ValueError("macro expansion mismatch or OP_SUCCESS")
    return enc
