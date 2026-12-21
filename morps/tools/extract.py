"""Build a proof-independent profile from the admitted MORPS verifier artifact."""

import hashlib
import json
import sys
from pathlib import Path

FIX = Path(__file__).resolve().parents[1] / "fixtures"


class Schedule:
    """Run the upstream framing walker on message *indices*, keeping the
    SHA3 call boundaries and previous-digest links in the compiled key."""

    def __init__(self, sponge, label, public):
        self.sponge = sponge
        self.calls = []
        self.draws = []
        self.half = 0
        self.f = sponge.Framing()
        self.start()
        self.f.open(label, public, self)

    def start(self):
        self.blocks = []
        self.slots = [bytes(16).hex()] * 8
        self.frame = bytearray(8)
        self.end = 0

    def begin_call(self):
        if self.half:
            self.start()
            self.slots[:2] = ["digest", ""]
            self.frame[0] = self.sponge.TAG_CHAIN
            self.end = 1
            self.half = 0

    def next_block(self):
        self.begin_call()
        self.blocks += self.slots + [self.frame.hex()]
        self.slots = [bytes(16).hex()] * 8
        self.frame = bytearray(8)
        self.end = 0

    def close(self):
        self.calls.append(self.blocks + self.slots + [self.frame[: self.end].hex()])

    def next_step(self):
        self.close()
        self.half = 2
        self.begin_call()

    def absorb_slot(self, slot, data):
        self.begin_call()
        self.slots[slot] = (
            data.ljust(16, b"\0").hex() if isinstance(data, bytes) else data
        )

    def absorb_frame(self, off, data):
        self.begin_call()
        for i, b in enumerate(data):
            self.frame[off + i] ^= b
        self.end = off + len(data)

    def record(self, events):
        n = 0
        for event in events:
            if event[0] == "squeeze":
                if self.half == 2:
                    self.begin_call()
                if self.half == 0:
                    self.close()
                self.draws.append([len(self.calls) - 1, self.half])
                self.half += 1
                self.f = self.sponge.Framing.chained()
            else:
                assert event[0] in ("read", "read_clear")
                _, tag, arity = event
                self.f.begin_item(tag, self)
                for _ in range(arity):
                    self.absorb_slot(self.f.fill_slot(self), n)
                    n += 1
        return {"messages": n, "hashes": self.calls, "challenges": self.draws}


def tape(art, label, public, sponge):
    assert all(not terms for _, terms in art.relations)
    return {
        "header": "",
        "key": art.hash.hex(),
        "nodes": art.nodes,
        "calls": art.calls,
        "checks": art.checks + [c for c, _ in art.relations],
        "outputs": art.outputs,
        "public": public.hex(),
        **Schedule(sponge, label, public).record(art.events),
    }


def write(name, data):
    (FIX / name).write_text(json.dumps(data, separators=(",", ":")) + "\n")


def extract(root):
    sys.path.insert(0, str(root / "python"))
    from morpsa import artifact, loader, proof, sponge

    directory = root / "python/fixtures"
    source = json.loads((directory / "fixtures.json").read_text())["artifacts"][0]
    lin = artifact.decode(bytes.fromhex(source["bytes"]))
    spec = tape(lin, source["label"].encode(), lin.hash, sponge)
    assert source["leaves"]["kind"] == "linrows"
    spec["identity"] = source["leaves"]["inner"][0]
    write("lincheck.json", spec)
    vectors = []
    for c in source["cases"]:
        wire = b"".join(
            int(x, 16).to_bytes(16, "little")
            for tag, fields in c["reads"]
            for x in fields
        )
        vectors.append(
            {
                "name": c["name"],
                "inputs": wire.hex(),
                "trailing": c["trailing"],
                "expect": c["expect"],
                "outputs": c.get("outputs", []),
            }
        )
    write("cases.json", vectors)
    path = directory / "clear"
    d, (family,) = loader.decider_for(path)
    (art,) = d.levels.values()
    label = b"decider-level-file"
    spec = tape(art, label, family, sponge)
    spec["header"] = (
        proof.MAGIC
        + art.hash
        + len(family).to_bytes(4, "little")
        + family
        + len(label).to_bytes(4, "little")
        + label
    ).hex()
    assert (
        art.hash.hex()
        == "fe3f80102207e3747a651eb57f913b046218dbadc1f9bc95dd52047dab735c30"
    )
    m = [d.store.resolve(h) for h in art.matrices]
    spec["dense"] = []
    for mat in m[:3]:
        spec["dense"].append(
            [mat.entry(i, j) for i in range(mat.num_rows) for j in range(mat.num_cols)]
        )
    spec["sparse"] = list(m[3].walk_local())
    spec["dual"] = [m[4].entry(0, j) for j in range(128)]
    from morpsa import f128

    for i in range(128):
        for j in range(128):
            x = m[4].entry(i, j)
            assert f128.mul(x, x) == m[4].entry((i - 1) % 128, j)
    (q,) = art.query_sets
    assert not q.salted and q.matrix == 5 and not q.fold_grind
    e = m[q.matrix].root.e
    assert e.log_msg == 7 and e.log_code == q.log_domain == 8
    spec["opening"] = {
        "rows": q.rows,
        "levels": proof.FileShape(art).path_len(),
        "bits": q.log_domain,
        "point": q.point,
        "root": list(q.root),
        "queries": list(q.queries),
        "message": list(q.message),
        "offsets": e.offsets,
        "tables": e.tables,
        "nonces": [i for i in nonce_indices(art.events, proof)],
        "grind": [[q.queries.start, q.grind]],
    }
    write("clear.json", spec)
    payload = (path / "clear.morpsp").read_bytes()
    decision = d.decide(payload, label, 0, "KeyOnly")
    assert decision.relations == [(0, []), (0, [])]
    assert (
        hashlib.sha3_256(payload).hexdigest()
        == "00fed05a1bcb297fb2604476f04740a950b8614bbbc11ddf06df65608a248972"
    )
    (FIX / "clear.morpsp").write_bytes(payload)
    write(
        "reference.json",
        {"outputs": decision.outputs, "after": decision.transcript.challenge()},
    )


def nonce_indices(events, proof):
    i = 0
    for event in events:
        if event[0] != "squeeze":
            if event[1] in (proof.TAG_POW_NONCE, proof.TAG_FOLD_NONCE):
                yield i
            i += event[2]


if __name__ == "__main__":
    extract(Path(sys.argv[1]))
