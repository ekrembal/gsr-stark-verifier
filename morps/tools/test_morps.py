"""Execute MORPS fixtures with the pinned GSR interpreter and compare public results."""

import hashlib
import json
import unittest
from random import Random

from demo import Verifier, report
from engine import FIX, ROOT, Engine, Stage, lanes
from level import absorb, calls, expand, program

# isort: split
from binary_field import poly_mul
from chain import CTransaction, meter
from run import flip


def evaluate(part, data):
    items = [data[x.offset : x.offset + x.size] for x in part.step.inputs]
    return part.evaluate(items)[0]


class Kernels(unittest.TestCase):
    def test_sha3(self):
        rng = Random(128)
        t = Engine()
        data = bytearray()
        for n in (1, 32, 128, 135, 136, 137, 271, 272, 512):
            msg = rng.randbytes(n)
            data.extend(msg)
            t.check(t.sha3(t.read(n, "hash input")), hashlib.sha3_256(msg).digest())
        t.link()
        self.assertEqual(evaluate(Stage(t.current, []), bytes(data)), [])

    def test_binary_field(self):
        rng = Random(128)
        cases = [0, 1, 2, 1 << 127, (1 << 128) - 1] + [
            rng.getrandbits(128) for _ in range(12)
        ]
        t = Engine()
        data = bytearray()
        for x, y in zip(cases, cases[::-1], strict=True):
            data.extend(x.to_bytes(16, "little") + y.to_bytes(16, "little"))
            a = t.convert(t.read(16, "a"))
            b = t.convert(t.read(16, "b"))
            t.check(t.mul(a, b), lanes(poly_mul(x, y)))
            t.check(t.mul(a, a), lanes(poly_mul(x, x)))
        t.link()
        self.assertEqual(evaluate(Stage(t.current, []), bytes(data)), [])

    def test_native_lincheck_cases(self):
        p = json.loads((FIX / "lincheck.json").read_text())
        t = program(p)
        part = Stage(t.current, [])
        for case in json.loads((FIX / "cases.json").read_text()):
            with self.subTest(name=case["name"]):
                stream = bytes.fromhex(case["inputs"])
                if case["expect"] == "accept":
                    self.assertEqual(
                        evaluate(part, expand(p, stream)),
                        [b"".join(lanes(int(x, 16)) for x in case["outputs"])],
                    )
                else:
                    with self.assertRaises(ValueError):
                        evaluate(part, expand(p, stream))


class ClearLevel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = Verifier()
        cls.proof = (FIX / "clear.morpsp").read_bytes()
        cls.txs = cls.v.spends(cls.proof)
        cls.prevouts = [cls.v.prevout] + [tx.vout[0] for tx in cls.txs[:-1]]

    def test_transcript(self):
        p = self.v.profile
        data = expand(p, self.proof)
        messages = [data[i : i + 16] for i in range(0, p["messages"] * 16, 16)]
        expected = calls(
            p,
            messages,
            lambda *xs: b"".join(xs),
            lambda x: hashlib.sha3_256(x).digest(),
            lambda d, k: d[16 * k : 16 * k + 16],
        )
        t = Engine()
        _, draws = absorb(t, p)
        t.link()
        t.current.outputs = draws
        self.assertEqual(evaluate(Stage(t.current, []), data), expected)

    def test_native_outputs_and_totals(self):
        ref = json.loads((FIX / "reference.json").read_text())
        self.assertEqual(len(ref["outputs"]), 25)
        digest = hashlib.sha256(b"".join(lanes(x) for x in ref["outputs"])).digest()
        self.assertEqual(self.txs[-1].vout[1].scriptPubKey, b"\x6a\x20" + digest)
        self.assertEqual(
            hashlib.sha3_256(self.proof).hexdigest(),
            "00fed05a1bcb297fb2604476f04740a950b8614bbbc11ddf06df65608a248972",
        )
        for first, second in zip(self.txs[:-1], self.txs[1:], strict=True):
            self.assertEqual(second.vin[0].prevout.hash, first.txid_int)
            self.assertEqual(second.vin[0].prevout.n, 0)
        expected = json.loads((ROOT / "reports/cost-report.json").read_text())
        self.assertEqual(report(self.v, self.proof, self.txs), expected)

    def test_file_framing(self):
        for data in (self.proof[:-1], self.proof + b"\0", bytes(8) + self.proof[8:]):
            with self.assertRaises(ValueError):
                expand(self.v.profile, data)

    def rejected(self, i, tx):
        r = meter(tx, self.prevouts[i])
        self.assertFalse(r["ok"])
        self.assertFalse(r["immediate_success"])
        self.assertIn("VERIFY", r["error"])

    def test_proof_and_state(self):
        part = self.v.parts[0]
        for kind in ("message", "column", "sibling"):
            i = next(j for j, v in enumerate(part.step.inputs) if v.label == kind)
            with self.subTest(kind=kind):
                self.rejected(0, flip(self.txs[0], i))
        for i in range(1, len(self.txs)):
            self.rejected(i, flip(self.txs[i], 0))

    def test_payment_and_receipt(self):
        for i, tx in enumerate(self.txs):
            changed = CTransaction(tx)
            changed.vout[0].nValue -= 1
            self.rejected(i, changed)
        changed = CTransaction(self.txs[-1])
        changed.vout[1].scriptPubKey = b"\x6a\x20" + bytes(32)
        self.rejected(-1, changed)


if __name__ == "__main__":
    unittest.main()
