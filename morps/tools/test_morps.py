"""Execute MORPS fixtures with the pinned GSR interpreter and compare public results."""

import hashlib
import json
import unittest
from random import Random

from demo import Verifier, report
from dual import checked_points, conjugated_rows
from engine import FIX, ROOT, Engine, Stage, lanes
from level import absorb, calls, expand, low_corner, program

# isort: split
from binary_field import poly_mul
from chain import CTransaction, meter
from run import flip


def evaluate(part, data):
    items = [data[x.offset : x.offset + x.size] for x in part.step.inputs]
    return part.evaluate(items)[0]


class Kernels(unittest.TestCase):
    def test_sha256(self):
        rng = Random(128)
        t = Engine()
        data = bytearray()
        for n in (1, 32, 55, 56, 63, 64, 65, 128, 135, 136, 137, 271, 272, 512):
            msg = rng.randbytes(n)
            data.extend(msg)
            t.check(t.sha256(t.read(n, "hash input")), hashlib.sha256(msg).digest())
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

    def test_dual_map(self):
        # Independently multiply each dense row by the 128-entry basis,
        # then apply the exact power specified by the unoptimized tape.
        rng = Random(256)
        coords = [rng.getrandbits(128) for _ in range(7)]
        weights = [1]
        for c in coords:
            hi = [poly_mul(a, c) for a in weights]
            weights = [a ^ b for a, b in zip(weights, hi, strict=True)] + hi
        dual = json.loads((FIX / "clear.json").read_text())["dual"]
        expected = [None] * 128
        row = dual
        for index in range(128):
            j = -index % 128
            v = 0
            for a, b in zip(row, weights, strict=True):
                v ^= poly_mul(a, b)
            for _ in range(j):
                v = poly_mul(v, v)
            expected[j] = lanes(v)
            row = [poly_mul(x, x) for x in row]
        t = Engine()
        point = [t.convert(t.read(16, "point")) for _ in coords]
        outputs = conjugated_rows(t, dual, point, low_corner)
        t.link()
        t.current.outputs = outputs
        data = b"".join(c.to_bytes(16, "little") for c in coords)
        self.assertEqual(evaluate(Stage(t.current, []), data), expected)

    def test_dual_specialization_conditions(self):
        p = json.loads((FIX / "clear.json").read_text())
        args = p["calls"][7][2]
        args[0], args[1] = args[1], args[0]
        with self.assertRaisesRegex(ValueError, "equality basis"):
            checked_points(p)
        args[0], args[1] = args[1], args[0]
        i = p["nodes"].index(["leaf", 7, 9])
        p["outputs"].append(i)
        with self.assertRaisesRegex(ValueError, "unexpected use"):
            checked_points(p)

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
        (cls.tx,) = cls.txs

    def test_transcript(self):
        p = self.v.profile
        data = expand(p, self.proof)
        messages = [data[i : i + 16] for i in range(0, p["messages"] * 16, 16)]
        expected = calls(
            p,
            messages,
            lambda *xs: b"".join(xs),
            lambda x: hashlib.sha256(x).digest(),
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
        self.assertEqual(self.tx.vout[1].scriptPubKey, b"\x6a\x20" + digest)
        self.assertEqual(
            hashlib.sha256(self.proof).hexdigest(),
            "b4019a4175bdb88a519e5e08cb57858a2da619d0ca44efb0410f0fd1b79ffa60",
        )
        self.assertEqual(self.tx.wit.vtxinwit[0].scriptWitness.stack[-2], self.v.script)
        expected = json.loads((ROOT / "reports/cost-report.json").read_text())
        self.assertEqual(report(self.v, self.proof, self.txs), expected)

    def test_outgoing_claims(self):
        # The native decider reconstructs the claims from 10 coordinates,
        # the common fold point, and three terminal values. Each terminal
        # must be the actual matrix evaluation at the corresponding point.
        p = self.v.profile
        self.assertEqual(len(p["outputs"]), 25)
        for i, node in enumerate(p["outputs"][22:]):
            self.assertEqual(p["nodes"][node], ["leaf", i, 0])
            kind, params, args, count, matrix = p["calls"][i]
            self.assertEqual(
                (kind, params[:2], count, matrix), ("level.matrix_mle", [2, 10], 1, i)
            )
            self.assertEqual(args, [["node", x] for x in p["outputs"][10:22]])

    def test_file_framing(self):
        for data in (self.proof[:-1], self.proof + b"\0", bytes(8) + self.proof[8:]):
            with self.assertRaises(ValueError):
                expand(self.v.profile, data)

    def rejected(self, tx):
        r = meter(tx, self.v.prevout)
        self.assertFalse(r["ok"])
        self.assertFalse(r["immediate_success"])
        self.assertIn("VERIFY", r["error"])

    def test_proof_and_hints(self):
        for kind in ("message", "column", "sibling", "conjugate"):
            i = next(
                j for j, v in enumerate(self.v.part.step.inputs) if v.label == kind
            )
            with self.subTest(kind=kind):
                self.rejected(flip(self.tx, i))
        # Length checks precede the arithmetic on individual field elements.
        changed = CTransaction(self.tx)
        changed.wit.vtxinwit[0].scriptWitness.stack[-3] += b"\x00"
        self.rejected(changed)

    def test_payment_and_receipt(self):
        changed = CTransaction(self.tx)
        changed.vout[0].nValue -= 1
        self.rejected(changed)
        changed = CTransaction(self.tx)
        changed.vout[1].scriptPubKey = b"\x6a\x20" + bytes(32)
        self.rejected(changed)


if __name__ == "__main__":
    unittest.main()
