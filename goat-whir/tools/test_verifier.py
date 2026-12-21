"""Protocol and covenant checks using the pinned GSR interpreter, including native differential data."""

import json
import unittest
from random import Random

from binary_field import Field, image, lanes, poly_mul
from chain import AMOUNT, FEE, ROOT, CTransaction, CTxOut, Verifier, meter, spend
from run import flip, summary
from tape import Compiled
from verifier import authenticate, transcript, whir

FIXTURES = ROOT / "fixtures"


def stack(tx):
    return tx.wit.vtxinwit[0].scriptWitness.stack


def as_poly(raw):
    return lanes(image(int.from_bytes(raw, "little")))


def evaluate(t, outputs, data):
    t.link()
    t.current.outputs = outputs
    values = [data[v.offset : v.offset + v.size] for v in t.current.inputs]
    return Compiled(t.current, []).evaluate(values)[0]


class Kernels(unittest.TestCase):
    def test_binary_field(self):
        rng = Random(717)
        boundary = [0, 1, 2, 1 << 127, (1 << 128) - 1]
        pairs = [(a, b) for a in boundary for b in boundary]
        pairs += [(rng.getrandbits(128), rng.getrandbits(128)) for _ in range(32)]
        t, data, outputs, expected = Field(), bytearray(), [], []
        for x, y in pairs:
            data.extend(x.to_bytes(16, "little") + y.to_bytes(16, "little"))
            a, b = [t.convert(t.read(16, "tower")) for _ in range(2)]
            outputs += [a, b, t.add(a, b), t.mul(a, b)]
            expected += [
                lanes(image(x)),
                lanes(image(y)),
                lanes(image(x ^ y)),
                lanes(poly_mul(image(x), image(y))),
            ]
        # Worst-case convolution lane contains 128 products.
        a = t.read(128, "lanes")
        data.extend(bytes([1]) * 128)
        outputs.append(t.mul(a, a))
        expected.append(lanes(poly_mul((1 << 128) - 1, (1 << 128) - 1)))
        self.assertEqual(evaluate(t, outputs, data), expected)

    def test_plonky3_transcript_and_goat_closing(self):
        native = json.loads((FIXTURES / "native.json").read_text())
        t, draws = Field(), []
        tr = transcript(t, draws)
        closing = whir(t, tr, authenticate(t, tr))
        values = evaluate(t, draws + tr.indices + list(closing), (FIXTURES / "proof.bin").read_bytes())
        self.assertEqual(b"".join(values[: len(draws)]).hex(), native["samples"])
        self.assertEqual([int.from_bytes(v, "little") for v in values[len(draws) : -3]], native["queries"])
        self.assertEqual(
            values[-3:], [as_poly(bytes.fromhex(native[k])) for k in ("claimed", "weights", "final_value")]
        )


class Verification(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = Verifier()
        cls.proof = (FIXTURES / "proof.bin").read_bytes()
        cls.first, cls.second = cls.v.spends(cls.proof)
        cls.funding = CTxOut(AMOUNT, cls.v.funding.scriptPubKey)

    def rejected(self, tx, prevout):
        result = meter(tx, prevout)
        self.assertFalse(result["ok"])
        self.assertFalse(result["immediate_success"])
        self.assertIn("VERIFY", result["error"])
        return result["pc"]

    def test_two_proofs_one_funding_script(self):
        other = self.v.spends((FIXTURES / "zero.bin").read_bytes())
        self.assertEqual(stack(self.first)[-2], stack(other[0])[-2])
        self.assertEqual(stack(self.second)[-2], stack(other[1])[-2])
        self.assertNotEqual(self.first.vout[0].scriptPubKey, other[0].vout[0].scriptPubKey)
        for first, second in ((self.first, self.second), other):
            self.assertEqual(first.txid_int, second.vin[0].prevout.hash)
            summary(first, self.funding)
            summary(second, first.vout[0])
        changed = CTransaction(self.second)
        stack(changed)[:-2] = stack(other[1])[:-2]
        self.rejected(changed, self.first.vout[0])

    def test_every_proof_section(self):
        labels = {}
        for i, v in enumerate(self.v.first.step.inputs):
            labels.setdefault(v.label, i)
        self.assertEqual(
            set(labels),
            {
                "cap",
                "claimed_sum",
                "zerocheck",
                "columns",
                "tensor",
                "ring_switch",
                "final_eval",
                "ood",
                "initial_sumcheck",
                "fold_pow",
                "final_poly",
                "final_pow",
                "final_sumcheck",
                "row",
                "path",
            },
        )
        for label, i in labels.items():
            with self.subTest(label=label):
                self.rejected(flip(self.first, i), self.funding)

    def test_exact_encoding(self):
        for proof in (self.proof[:-1], self.proof + b"\x00"):
            with self.assertRaises(ValueError):
                self.v.spends(proof)
        for tx, prev in ((self.first, self.funding), (self.second, self.first.vout[0])):
            for malformation in ("extra", "missing", "reframed"):
                changed = CTransaction(tx)
                items = stack(changed)
                if malformation == "extra":
                    items.insert(0, b"")
                elif malformation == "missing":
                    del items[0]
                else:  # same concatenation, different item boundaries
                    items[1] = items[0][-1:] + items[1]
                    items[0] = items[0][:-1]
                self.rejected(changed, prev)

    def test_output_binding(self):
        for tx, prev in ((self.first, self.funding), (self.second, self.first.vout[0])):
            for change in ("amount", "key", "extra"):
                changed = CTransaction(tx)
                if change == "amount":
                    changed.vout[0].nValue -= 1
                elif change == "key":
                    changed.vout[0].scriptPubKey = self.funding.scriptPubKey
                else:
                    changed.vout.append(CTxOut(1, self.funding.scriptPubKey))
                self.rejected(changed, prev)

    def test_arithmetic_after_state_check(self):
        # Rebuild the sibling for each changed state, in isolation, so the
        # negative cases reach the arithmetic rather than just the state hash.
        positions = set()
        for name in ("zerocheck", "columns", "tensor", "ring_switch", "final_eval"):
            with self.subTest(name=name):
                i = next(i for i, v in enumerate(self.v.second.incoming) if v.label == name)
                state = stack(flip(self.second, i))[:-2]
                taproot = self.v.continuation(state)
                tx = spend(taproot, state, self.v.payment, 0, 0)
                positions.add(self.rejected(tx, CTxOut(AMOUNT - FEE, taproot.scriptPubKey)))
        self.assertGreaterEqual(len(positions), 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
