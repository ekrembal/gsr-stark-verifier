"""Interoperability and enforcement checks against Core and optional upstream Rust."""

import json
import os
import subprocess
import unittest
from dataclasses import replace
from random import Random

from demo import FIXTURES, Verifier
from format_v2 import HEAD, ROOT, P, Statement, expand, indices, lanes
from goldilocks import E, Tape, pack
from whir import constraints, evaluate_blocks, fold, program, transcript

# isort: split
from chain import CTransaction, CTxOut, meter
from run import flip, summary
from tape import Compiled


def stack(tx):
    return tx.wit.vtxinwit[0].scriptWitness.stack


def evaluate(t, raw, outputs):
    t.link()
    t.current.outputs = outputs
    return Compiled(t.current, []).evaluate([raw[v.offset : v.offset + v.size] for v in t.current.inputs])[0]


def native(statement, proof):
    request = {
        "schema": "stark-open-verify-req-v1",
        "statement": "general-program/G1",
        "publicValues": list(map(str, lanes(statement.encode()))),
        "proofHex": (statement.rom + proof).hex(),
    }
    out = subprocess.check_output(
        [os.environ["MINIVM_NATIVE"], "verify", "--stdio"], input=json.dumps(request).encode()
    )
    return json.loads(out)["accept"]


class Algebra(unittest.TestCase):
    def test_arithmetic(self):
        rng = Random(20)
        edge = [0, 1, 2**63, P - 2, P - 1]
        pairs = [((x,) * 3, (y,) * 3) for x in edge for y in edge]
        for _ in range(25):
            pairs.append(
                (tuple(rng.randrange(P) for _ in range(3)), tuple(rng.randrange(P) for _ in range(3)))
            )
        t, raw, outputs, expected = Tape(), bytearray(), [], []
        for a, b in pairs:
            raw.extend(b"".join(v.to_bytes(8, "little") for v in a + b))
            x, y = [E.decode(t, t.read(24, "ef")) for _ in range(2)]
            product = [0] * 3
            for i, u in enumerate(a):
                for j, v in enumerate(b):
                    product[(i + j) % 3] += u * v * (7 if i + j >= 3 else 1)
            outputs.extend(v.v for v in (x + y, x - y, x * y, x.madd(y, y)))
            expected.extend(
                [
                    pack(*(i + j for i, j in zip(a, b))),
                    pack(*(i - j for i, j in zip(a, b))),
                    pack(*product),
                    pack(*(i + j for i, j in zip(product, b))),
                ]
            )
        self.assertEqual(evaluate(t, bytes(raw), outputs), expected)

    def test_block_evaluation(self):
        # Compare the optimized 8-term accumulators with scalar Horner,
        # including a large coefficient and high powers in every lane.
        rng = Random(17)
        coeffs = [(P - 1, rng.randrange(P), i) for i in range(128)]
        t = Tape()
        raw = b"".join(pack(*c) for c in coeffs)
        blocks = [t.read(8 * 51, "block") for _ in range(16)]
        outputs, expected = [], []
        for z in (0, 1, P - 1, rng.randrange(P)):
            raw += z.to_bytes(8, "little")
            outputs.append(evaluate_blocks(t, blocks, t.read(8, "z")).v)
            result = [0, 0, 0]
            for c in reversed(coeffs):
                result = [(acc * z + v) % P for acc, v in zip(result, c)]
            expected.append(pack(*result))
        self.assertEqual(evaluate(t, raw, outputs), expected)

    def test_challenge_indices(self):
        for name in ("rollup", "fib"):
            t = Tape()
            statement = Statement.load(FIXTURES / f"{name}.json")
            header = (FIXTURES / f"{name}.bin").read_bytes()[:HEAD]
            _, _, queries = transcript(t, statement)
            padded = [t.emit(3, [q], [bytes(3), "OR"]) for q in queries]
            got = [int.from_bytes(v, "little") for v in evaluate(t, header, padded)]
            self.assertEqual(got, indices(statement, header))

    def test_closing_equations_with_original_challenges(self):
        # Preserve the actual proof and transcript, then perturb only arithmetic
        # inputs. This exercises terminal identities independently of grinding.
        s = Statement.load(FIXTURES / "rollup.json")
        proof = (FIXTURES / "rollup.bin").read_bytes()
        for key in ("outer", "h_sh", "poly"):
            with self.subTest(key=key):
                t = Tape()
                m, d, _ = transcript(t, s)
                m[key][0] += 1
                constraints(m, d, s)
                with self.assertRaisesRegex(ValueError, "EQUALVERIFY"):
                    evaluate(t, proof, [])

    def test_fold_without_merkle(self):
        s = Statement.load(FIXTURES / "rollup.json")
        data = expand(s, (FIXTURES / "rollup.bin").read_bytes())
        t = Tape()
        _, d, queries = transcript(t, s)
        alphas = [d[f"fold{i}"][0] for i in range(6)]
        value = fold(t, t.read(528, "leaf"), queries[0], alphas)
        t.link()
        t.current.outputs = [value.v]
        c = Compiled(t.current, [])
        w = [data[v.offset : v.offset + v.size] for v in t.current.inputs]
        good, _ = c.evaluate(w)
        w[-1] = bytes([w[-1][0] ^ 1]) + w[-1][1:]
        self.assertNotEqual(good, c.evaluate(w)[0])
        w[-1] = P.to_bytes(8, "little") + w[-1][8:]
        with self.assertRaisesRegex(ValueError, "VERIFY"):
            c.evaluate(w)


class Proofs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = {}
        for name in ("rollup", "fib"):
            verifier = Verifier(Statement.load(FIXTURES / f"{name}.json"))
            proof = (FIXTURES / f"{name}.bin").read_bytes()
            (tx,) = verifier.spends(proof)
            cls.cases[name] = verifier, proof, tx

    def reject(self, verifier, tx):
        result = meter(tx, verifier.prevout)
        self.assertFalse(result["ok"])
        self.assertFalse(result["immediate_success"])
        self.assertIn("VERIFY", result["error"])

    def test_reports(self):
        for name, (v, proof, tx) in self.cases.items():
            report = json.loads((ROOT / "reports" / f"{name}.json").read_text())
            self.assertEqual(report["proof_bytes"], len(proof))
            for key, value in summary(tx, v.prevout).items():
                self.assertEqual(report[key], value, key)

    def test_two_proofs_same_lock(self):
        v, proof, tx = self.cases["fib"]
        other = (FIXTURES / "fib-alt.bin").read_bytes()
        self.assertNotEqual(proof, other)
        (second,) = v.spends(other)
        self.assertEqual(stack(tx)[-2:], stack(second)[-2:])
        summary(second, v.prevout)

    def test_each_witness_item(self):
        v, _, tx = self.cases["rollup"]
        self.assertEqual(len(v.inputs), 74)
        for i, field in enumerate(v.inputs):
            with self.subTest(field=field.label):
                self.reject(v, flip(tx, i))
        bad = CTransaction(tx)
        i = next(i for i, x in enumerate(v.inputs) if x.label == "leaf0")
        leaf = stack(bad)[i]
        stack(bad)[i] = leaf[:-1] + bytes([leaf[-1] ^ 1])
        self.reject(v, bad)

    def test_framing_and_canonicality(self):
        v, proof, tx = self.cases["rollup"]
        for invalid in (proof[:-1], proof + b"\0", proof[:-1] + bytes([proof[-1] ^ 1])):
            with self.assertRaises(ValueError):
                v.spends(invalid)
        for case in ("extra", "missing", "resplit", "noncanonical"):
            bad = CTransaction(tx)
            w = stack(bad)
            if case == "extra":
                w.insert(0, b"")
            elif case == "missing":
                del w[0]
            elif case == "resplit":
                w[0], w[1] = w[0][:-1], w[0][-1:] + w[1]
            else:
                w[1] = P.to_bytes(8, "little") + w[1][8:]
            self.reject(v, bad)

    def test_public_inputs(self):
        v, _, tx = self.cases["rollup"]
        s = v.statement
        with self.assertRaises(ValueError):
            replace(s, rom=b"\x0f" + s.rom[1:])
        with self.assertRaises(ValueError):
            replace(s, ctx=(1 << 56, 0, 0, 0))
        for field in ("state_in", "state_out", "ctx", "rom"):
            other = replace(s, **{field: getattr(self.cases["fib"][0].statement, field)})
            if field == "ctx":
                other = replace(s, ctx=(0,) * 4)
            t = program(other)
            with self.assertRaisesRegex(ValueError, "VERIFY"):
                Compiled(t.current, []).evaluate(stack(tx)[:-2])

    def test_payout(self):
        v, _, tx = self.cases["rollup"]
        for case in ("amount", "destination", "extra"):
            bad = CTransaction(tx)
            if case == "amount":
                bad.vout[0].nValue -= 1
            elif case == "destination":
                bad.vout[0].scriptPubKey = v.funding.scriptPubKey
            else:
                bad.vout.append(CTxOut(1, v.funding.scriptPubKey))
            self.reject(v, bad)

    @unittest.skipUnless(os.environ.get("MINIVM_NATIVE"), "run native/check.sh for the Rust comparison")
    def test_upstream_rust(self):
        for name, (v, proof, tx) in self.cases.items():
            with self.subTest(name=name):
                self.assertTrue(native(v.statement, proof))
                # Same changes in the native bytes and the exact Script input.
                for i, item in enumerate(v.inputs):
                    if item.offset >= HEAD:
                        continue
                    raw = bytearray(proof)
                    raw[item.offset] ^= 1
                    self.assertFalse(native(v.statement, bytes(raw)), item.label)
                    self.reject(v, flip(tx, i))
                self.assertFalse(native(v.statement, proof[:-1]))
                self.assertFalse(native(v.statement, proof + b"\0"))
                self.assertFalse(native(v.statement, proof[:-1] + bytes([proof[-1] ^ 1])))
                self.assertFalse(native(replace(v.statement, ctx=(0,) * 4), proof))
        self.assertTrue(native(self.cases["fib"][0].statement, (FIXTURES / "fib-alt.bin").read_bytes()))


if __name__ == "__main__":
    unittest.main(verbosity=2)
