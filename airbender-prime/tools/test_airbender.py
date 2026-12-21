"""Compare the real Tapleaf interpreter with the Airbender reference result."""

import hashlib
import json
import unittest

from demo import Verifier, costs
from machine import CIRCUIT, FIX, LAYOUT, ROOT, P

# isort: split
from chain import CTransaction, CTxOut, meter
from run import flip


def stack(tx):
    return tx.wit.vtxinwit[0].scriptWitness.stack


class Verification(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.expected = (FIX / "statement.bin").read_bytes()
        cls.v = Verifier(cls.expected)
        cls.proof = (FIX / "proof.bin").read_bytes()
        (cls.tx,) = cls.v.spends(cls.proof)
        cls.start = {}
        i = 0
        for name, n, _, _ in cls.v.tape.inputs:
            cls.start[name] = i
            i += n

    def rejected(self, tx, verifier=None):
        result = meter(tx, (verifier or self.v).prevout)
        self.assertFalse(result["ok"])
        self.assertFalse(result["immediate_success"])
        self.assertIn("VERIFY", result["error"])

    def test_real_proof(self):
        manifest = json.loads((FIX / "manifest.json").read_text())
        self.assertEqual(
            hashlib.sha256(self.proof).hexdigest(), manifest["proofSHA256"]
        )
        self.assertEqual(self.expected.hex(), manifest["verifiedMark"])
        self.assertEqual(self.expected[:32], (144).to_bytes(32, "little"))
        report = json.loads((ROOT / "reports/cost-report.json").read_text())
        current = costs(self.tx, self.v.prevout)
        self.assertEqual(current, {k: report[k] for k in current})
        self.assertEqual(current["sha256_calls"], 3838)
        self.assertEqual(current["sha256_input_bytes"], 283628)

    def test_every_byte_accounted_for(self):
        cursor = 0
        fields = LAYOUT["fields"]
        self.assertEqual(self.start.keys(), fields.keys())
        for rec in sorted(fields.values(), key=lambda r: r["offset"]):
            self.assertEqual(rec["offset"], cursor)
            cursor += rec["length"]
        self.assertEqual(cursor, len(self.proof))

    def test_setup_commitment(self):
        frontier = bytes.fromhex(CIRCUIT["frontier"])
        nodes = [frontier[i : i + 25] + bytes(7) for i in range(0, len(frontier), 25)]
        self.assertEqual(len(nodes), 512)
        while len(nodes) > 8:
            nodes = [
                hashlib.sha256(a + b).digest()[:25] + bytes(7)
                for a, b in zip(nodes[::2], nodes[1::2], strict=True)
            ]
        cap = b"".join(n[j : j + 4][::-1] for n in nodes for j in range(0, 32, 4))
        self.assertEqual(cap.hex(), CIRCUIT["setup_cap"])

    def test_reference_rejections(self):
        # Same packed proof mutations as the separately executed Solidity verifier.
        for offset in (10131, 131911):
            with self.subTest(offset=offset):
                changed = bytearray(self.proof)
                changed[offset] ^= 1
                (tx,) = self.v.spends(bytes(changed))
                self.assertEqual(stack(tx)[-2], self.v.script)
                self.rejected(tx)

    def test_statement(self):
        # The caller supplies both expected words before the witness is read.
        for offset in (0, 32):
            changed = bytearray(self.expected)
            changed[offset] ^= 1
            v = Verifier(bytes(changed))
            self.assertNotEqual(v.funding.scriptPubKey, self.v.funding.scriptPubKey)
            (tx,) = v.spends(self.proof)
            self.rejected(tx, v)
        with self.assertRaises(ValueError):
            Verifier(self.expected[:32])

    def test_proof_sections(self):
        for name in (
            "gkr_memory_cap",
            "gkr_external_pow_nonce",
            "gkr_output_evals",
            "gkr_dr_23_rounds",
            "gkr_dr_5_lines",
            "gkr_layer_4_evals",
            "gkr_layer_0_evals",
            "gkr_batching_pow_nonce",
            "whir_0_sumcheck",
            "whir_0_cap",
            "whir_0_query_0_memory_leaf",
            "whir_0_query_0_memory_path",
            "whir_0_query_0_setup_leaf",
            "whir_0_query_0_setup_path",
            "whir_1_ood",
            "whir_1_ood_nonce",
            "whir_2_folding_nonces",
            "whir_2_query_0_leaf",
            "whir_3_pow_nonce",
            "whir_3_query_5_path",
            "whir_4_monomials",
            "whir_4_query_7_leaf",
            "whir_4_query_7_path",
        ):
            with self.subTest(name=name):
                self.rejected(flip(self.tx, self.start[name]))

    def test_shape_and_range_in_script(self):
        for name, index, value in (
            ("gkr_registers", 28, (2).to_bytes(4, "little")),
            ("gkr_registers", 29, (16).to_bytes(4, "little")),
            ("gkr_registers", 26, (17).to_bytes(4, "little")),
            ("gkr_timestamps", 0, (1 << 19).to_bytes(4, "little")),
            ("gkr_output_evals", 0, P.to_bytes(16, "big")),
            ("whir_1_ood", 0, P.to_bytes(16, "big")),
            ("whir_0_cap", 0, bytes(201)),
            ("whir_4_query_7_path", 0, bytes(24)),
        ):
            with self.subTest(name=name, index=index):
                tx = CTransaction(self.tx)
                stack(tx)[self.start[name] + index] = value
                self.rejected(tx)
        tx = CTransaction(self.tx)
        stack(tx).insert(0, b"")
        self.rejected(tx)
        del stack(tx)[:2]
        self.rejected(tx)

    def test_host_encoding(self):
        padded = bytearray(self.proof)
        rec = LAYOUT["fields"]["gkr_timestamps"]
        padded[rec["offset"] + rec["length"] - 1] |= 1
        for bad in (self.proof[:-1], self.proof + b"\0", padded):
            with self.assertRaises(ValueError):
                self.v.spends(bad)

    def test_payment(self):
        tx = CTransaction(self.tx)
        tx.vout[0].nValue -= 1
        self.rejected(tx)
        tx = CTransaction(self.tx)
        tx.vout.append(CTxOut(0, b"\x6a"))
        self.rejected(tx)


if __name__ == "__main__":
    unittest.main()
