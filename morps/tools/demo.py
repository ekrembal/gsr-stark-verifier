#!/usr/bin/env python3
"""Verify a clear MORPSP01 proof across linked, metered GSR transactions."""

import argparse
import hashlib
import io
import json
import subprocess
from pathlib import Path

from engine import BUILD, FIX, Stage
from level import expand, program

# isort: split
from chain import (
    AMOUNT,
    DEST,
    FEE,
    LEAF,
    NUMS,
    OUTPUTS,
    CScript,
    CTransaction,
    CTxOut,
    authenticate_state,
    lock_successor,
    optimize,
    spend,
    taproot_construct,
)
from gsr import Script, assemble, compact, op_success_offsets
from paths import BITCOIN_SOURCE
from run import regtest, summary

# Static funding targets in weight units. No proof or evaluation is used
# during compilation. Push and drop the extra bytes inside each leaf.
WEIGHT = (290000, 260000, 245000)


def receipt_output(digest):
    return CTxOut(0, CScript(b"\x6a\x20" + digest))


class Verifier:
    def __init__(self, destination=DEST):
        self.profile = json.loads((FIX / "clear.json").read_text())
        self.tape = program(self.profile)
        incoming = []
        self.parts = []
        for step in self.tape.steps:
            self.parts.append(Stage(step, incoming))
            incoming = step.outputs
        self.payment = CTxOut(AMOUNT - len(self.parts) * FEE, CScript(destination))
        self.padding = []
        self.leaves = []
        next_hash = None
        for i in reversed(range(len(self.parts))):
            part = self.parts[i]
            auth = authenticate_state() if i else Script()
            script = part.prefix(auth)
            if next_hash is not None:
                script.extend(lock_successor(next_hash, amount=AMOUNT - (i + 1) * FEE))
            else:
                # Bind the 25 public outputs to the payment's receipt.
                prefix = (
                    self.payment.serialize()
                    + receipt_output(bytes(32)).serialize()[:-32]
                )
                script.extend(
                    assemble(
                        [
                            "SHA256",
                            prefix,
                            "SWAP",
                            "CAT",
                            OUTPUTS,
                            "TX",
                            "EQUALVERIFY",
                            1,
                        ]
                    )
                )
            raw = bytes(script.code)
            if i:
                raw = optimize(raw)
            items = part.incoming + part.step.inputs
            # Non-witness base (one P2TR input and payment), marker+flag,
            # stack count, witness, control block and the script prefix.
            base = (
                94 * 4
                + 2
                + len(compact(len(items) + 2))
                + sum(len(compact(v.size)) + v.size for v in items)
            )
            base += len(raw) + len(compact(len(raw))) + (66 if i else 34)
            if not self.leaves:
                base += 4 * len(receipt_output(bytes(32)).serialize())
            n = max(0, WEIGHT[i] - base)
            if n:
                # The serialized script is already over 65535 bytes.
                assert len(raw) > 65535
                padding = bytes(Script().data(bytes(n)).op("DROP").code)
                raw += padding
                n = len(padding)
            self.padding.insert(0, n)
            if op_success_offsets(raw):
                raise ValueError("OP_SUCCESS in MORPS verifier")
            leaf = ("verify", raw, LEAF)
            self.leaves.insert(0, leaf)
            tree = taproot_construct(NUMS, [leaf])
            next_hash = tree.leaves["verify"].leaf_hash
        self.funding = tree
        self.prevout = CTxOut(AMOUNT, tree.scriptPubKey)

    def spends(self, proof, txid=0, index=0):
        data = expand(self.profile, proof)
        if len(data) != self.tape.length:
            raise ValueError("wrong proof length")
        current = self.funding
        txs = []
        state = []
        for i, part in enumerate(self.parts):
            items = state + [
                data[v.offset : v.offset + v.size] for v in part.step.inputs
            ]
            state, _ = part.evaluate(items)
            digest = hashlib.sha256(b"".join(state)).digest()
            if i + 1 < len(self.parts):
                successor = taproot_construct(
                    NUMS, [self.leaves[i + 1], (None, b"\x6a\x20" + digest, 0xC0)]
                )
                out = CTxOut(AMOUNT - (i + 1) * FEE, successor.scriptPubKey)
                tx = spend(current, items, out, txid, index)
                current = successor
            else:
                tx = spend(current, items, self.payment, txid, index)
                tx.vout.append(receipt_output(digest))
            txs.append(tx)
            txid, index = tx.txid_int, 0
        return txs


def report(v, proof, txs):
    stages = []
    prev = v.prevout
    for tx, part, pad in zip(txs, v.parts, v.padding, strict=True):
        row = summary(tx, prev)
        row.update(
            name=part.step.name,
            funding_bytes=pad,
            unpadded_script_bytes=row["script_bytes"] - pad,
            unpadded_weight=row["transaction_weight"] - pad,
        )
        stages.append(row)
        prev = tx.vout[0]
    keys = [
        "transaction_weight",
        "varops",
        "script_bytes",
        "unrolled_bytes",
        "funding_bytes",
        "unpadded_script_bytes",
        "unpadded_weight",
    ]
    return {
        "node_commit": subprocess.check_output(
            ["git", "-C", BITCOIN_SOURCE, "rev-parse", "HEAD"], text=True
        ).strip(),
        "morps_commit": "24c2a228ae79e6d1f4c6eea8fb42041ca237f69b",
        "proof_bytes": len(proof),
        "proof_sha3_256": hashlib.sha3_256(proof).hexdigest(),
        "artifact": v.profile["key"],
        "funding_script_pubkey": v.funding.scriptPubKey.hex(),
        "output_commitment": txs[-1].vout[1].scriptPubKey[2:].hex(),
        "permutations": v.tape.permutations,
        "field_products": v.tape.products,
        "totals": {k: sum(row[k] for row in stages) for k in keys},
        "stages": stages,
    }


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--regtest", action="store_true")
    cli.add_argument("--proof", type=Path, default=FIX / "clear.morpsp")
    args = cli.parse_args()
    BUILD.mkdir(exist_ok=True)
    v = Verifier()
    proof = args.proof.read_bytes()
    if args.regtest:
        result = regtest(v, proof, build=BUILD, port=19567)
        (BUILD / "regtest.json").write_text(json.dumps(result, indent=2) + "\n")
        txs = []
        for i, item in enumerate(result["spends"]):
            tx = CTransaction()
            tx.deserialize(
                io.BytesIO(bytes.fromhex((BUILD / f"regtest-{i + 1}.hex").read_text()))
            )
            policy = item["policy"]
            if (
                tx.wtxid_hex != policy["wtxid"]
                or tx.txid_hex != policy["txid"]
                or tx.get_weight() != item["weight"]
                or tx.get_vsize() != policy["vsize_bip141"]
            ):
                raise ValueError("Serialized transaction differs from its receipt")
            txs.append(tx)
    else:
        txs = v.spends(proof)
    data = report(v, proof, txs)
    (BUILD / "cost-report.json").write_text(json.dumps(data, indent=2) + "\n")
    print(json.dumps(data, indent=2))


if __name__ == "__main__":
    main()
