#!/usr/bin/env python3
"""Verify a clear MORPSP01 proof in one metered GSR transaction."""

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
    bundle,
    optimize,
    spend,
    taproot_construct,
)
from gsr import Script, assemble, op_success_offsets
from paths import BITCOIN_SOURCE
from run import regtest, summary


def receipt_output(digest):
    return CTxOut(0, CScript(b"\x6a\x20" + digest))


class Verifier:
    def __init__(self, destination=DEST):
        self.profile = json.loads((FIX / "clear.json").read_text())
        self.tape = program(self.profile)
        self.part = Stage(self.tape.current, [])
        self.payment = CTxOut(AMOUNT - FEE, CScript(destination))
        # The verifier computes the receipt over all 25 public outputs.
        prefix = self.payment.serialize() + receipt_output(bytes(32)).serialize()[:-32]
        script = self.part.prefix(Script())
        script.extend(
            assemble(["SHA256", prefix, "SWAP", "CAT", OUTPUTS, "TX", "EQUALVERIFY", 1])
        )
        self.script = optimize(bytes(script.code))
        if op_success_offsets(self.script):
            raise ValueError("OP_SUCCESS in MORPS verifier")
        self.funding = taproot_construct(NUMS, [("verify", self.script, LEAF)])
        self.prevout = CTxOut(AMOUNT, self.funding.scriptPubKey)

    def spends(self, proof, txid=0, index=0):
        data = expand(self.profile, proof)
        if len(data) != self.tape.length:
            raise ValueError("wrong proof length")
        items = [data[v.offset : v.offset + v.size] for v in self.part.step.inputs]
        state, _ = self.part.evaluate(items)
        digest = hashlib.sha256(b"".join(state)).digest()
        tx = spend(self.funding, items, self.payment, txid, index)
        tx.vout.append(receipt_output(digest))
        return [tx]


def report(v, proof, txs):
    (tx,) = txs
    return {
        **summary(tx, v.prevout),
        "node_commit": subprocess.check_output(
            ["git", "-C", BITCOIN_SOURCE, "rev-parse", "HEAD"], text=True
        ).strip(),
        "morps_base_commit": "24c2a228ae79e6d1f4c6eea8fb42041ca237f69b",
        "proof_bytes": len(proof),
        "proof_sha256": hashlib.sha256(proof).hexdigest(),
        "artifact": v.profile["key"],
        "funding_script_pubkey": v.funding.scriptPubKey.hex(),
        "output_commitment": tx.vout[1].scriptPubKey[2:].hex(),
        "proof_hashes": v.tape.hashes,
        "field_products": v.tape.products,
        "hint_bytes": sum(v.size for v in v.part.step.inputs if v.label == "conjugate"),
        "vsize_bip141": tx.get_vsize(),
        "padding_bytes": 0,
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
    (BUILD / "verifier.bin").write_bytes(v.script)
    (BUILD / "bundle.json").write_text(json.dumps(bundle(txs[0])) + "\n")
    print(json.dumps(data, indent=2))


if __name__ == "__main__":
    main()
