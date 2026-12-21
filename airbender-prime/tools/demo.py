#!/usr/bin/env python3
"""Compile a lock before reading any proof. Meter a complete Tapleaf spend."""

import argparse
import hashlib
import io
import json
import subprocess
from pathlib import Path

from gkr import verify_gkr
from machine import BUILD, FIX, Program, code
from pack import pack
from whir import verify_whir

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
    meter,
    spend,
    taproot_construct,
)
from paths import BITCOIN_SOURCE
from run import regtest, summary


class Verifier:
    def __init__(self, statement, destination=DEST):
        self.tape = Program()
        verify_whir(self.tape, *verify_gkr(self.tape, statement))
        self.payment = CTxOut(AMOUNT - FEE, CScript(destination))
        raw = self.tape.compile() + code(
            OUTPUTS, "TX", self.payment.serialize(), "EQUALVERIFY", 1
        )
        self.script = pack(raw)
        self.funding = taproot_construct(NUMS, [("verify", self.script, LEAF)])
        self.prevout = CTxOut(AMOUNT, self.funding.scriptPubKey)

    def spends(self, proof, txid=0, index=0):
        witness = self.tape.witness(proof)
        return [spend(self.funding, witness, self.payment, txid, index)]


def funded_spend(verifier, proof):
    receipt = regtest(verifier, proof, build=BUILD, port=19566)
    raw = bytes.fromhex((BUILD / "regtest-1.hex").read_text())
    tx = CTransaction()
    tx.deserialize(io.BytesIO(raw))
    (entry,) = receipt["spends"]
    if (
        tx.serialize() != raw
        or tx.txid_hex != entry["policy"]["txid"]
        or tx.wtxid_hex != entry["policy"]["wtxid"]
        or tx.get_weight() != entry["weight"]
        or tx.get_vsize() != entry["policy"]["vsize_bip141"]
    ):
        raise ValueError("Regtest receipt and serialized transaction differ")
    (BUILD / "regtest.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print("Mined", tx.txid_hex, "in", entry["mined_in"])
    return tx


def costs(tx, prevout):
    # Check the per-opcode instrumentation against a second run with it disabled.
    result = summary(tx, prevout)
    trace = meter(tx, prevout, profile_opcodes=True)
    if not trace["ok"] or trace["varops"] != result["varops"]:
        raise ValueError("Meter readings differ")
    if "opcode_varops" not in trace:
        raise RuntimeError(
            "Rebuild with python3 ../recursive-stwo/tools/build-harness.py"
        )
    charges = trace["opcode_varops"]
    arithmetic = {
        k: v
        for k, v in charges.items()
        if k.split("_")[1] in ("MUL", "ADD", "SUB", "MOD")
    }
    return {
        **result,
        "vsize_bip141": tx.get_vsize(),
        "sha256_multiset": trace["sha256_multiset"],
        "sha256_input_bytes": trace["sha256_input_bytes"],
        "sha256_varops": charges["OP_SHA256_168"],
        "arithmetic_varops": sum(arithmetic.values()),
        "arithmetic": {
            k: {"count": trace["opcodes"][k], "varops": v}
            for k, v in arithmetic.items()
        },
        "execution_varops": sum(charges.values()),
        "non_opcode_varops": trace["varops"] - sum(charges.values()),
    }


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--regtest", action="store_true")
    cli.add_argument("--proof", type=Path, default=FIX / "proof.bin")
    cli.add_argument("--statement", type=Path, default=FIX / "statement.bin")
    args = cli.parse_args()
    BUILD.mkdir(exist_ok=True)
    statement = args.statement.read_bytes()
    verifier = Verifier(statement)
    proof = args.proof.read_bytes()
    if args.regtest:
        tx = funded_spend(verifier, proof)
    else:
        (tx,) = verifier.spends(proof)
    report = {
        "node_commit": subprocess.check_output(
            ["git", "-C", BITCOIN_SOURCE, "rev-parse", "HEAD"], text=True
        ).strip(),
        "proof_bytes": len(proof),
        "proof_sha256": hashlib.sha256(proof).hexdigest(),
        "statement_hex": statement.hex(),
        "funding_script_pubkey": verifier.funding.scriptPubKey.hex(),
        **costs(tx, verifier.prevout),
    }
    (BUILD / "verifier.bin").write_bytes(verifier.script)
    (BUILD / "bundle.json").write_text(json.dumps(bundle(tx)) + "\n")
    (BUILD / "cost-report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
