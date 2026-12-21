#!/usr/bin/env python3
"""Build, meter and optionally mine a standard MiniVM-v2 proof spend."""

import argparse
import hashlib
import json
import subprocess
from pathlib import Path

from format_v2 import ROOT, Statement, expand
from whir import program

# isort: split
# Reuse the GOAT verifier's compiler, GSR transaction helpers and regtest harness.
from chain import (
    AMOUNT,
    DEST,
    FEE,
    LEAF,
    NUMS,
    OUTPUTS,
    CScript,
    CTxOut,
    bundle,
    optimize,
    spend,
    taproot_construct,
)
from gsr import Script, assemble, op_success_offsets
from paths import BITCOIN_SOURCE
from run import regtest, summary
from tape import Compiled

BUILD = ROOT / "build"
FIXTURES = ROOT / "fixtures"


class Verifier:
    def __init__(self, statement, destination=DEST):
        self.statement = statement
        tape = program(statement)
        self.length = tape.length
        self.inputs = tape.current.inputs
        self.payment = CTxOut(AMOUNT - FEE, CScript(destination))
        script = Compiled(tape.current, []).prefix(Script())
        script.extend(assemble([OUTPUTS, "TX", self.payment.serialize(), "EQUALVERIFY", 1]))
        self.original_size = len(script.code)
        self.script = optimize(bytes(script.code), include_bodies=True)
        if op_success_offsets(self.script):
            raise ValueError("OP_SUCCESS in verifier")
        self.funding = taproot_construct(NUMS, [("verify", self.script, LEAF)])
        self.prevout = CTxOut(AMOUNT, self.funding.scriptPubKey)

    def spends(self, proof, txid=0, index=0):
        data = expand(self.statement, proof)
        if len(data) != self.length:
            raise ValueError("incorrect expanded proof length")
        witness = [data[v.offset : v.offset + v.size] for v in self.inputs]
        return [spend(self.funding, witness, self.payment, txid, index)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--statement", type=Path, default=FIXTURES / "rollup.json")
    parser.add_argument("--proof", type=Path, default=FIXTURES / "rollup.bin")
    parser.add_argument("--regtest", action="store_true")
    args = parser.parse_args()
    BUILD.mkdir(exist_ok=True)
    statement = Statement.load(args.statement)
    verifier = Verifier(statement)
    proof = args.proof.read_bytes()
    (tx,) = verifier.spends(proof)
    cost = {
        "node_commit": subprocess.check_output(
            ["git", "-C", BITCOIN_SOURCE, "rev-parse", "HEAD"], text=True
        ).strip(),
        "proof_bytes": len(proof),
        "proof_sha256": hashlib.sha256(proof).hexdigest(),
        "statement_hex": statement.encode().hex(),
        "funding_script_pubkey": verifier.funding.scriptPubKey.hex(),
        "script_bytes_before_window_compression": verifier.original_size,
        **summary(tx, verifier.prevout),
    }
    (BUILD / "bundle.json").write_text(json.dumps(bundle(tx)) + "\n")
    (BUILD / "cost-report.json").write_text(json.dumps(cost, indent=2) + "\n")
    print(json.dumps(cost, indent=2), flush=True)
    if args.regtest:
        report = regtest(verifier, proof, build=BUILD, port=19563)
        (BUILD / "regtest-acceptance.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
