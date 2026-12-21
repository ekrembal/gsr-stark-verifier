"""Compare the funded spend against the independent Python decider.

Run in the GSR morps directory with the optional profiling meter and chain
helper from GSR PR 18 on PYTHONPATH, alongside the modified MORPS python/.
"""

import argparse
import hashlib
import io
import json
from pathlib import Path

from binary_field import lanes
from chain import AMOUNT, CScript, CTransaction, CTxOut, meter
from morpsa import digest, loader


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("directory", type=Path)
    args = cli.parse_args()
    report = json.loads(Path("reports/cost-report.json").read_text())
    tx = CTransaction()
    tx.deserialize(io.BytesIO(bytes.fromhex(Path("build/regtest-1.hex").read_text())))
    prevout = CTxOut(AMOUNT, CScript(bytes.fromhex(report["funding_script_pubkey"])))
    r = meter(tx, prevout, profile_opcodes=True)
    assert r["ok"] and r["varops"] == report["varops"]
    observed = []

    def observe(data):
        h = hashlib.sha256(data)
        observed.append((len(data), h.digest()))
        return h

    with digest.sha256_clear():
        d, (_family,) = loader.decider_for(args.directory)
        payload = Path("fixtures/clear.morpsp").read_bytes()
        assert payload == (args.directory / "clear.morpsp").read_bytes()
        token = digest._backend.set(observe)
        try:
            v = d.decide(payload, b"decider-level-file", 0, "KeyOnly")
        finally:
            digest._backend.reset(token)
    receipt = observe(b"".join(lanes(x) for x in v.outputs)).digest()
    assert tx.vout[1].scriptPubKey[2:] == receipt
    charges = r["opcode_varops"]
    result = {
        "txid": tx.txid_hex,
        "wtxid": tx.wtxid_hex,
        "gsr_varops": r["varops"],
        "gsr_calls": r["sha256_calls"],
        "gsr_bytes": r["sha256_input_bytes"],
        "gsr_multiset": r["sha256_multiset"],
        "reference_calls": len(observed),
        "reference_bytes": sum(n for n, _ in observed),
        "reference_multiset": hashlib.sha256(
            b"".join(sorted(d for _, d in observed))
        ).hexdigest(),
        "sha256_varops": charges["OP_SHA256_168"],
        "non_opcode_varops": r["varops"] - sum(charges.values()),
        "opcode_varops": charges,
        "opcodes": r["opcodes"],
    }
    assert result["reference_multiset"] == result["gsr_multiset"]
    assert (
        result["reference_bytes"] == result["gsr_bytes"]
        and len(observed) == r["sha256_calls"]
    )
    Path("build/cross-check.json").write_text(json.dumps(result, indent=2) + "\n")
    print({k: v for k, v in result.items() if not isinstance(v, dict)})


if __name__ == "__main__":
    main()
