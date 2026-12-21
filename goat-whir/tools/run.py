#!/usr/bin/env python3
"""Generate and meter both complete spends, optionally run them on a fresh activated regtest."""

import argparse
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

from chain import AMOUNT, BUILD, ROOT, CTransaction, CTxOut, Verifier, bundle, meter
from gsr import op_success_offsets
from paths import BITCOIN_BUILD, BITCOIN_SOURCE
from test_framework.address import output_key_to_p2tr


def summary(tx, prevout):
    e = meter(tx, prevout)
    script = bytes.fromhex(bundle(tx)["script"])
    witness = tx.wit.vtxinwit[0].scriptWitness.stack[:-2]
    checks = {
        "standard_weight": e["transaction_weight"] == tx.get_weight() <= 400_000,
        "varops": 0 < e["varops"] <= e["budget"] == tx.get_weight() * 10_000 - 500_000,
        "unrolled": e["unrolled_bytes"] <= 4_000_000,
        "stack": e["peak_entries"] <= 32_768 and e["peak_payload_bytes"] <= 8_000_000,
        "element": e["peak_element_bytes"] <= 4_000_000,
        "no_op_success": not op_success_offsets(script) and not e["immediate_success"],
        "verified": e["ok"] and e["final_stack_exact_true"],
    }
    if not all(checks.values()):
        raise ValueError(f"{e['error']} at unrolled pc {e['pc']}, checks {checks}")
    keys = (
        "transaction_weight",
        "budget",
        "varops",
        "unrolled_bytes",
        "macro_references",
        "peak_entries",
        "peak_payload_bytes",
        "peak_element_bytes",
        "sha256_calls",
    )
    return {
        **{k: e[k] for k in keys},
        "script_bytes": len(script),
        "script_sha256": hashlib.sha256(script).hexdigest(),
        "witness_items": len(witness),
        "witness_payload_bytes": sum(map(len, witness)),
        "limits": checks,
    }


def flip(tx, item):
    changed = CTransaction(tx)
    stack = changed.wit.vtxinwit[0].scriptWitness.stack
    stack[item] = bytes([stack[item][0] ^ 1]) + stack[item][1:]
    return changed


def regtest(verifier, proof, *, build=BUILD, port=19562):
    def rpc(method, *args):
        proc = subprocess.run(
            [binaries / "bitcoin-cli", *options, "-rpcwait", "-rpcwaittimeout=30", "-stdin", method],
            capture_output=True,
            text=True,
            check=False,
            input="".join((v if isinstance(v, str) else json.dumps(v)) + "\n" for v in args),
        )
        if proc.returncode:
            raise RuntimeError(proc.stderr)
        try:
            return json.loads(proc.stdout)
        except json.JSONDecodeError:
            return proc.stdout.strip()

    def validate(tx):
        return rpc("testmempoolaccept", [tx.serialize().hex()])[0]

    binaries = BITCOIN_BUILD / "bin"
    with tempfile.TemporaryDirectory(dir=build) as directory:
        options = ["-regtest", f"-datadir={directory}", f"-rpcport={port}"]
        node = subprocess.Popen(
            [
                binaries / "bitcoind",
                *options,
                "-printtoconsole=0",
                "-listen=0",
                "-vbparams=tapleaf_0xc2:0:3999999999",
            ]
        )
        try:
            address = output_key_to_p2tr(verifier.funding.output_pubkey)
            block = rpc("generatetoaddress", 1, address)[0]
            for _ in range(5):
                rpc("generatetoaddress", 144, address)
                if rpc("getdeploymentinfo")["deployments"]["tapleaf_0xc2"]["bip9"]["status"] == "active":
                    break
            else:
                raise RuntimeError("Tapleaf 0xc2 did not activate")
            coin = rpc("getblock", block, 2)["tx"][0]
            index = next(
                i
                for i, out in enumerate(coin["vout"])
                if out["scriptPubKey"]["hex"] == verifier.funding.scriptPubKey.hex()
            )
            txs = verifier.spends(proof, int(coin["txid"], 16), index)
            results = []
            for n, tx in enumerate(txs):
                wrong_output = CTransaction(tx)
                wrong_output.vout[0].nValue -= 1
                bad = [validate(flip(tx, 0)), validate(wrong_output)]
                good = validate(tx)
                if not good["allowed"] or any(v["allowed"] for v in bad):
                    raise RuntimeError(f"unexpected policy results: {good}, {bad}")
                raw = tx.serialize().hex()
                (build / f"regtest-{n + 1}.hex").write_text(raw + "\n")
                txid = rpc("sendrawtransaction", raw)
                mined = rpc("generatetoaddress", 1, address)[0]
                if txid not in rpc("getblock", mined)["tx"]:
                    raise RuntimeError(f"{txid} not mined")
                results.append(
                    {
                        "policy": good,
                        "mined_in": mined,
                        "weight": tx.get_weight(),
                        "changed_witness": bad[0],
                        "changed_amount": bad[1],
                    }
                )
            return {"funding_txid": coin["txid"], "tapleaf_0xc2": "active", "spends": results}
        finally:
            if node.poll() is None:
                node.terminate()
            node.wait(timeout=30)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proof", type=Path, default=ROOT / "fixtures/proof.bin")
    parser.add_argument("--regtest", action="store_true")
    args = parser.parse_args()
    verifier = Verifier()
    proof = args.proof.read_bytes()
    first, second = verifier.spends(proof)
    cost = {
        "node_commit": subprocess.check_output(
            ["git", "-C", BITCOIN_SOURCE, "rev-parse", "HEAD"], text=True
        ).strip(),
        "proof_bytes": len(proof),
        "proof_sha256": hashlib.sha256(proof).hexdigest(),
        "funding_script_pubkey": verifier.funding.scriptPubKey.hex(),
        "whir": summary(first, CTxOut(AMOUNT, verifier.funding.scriptPubKey)),
        "keccak": summary(second, first.vout[0]),
        "keccak_bytes_before_window_compression": verifier.uncompressed_size,
        "total_weight": first.get_weight() + second.get_weight(),
    }
    for name, tx in (("whir", first), ("keccak", second)):
        (BUILD / f"{name}.json").write_text(json.dumps(bundle(tx)) + "\n")
    (BUILD / "cost-report.json").write_text(json.dumps(cost, indent=2) + "\n")
    print(json.dumps(cost, indent=2), flush=True)
    if args.regtest:
        report = regtest(verifier, proof)
        (BUILD / "regtest-acceptance.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
