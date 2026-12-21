# Airbender Prime SHA-256 on GSR

A single Tapleaf 0xc2 spend verifies the final GKR and WHIR proof for the [Airbender v0.7.0](https://github.com/matter-labs/zksync-airbender/tree/aab6843928803511ab8034e1119a8ec85083825f) compression verifier. The [companion prover](https://github.com/ekrembal/gsr-stark-verifier/pull/17) produced the included proof from the release's 102-cycle RISC-V Fibonacci example. The lock commits to both public words, the result 144 and the recursion-chain digest, as well as the payment.

**Research only.** This is a single-chunk profile of the experimental CPU SHA-256 wrap. It uses the pessimistic-conjecture settings with 4× base expansion and 45, 31, 15, 10 and 8 queries. The released Keccak profile uses 256× base expansion. The changed parameters and implementation are unaudited. The regtest demo sends funds to a publicly spendable generator key. Never fund this demo with real coins.

## Measured spend

The [cost report](reports/cost-report.json) covers the entire serialized spend, excluding the funding transaction. The [node receipt](reports/regtest.json) records mempool acceptance and mining on a fresh activated GSR regtest. The node rejected both a changed witness and an amount reduced by one satoshi.

| Metric | Measured |
|---|---:|
| Compact proof | 131,912 bytes |
| GKR / WHIR | 20,262 / 111,650 bytes |
| Proof witness | 6,809 items, 134,349 payload bytes |
| Committed script | 56,880 bytes |
| Unrolled script | 909,483 bytes |
| Transaction weight | 198,456 WU |
| BIP141 virtual size | 49,614 vB |
| Varops consumed | 657,655,904 |
| Available after the commitment check | 1,984,060,000 |
| Peak main and alternate stacks | 6,875 entries, 139,282 bytes |
| Largest item | 12,800 bytes |

The pinned [GSR node](https://github.com/jmoik/bitcoin/tree/ad6c16ff0214014023ff2a81504048a8850a1c1c) computes the budget as weight × 10,000 less 500,000 for one commitment check. The verifier used 33.15% of this budget. The measured transaction includes the script, control block, witness prefixes, one input and one output.

| Charge | Executions | Varops |
|---|---:|---:|
| OP_ADD | 16,735 | 41,022,224 |
| OP_SUB | 1,009 | 1,323,680 |
| OP_MUL | 21,804 | 76,067,640 |
| OP_MOD | 17,816 | 67,549,408 |
| OP_SHA256 | 3,838 | 25,415,492 |
| Other opcodes | | 307,402,278 |
| Macro unrolling and final stack check | | 138,875,182 |
| **Total** | | **657,655,904** |

The four arithmetic opcodes used 185,962,952 varops. This subtotal excludes moving operands, pushing constants, shifts, comparisons and other opcodes. The profiling harness snapshots the same interpreter meter before and after each executed instruction. The runner checks the total again with profiling disabled.

## Reproduce

Use Python 3.10+ and the [shared build prerequisites](../recursive-stwo/README.md). From the repository root run

```sh
git submodule update --init bitcoin
bash recursive-stwo/tools/build.sh
cd airbender-prime
python3 tools/test_airbender.py -v
python3 tools/demo.py --regtest
```

If the pinned node is already built, `python3 recursive-stwo/tools/build-harness.py` from the repository root refreshes just the meter. The regtest runner uses a temporary data directory and RPC port 19566. It funds the lock from a 50 BTC regtest coinbase and spends it with a 200,000 satoshi fee. It checks the serialized transaction's txid, wtxid, weight and virtual size against the receipt, then meters that same transaction. The local `build/` directory contains the raw spend, the compiled script, the script and witness as JSON, the receipt and the cost report. Omit `--regtest` for offline metering with a placeholder outpoint.

For differential validation, run the prover from PR #17 and point `OUT` at the generated `out/` directory and `MODULE` at the patched Airbender checkout's `tools/sha256-l1/` directory. Then run from this directory

```sh
python3 tools/demo.py --proof "$OUT/proof.bin" --statement "$OUT/statement.bin"
python3 tools/extract.py "$OUT" "$MODULE" --check
```

The comparison rebuilds the gate expressions from the Solidity Yul AST and the pinned setup contract. It checks the circuit, wire layout, proof bytes and both public words. It also compares the SHA-256 input byte count and a digest of the sorted 32-byte hash outputs, retaining duplicates. Independent hash calls may execute in different orders. Without `--check`, the extractor regenerates only `fixtures/circuit.json`.

## Verification path

* [The compiler](tools/machine.py) generates the script before loading the proof. The host unpacks 123-bit field runs and 19-bit timestamps, checks packed lengths and unused padding, and splits fixed-width byte strings. The script checks depth, item sizes and value ranges. Each lock fixes the expected statement, setup and output. A new statement requires a new lock.
* [GKR](tools/gkr.py) checks the register boundary and recursion counters, memory permutation and lookup identities, 19 dimension reductions, five circuit layers and the multilinear handoff. It streams the sumcheck coefficients and fuses arithmetic over the field of order 7 × 2^120 + 1.
* [WHIR](tools/whir.py) derives the challenges and query indices in Script. It verifies nonce difficulties, memory and setup openings, subsequent oracle openings, coset folds and the terminal identity. The setup frontier is embedded in the lock. Final Merkle nodes use the first 25 bytes of SHA-256, padded with seven zeros. Transcript hashes retain all 32 bytes. The inner proof chain and program identifiers retain their original algorithms.
* The base inverse and squared query points share a pass over the index bits. All 105 deferred evaluations reuse a fixed stack layout. Horner evaluation reduces after every three steps. [Macro compression](tools/pack.py) works at instruction boundaries, checks byte-for-byte re-expansion and rejects OP_SUCCESS. The final OP_TX check binds the entire output vector.
* [Interpreter tests](tools/test_airbender.py) cover the reference proof, setup commitment, both public words, packed encoding, witness shape, field bounds, changed proof sections and payment restrictions. The test suite includes the same two bit flips rejected by the adapted reference verifier. No proof digest or reference transcript is part of the spending condition.
