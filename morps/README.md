# MORPS clear proof verification with GSR

This implementation verifies the [upstream clear, fold-only level](https://github.com/idealgroup/MORPS/blob/24c2a228ae79e6d1f4c6eea8fb42041ca237f69b/morps-snark/examples/emit_fixtures.rs) in three linked Tapleaf 0xc2 spends. The Rust emitter produced the included **8,070-byte MORPSP01 proof**. It matches the pinned digest in the [Rust decider test](https://github.com/idealgroup/MORPS/blob/24c2a228ae79e6d1f4c6eea8fb42041ca237f69b/morps-decider/tests/artifact_tape.rs). The GSR receipt commits to all 25 field elements returned by the reference decider.

**Scope.** The compiler targets this MORPSC20 verifier artifact, a single family, label and clear-mode statement. It supports new proofs for this key through `--proof`. The hiding mode, recursive deployment workloads and arbitrary artifacts are outside this implementation. The four-query fixture uses zero grinding bits. This is unaudited research software for an activated local GSR regtest. The payment uses a publicly spendable demo key. Never fund it with real coins.

## Measured on regtest

Each row is a complete transaction. [The node receipt](reports/regtest.json) records standard mempool acceptance and mining, plus the results of changing the input witness or amount in each transaction. [The cost report](reports/cost-report.json) uses the instrumented GSR interpreter on the serialized, funded transactions.

| Stage | Varops | Committed script bytes | Of which padding | Weight (WU) |
|---|---:|---:|---:|---:|
| Transcript and openings | 2,872,788,615 | 281,146 | 21,283 | 290,004 |
| Matrix evaluations | 2,575,241,525 | 240,652 | 86,804 | 260,006 |
| Final checks and receipt | 2,427,007,270 | 180,527 | 105,642 | 245,006 |
| **All spends** | **7,875,037,410** | **702,325** | **213,729** | **795,016** |

The scripts occupy 488,596 bytes before padding. Without it the three spends would weigh 581,287 WU, insufficient for the measured execution. Each program includes a fixed push and drop to buy enough weight for its varops. The budget per spend is 10,000 × weight less 500,000 for the commitment check. The initial funding transaction is excluded. The node mines each spend before submitting the next. Each input pays a fee of 200,000 regtest satoshis.

## Reproduce

Use Python 3.10+ and the [shared node build](../recursive-stwo/README.md). From the repository root run

```sh
git submodule update --init bitcoin
bash recursive-stwo/tools/build.sh
python3 morps/tools/test_morps.py -v
python3 morps/tools/demo.py --regtest
```

The demo creates a temporary regtest data directory and uses RPC port 19567. The scripts, witnesses and control blocks are part of the three raw spends saved in `morps/build/regtest-*.hex`. Omit `--regtest` to meter offline. The tests exercise SHA3 padding boundaries, field multiplication, two honest and four rejected upstream lincheck cases, transcript draws, proof framing, openings, state transitions, payment restrictions and the final output commitment.

To rebuild the [fixtures](fixtures/) from source, use the upstream pinned Rust toolchain and set `MORPS` to an absolute path to a fresh upstream checkout. From this repository's root run

```sh
git clone https://github.com/idealgroup/MORPS.git "$MORPS"
git -C "$MORPS" checkout 24c2a228ae79e6d1f4c6eea8fb42041ca237f69b
(
  cd "$MORPS"
  cargo run --locked --release -p morps-snark --example emit_fixtures
  cargo test --locked --release -p morps-decider --test all -- a_clear_proof_is_decided_from_its_files
)
python3 morps/tools/extract.py "$MORPS"
git diff --exit-code -- morps/fixtures
```

## What the scripts verify

* [Extraction](tools/extract.py) admits the family with the upstream Python decider, reads the artifact and CART matrices and records the sponge framing using message indices. The 3,967 nodes, matrix calls and query layout form the static program. The proof and the reference outputs live in separate files. Script construction uses only the fixed profile and destination.
* [The engine](tools/engine.py) evaluates SHA3-256 with 117 Keccak-f permutations, including the multi-block transcript. It represents field coefficients as individual byte lanes and reduces convolution products in GF(2^128) using the polynomial x^128 + x^7 + x^2 + x + 1. The compiler emits 57,771 field products, including squarings. The original proof retains SHA3-256 throughout.
* [The level verifier](tools/level.py) reads the proof messages, derives the challenges and checks the four Ligero openings. The host checks file framing and expands the deduplicated advice into query order. Script derives the same query positions, checks paths against the transcript-bound cap and compares the column folds with the encoded row. The tape checks include the dense and sparse matrix evaluations, the 128×128 linear map and the final relations.
* [The spending program](tools/demo.py) binds the live values between stages with SHA-256 and commits to the next script and payment using the shared [transaction helpers](../goat-whir/tools/chain.py). The final payment includes a zero-value OP_RETURN with the SHA-256 digest of the 25 outputs in tape order, each encoded in 128 low-bit-first byte lanes. This receipt exposes a commitment to the computed outputs. Anyone who requires a specific result should compare that commitment to the expected value.
