# GOAT binary WHIR on GSR

This verifier runs [GOAT's Keccak-f STARK](https://github.com/GOATNetwork/bitcoin-stark-verifier/blob/82a7b505b668038704ef90ddca1bed2191863d14/whir-gc/tests/keccak_stark.rs) directly in **two linked Tapleaf 0xc2 spends**. Both passed standard policy and were mined on activated regtest. The verifier uses the same two scripts for different proofs. Only the proof and the resulting intermediate state change.

**Research only.** The fixed 32-row AIR covers one Keccak-f permutation and padding. It has no public inputs, so acceptance says a valid trace exists. It does not bind a particular hash, block, or withdrawal. There is no Ziren recursion, garbling or dispute protocol here. GSR is experimental and this implementation is unaudited.

## Run

From the repository root, use the [shared build](../recursive-stwo/README.md) for the pinned node, `bitcoin-util` and `gsr-meter`. With those built, Python 3.10+ and the standard library suffice for the checked-in proofs.

```sh
git submodule update --init bitcoin
bash recursive-stwo/tools/build.sh
python3 goat-whir/tools/test_verifier.py
python3 goat-whir/tools/run.py --regtest
```

Omit `--regtest` to just generate and meter. The regtest option starts a temporary offline node on RPC port 19562, activates the deployment, funds the actual script from a coinbase, checks changed and valid spends, and mines each valid transaction. The second consumes output zero of the first. Artifacts go under `goat-whir/build/`, including script/witness bundles, transaction hex for regtest, and JSON reports.

## Measured cost

[Complete transaction measurements](reports/cost-report.json) and [node acceptance](reports/regtest-acceptance.json) use [jmoik/bitcoin ad6c16f](https://github.com/jmoik/bitcoin/tree/ad6c16ff0214014023ff2a81504048a8850a1c1c). The meter derives weight and budget from each serialized spend and its previous output. Each budget deducts 500,000 varops for the Taproot commitment check.

| Metric | WHIR and transcript | Keccak and ring switch | Per-spend limit |
|---|---:|---:|---:|
| Weight | 330,311 WU | 266,013 WU | 400,000 WU |
| Varops | 3,213,108,329 | 2,425,904,212 | See budget |
| Budget | 3,302,610,000 | 2,659,630,000 | |
| Script bytes | 256,275 | 210,074 | Included in weight |
| Unrolled bytes | 2,565,412 | 1,612,781 | 4,000,000 |
| Witness data | 166 items / 73,264 B | 105 items / 55,280 B | Included in weight |
| Peak entries | 9,175 | 19,251 | 32,768 |
| Peak live bytes | 1,161,392 | 2,997,376 | 8,000,000 |

The two transactions total **596,324 WU**. The measured computation exceeds the varops available to one standard transaction. Neither transaction uses a padding witness. The second script shrinks from 333,135 to 210,074 bytes by factoring repeated instruction windows into macros. Generation compares the full unrolled scripts byte for byte. The more computation-heavy first script keeps two-use kernels inline to retain enough budget.

## What the scripts enforce

1. [The first script](tools/verifier.py) consumes the proof with exact sizes and a fixed stack depth. It replays the BLAKE3 challenger, checks the zero claim, fixed-shape guards and five 13-bit grinding checks, and derives all 40 stratified queries. Each 16-element row hashes up five levels to the selected root in the absorbed 32-root cap. It checks every final STIR fold, both WHIR sumchecks, and the closing identity using the ring switch's surviving point and evaluation.
2. [The covenant](tools/chain.py) hashes the fixed-width state still needed by the AIR. It commits that digest in an unspendable `0xc0` sibling containing `OP_RETURN <digest>`. The first script constructs the TapBranch from that sibling and the fixed second leaf, tweaks the NUMS internal key with `OP_TWEAKADD`, and checks the entire serialized output using `OP_TX`. The second script checks all item lengths, reconstructs the sibling hash, and compares it to the branch in its control block.
3. [The second script](tools/stark.py) evaluates the 1,650 AIR constraints, closes the degree-four zerocheck, combines both sets of 1,625 columns and verifies the current and successor tensor claims. It evaluates the ring-switch sumcheck and closing tensor weight against the same opening checked in the first spend. Only this step permits the fixed payout.

**The chain is not atomic.** A first spend that passes WHIR can still commit a state that fails the AIR. There is no timeout or recovery path. The demonstration fixes a 50 BTC regtest coin, 200,000 sat per fee and a publicly spendable example destination. Never fund it with real coins.

### Optimization details

- [BLAKE3](tools/blake.py) packs up to 20 independent compressions into 64-bit lanes. Each 32-bit word has carry space. Duplicating the word into both halves, shifting, and masking implements rotations. Only compression inputs consisting entirely of trusted constants are evaluated at compile time.
- [Binary arithmetic](tools/binary_field.py) converts Plonky3's tower representation to polynomial coordinates with 16 byte-indexed tables. With one bit per byte, an integer product has at most 128 contributions per byte. Two folds modulo `X^128 + X^7 + X^2 + X + 1` and parity masks implement field multiplication. The prover supplies no multiplication hints.
- The Keccak output flag is factored out of the combined round-map constraint. Tensor transposes use seven stages of masked exchanges. [The compiler](tools/tape.py) computes stack depths and passes only live values to the second spend. Core materializes the continuation witness off chain. The scripts recompute and authenticate it during execution.

## Native interoperability

The optional [Rust exporter](native/export.sh) uses [GOAT 82a7b50](https://github.com/GOATNetwork/bitcoin-stark-verifier/tree/82a7b505b668038704ef90ddca1bed2191863d14) and [Plonky3 ca4da2d](https://github.com/Plonky3/Plonky3/tree/ca4da2daa2e0dfdd31419af5c870813083398955). It builds GOAT's native reference and the prover portion of its test in an isolated Cargo project. It checks Plonky3 and GOAT acceptance, expands pruned paths using GOAT's implementation, and compares the full profile with [the trusted constants](fixtures/profile.json). Use a current stable Rust toolchain. Set `GOAT_DIR` to an absolute checkout path to reuse an existing clone.

```sh
cd goat-whir
bash native/export.sh
cmp build/proof.bin fixtures/proof.bin
cmp build/native.json fixtures/native.json
build/oracle/target/release/goat-whir-oracle --zero
cmp build/proof.bin fixtures/zero.bin
python3 tools/run.py --proof build/proof.bin
```

To import another native Postcard proof of this shape, run `bash native/export.sh /absolute/path/to/proof.postcard` and use the resulting `build/proof.bin`. The default upstream Postcard proof is 83,461 bytes. The 73,264-byte Script encoding uses 16-byte little-endian field elements, omits redundant structure and stores full sibling paths. [The exporter](native/export.rs) defines the order. No seeds, sampled challenges, query indices or precomputed answers to verifier checks are accepted as additional inputs.

The profile uses the upstream Johnson-bound schedule, rate 1/32, folding parameter 4 and a 110-bit **per-term target**. It has nine packed variables and no intermediate WHIR round. As in GOAT's fixed circuit, a zero tau or a Boolean coordinate in the first nine column draws causes rejection. Larger traces and other schedules require additional verifier logic.

[Tests](tools/test_verifier.py) compare all 1,176 sampled bytes, 40 queries and three closing values with [native output](fixtures/native.json). They also cover field boundaries, a second independently proved trace, changes in every proof section, malformed stack framing, state substitution, output redirection and arithmetic checks on separately committed altered states. The instrumented meter tests execution. The unmodified node additionally validates the Taproot spend and policy.

Plonky3 field and Keccak constants are used under its [MIT license](native/PLONKY3-LICENSE). GOAT's MIT-licensed reference sources are fetched at build time.
