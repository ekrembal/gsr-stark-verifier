# MiniVM-v2 WHIR with SHA-256 on GSR

One Tapleaf `0xc2` spend verifies an execution of [MiniVM-v2](https://github.com/mr-zwets/bch-zk-verifiers/tree/ecc6baa906e4ae1cce35506ce0c68b438fdf2cf8/stark/minivm-v2/prover/src). The [upstream Rust prover](https://github.com/mr-zwets/bch-zk-verifiers/blob/ecc6baa906e4ae1cce35506ce0c68b438fdf2cf8/stark/minivm-v2/prover/src/whir_vm.rs#L26-L88) runs unchanged. The GSR verifier checks the upstream `PROD_128` profile with 17 queries, six 27-bit fold nonces and a 28-bit query nonce. Both example programs passed standard mempool policy and were mined on [activated GSR regtest](https://github.com/jmoik/bitcoin/tree/ad6c16ff0214014023ff2a81504048a8850a1c1c).

**Scope.** This is a small research zkVM. Its [instruction set](https://github.com/mr-zwets/bch-zk-verifiers/blob/ecc6baa906e4ae1cce35506ce0c68b438fdf2cf8/stark/minivm-v2/prover/src/minivm.rs#L15-L43) has 13 opcodes, eight Goldilocks registers, a 32-instruction ROM and 64 active cycles. It has no RISC-V loader or recursion. The profile name comes from upstream. This port has no independent security audit or soundness assessment. GSR is experimental.

## Measured results

| Metric | [Rollup transfer](reports/rollup.json) | [Fibonacci](reports/fib.json) |
|---|---:|---:|
| Halt cycle | 51 | 60 |
| Native proof | 23,434 B | 23,242 B |
| Native framed proof including ROM | 23,754 B | 23,562 B |
| Expanded witness data, 74 items | 25,928 B | 25,928 B |
| Script | 18,234 B | 18,085 B |
| Full transaction | **44,724 WU** | **44,575 WU** |
| Varops | 370,574,778 | 368,083,878 |
| Varops budget | 446,740,000 | 445,250,000 |
| Unrolled script | 598,008 B | 593,012 B |
| Executed `OP_SHA256` | 422 | 422 |
| Node evidence | [Mined](reports/rollup-regtest.json) | [Mined](reports/fib-regtest.json) |

The native proof consists of a 6,616-byte header, 528 bytes per unique opening, a two-byte count and 32 bytes per pruned sibling. The two proofs above have 245 and 239 siblings. A second Fibonacci proof with a different blinding seed has 236 siblings and measures 23,146 bytes. The same Fibonacci script verifies both. Weight includes the full spend, script, control block and witness. The standard limit is 400,000 WU.

## Reproduce

From the repository root, build the [shared node and meter](../recursive-stwo/README.md) once. Python 3.10+ suffices to run the GSR tests and demo using the included fixtures.

```sh
git submodule update --init bitcoin
bash recursive-stwo/tools/build.sh
cd minivm-whir
python3 tools/test_minivm.py
python3 tools/demo.py --regtest
python3 tools/demo.py --statement fixtures/fib.json --proof fixtures/fib.bin --regtest
python3 tools/demo.py --statement fixtures/fib.json --proof fixtures/fib-alt.bin
```

The demo writes the bundle and measured report under `build/`. Each run replaces the previous output. With `--regtest` it launches a temporary offline node on RPC port 19563, activates the deployment, funds the lock, tests valid and altered transactions, mines the valid spend and saves the raw transaction and acceptance report. The example uses a 50 BTC regtest coin, a 200,000 sat fee and a **publicly spendable** example destination. Never fund this demo with real coins.

To compare against upstream, use a current Rust toolchain and Git. [The native check](native/check.sh) fetches the pinned commit, extracts only the dependency-free prover crate and runs the framed verifier via its JSON interface. Set `BCH_VERIFIERS_DIR` to an absolute path to reuse an existing checkout. Regeneration additionally uses Cargo and can take several minutes of CPU time for grinding.

```sh
bash native/check.sh
bash native/check.sh --regenerate
```

The first command includes the Rust comparison that the Python-only suite skips. The second also regenerates the three fixture proofs and compares them byte for byte. The examples use the upstream CLI's deterministic test seed and an alternate seed of 42. They provide no witness privacy.

## What the lock commits to

The party creating the lock supplies the **trusted statement** independently of the proof. [The loader](tools/format_v2.py) accepts the upstream `prove --json` metadata, validates the ROM and program digest and checks canonical public lanes. The statement is the SHA-256 program hash, four input registers, four output registers and four 56-bit context values, each encoded in eight bytes. Upstream maps the first 28 bytes of `ctxHex` to these context values. The final four bytes do not enter the statement. The demo binds the single payout separately using `OP_TX`.

[Compilation](tools/demo.py) embeds the ROM constants needed for the AIR and precomputes the initial transcript from the domain and public statement. A different statement requires a new lock. Supply the native unframed `prove --out` bytes as `--proof`. The host expands the sorted, pruned multiproof into 17 complete paths in transcript order, repeating any duplicate queries. It supplies no query indices, challenges, field products or asserted verifier results.

## Verification and optimization

- [Upstream SHA-256](https://github.com/mr-zwets/bch-zk-verifiers/blob/ecc6baa906e4ae1cce35506ce0c68b438fdf2cf8/stark/minivm-v2/prover/src/sha256.rs#L327-L470) includes FIPS padding, including the second block for a 64-byte Merkle parent. [Script](tools/whir.py) uses `OP_SHA256` for the Fiat–Shamir transcript, grinding, salted leaves and all 19 levels of every path. It enforces exact witness item lengths, canonical field encodings and each nonce threshold. Challenge rejection sampling allows three attempts per draw. The Script fails closed if all three draws are noncanonical, whereas the native sampler keeps retrying.
- [The AIR](tools/air.py) evaluates all 62 constraints, including ROM fetch, instruction semantics, register updates, boundary conditions and halting. Script closes the degree-eight zerocheck, the successor sumcheck, and both WHIR sumchecks with the combined witness and Libra mask weights.
- [Cubic extension arithmetic](tools/goldilocks.py) packs three lanes 136 bits apart. One integer multiplication gives the convolution, with high terms folded using `X³ = 7`. Even a butterfly with an unreduced difference stays below `30p² + 2p` per lane. The 63 butterflies share one macro across queries. Deferring the divisions by two gives a single factor of 64 at the comparison.
- Final polynomial evaluation groups eight terms per reduction and reuses powers of the query point. This requires 16 reductions for 128 coefficients. The [shared compressor](../goat-whir/tools/chain.py) also factors repeated instruction sequences inside macros and compares the unrolled bytecode before and after compression.

[Tests](tools/test_minivm.py) check field boundaries, blocked evaluation against scalar Horner, transcript indices, terminal equations with unchanged challenges, folds, all 74 witness items, statement substitution, payout redirection and the measured reports. The Rust comparison covers all three valid proofs and identical mutations of every header item on both primary examples.
