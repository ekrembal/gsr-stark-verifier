# Airbender Prime SHA-256 prover

[The source patch](sha256-l1.patch) applies to [Airbender v0.7.0](https://github.com/matter-labs/zksync-airbender/tree/aab6843928803511ab8034e1119a8ec85083825f). It adds a CPU-only `sha256-l1` feature for the final Proth120 GKR and WHIR wrap. Keeping this change as a patch lets the GSR project build against the pinned upstream release without vendoring a second zkVM tree. Airbender's default configuration retains Keccak.

## Run

Use the upstream pinned Rust nightly, Node.js 22 or newer, Python 3, Git and an x86-64 Linux host. From the repository root run

```sh
bash airbender-prime/prover/prove.sh --prepare-only
bash airbender-prime/prover/prove.sh
```

Each invocation creates a fresh directory under `build/`. The first checks the base revision, patch application and resulting Git tree. The second also verifies the upstream compression proof against the guest, proves the new final statement, re-derives the setup from the pinned verifier ELF, exports the compact payload, and executes the adapted reference verifier in a local EVM. The runner checks the resulting proof digest against [the measured run](manifest.json). Its output is in the printed workspace's `out/` directory. Set `AIRBENDER_REPO` to a local repository containing the release tag to avoid another GitHub download.

The measured CPU run used four CPUs and 16 GiB RAM. Allow ample disk space for building and temporary mappings. The isolated proving test uses temporary files for large allocations on Linux x86-64. On machines with ample RAM, set `SCRATCH=0` to skip that option. The CLI allocator is unchanged.

## Interoperability

* The 102-cycle Fibonacci guest returned 144. The release compression proof and its chain are unchanged. The final wrapper generated a new **131,912-byte** proof, including 20,262 bytes of GKR and 111,650 bytes of WHIR.
* Standard SHA-256 covers final Merkle leaves, parents, transcript draws and nonce checks. A 25-byte Merkle prefix occupies a zero-padded 32-byte slot. The full transcript digest is 32 bytes. Program identifiers and the EVM setup code hash retain their existing algorithms.
* [Reference execution](trace.json) returned the published public result and recursion chain. Flipping a bit in either proof section caused rejection. The trace also commits to all 3,838 SHA-256 results by hashing the sorted 32-byte digests with repeats preserved. This supports comparison with the GSR implementation even when independent calls run in a different order. A local empty registry callback isolates the reference checks from deployment policy.
* Use the same schedule and features at both ends. This **experimental** pessimistic-conjecture schedule uses 4× base expansion and 45, 31, 15, 10 and 8 queries. It differs from the released 256× base expansion. Neither the new parameters nor this implementation have received a production audit. Stock deployments cannot verify these artifacts.

The GSR verifier and Bitcoin transaction measurements are separate. The microbenchmark estimator in the upstream patch predates the full GSR implementation.
