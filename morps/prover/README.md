# MORPS terminal clear fold with SHA-256

The [source patch](sha256-clear.patch) applies to
[idealgroup/MORPS at 24c2a22](https://github.com/idealgroup/MORPS/tree/24c2a228ae79e6d1f4c6eea8fb42041ca237f69b).
It adds an opt-in `sha256-clear` feature for the final fold and a matching
Python verifier. The default build retains SHA3-256.

## Reproduce

Use Git, Bash, Rust 1.98.1 as pinned by MORPS, and Python 3.10 or later.
From the repository root run

```sh
bash morps/prover/prove.sh
```

The runner creates a fresh checkout under `morps/prover/build/`. It checks
the upstream revision, applies the patch and checks the resulting Git tree
against [the reference tree](patched-tree). Use `--prepare-only` to stop
there. Set `MORPS_REPO` to a local clone containing the pinned commit to
skip downloading the repository.

The full run executes the upstream fixture emitter twice in separate
builds. Cargo unifies features inside a build, so the SHA-256 selection
applies to the terminal process only.

1. The default build generates two distinct SHA3-256 proofs. The Rust
   decider verifies them from disk, checks their outgoing claims against
   the three matrices and exports 25 field elements for each child.
2. The SHA-256 build reconstructs the two accumulators from those
   decisions and proves their fold. The transcript, Ligero tree, artifact,
   family and CART identities use SHA-256. The final proof has its own
   verifier key. The recursive Keccak circuit and PRG are unchanged.
3. [The independent check](verify.py) replays all three decisions with
   Python, checks the keys, outputs and next challenges, and compares the
   proofs with [the recorded digests](proofs.json). The manifest uses
   SHA-256 file checksums for all three files.

The runner prints the checkout and final proof paths. The file at
`python/fixtures/clear-sha256/clear.morpsp` is **8,070 bytes**. The patched
checkout's `docs/sha256-clear.md` lists the targeted native tests.

## Scope

This is an experimental MORPSC20 clear, fold-only level. It uses the
upstream 1,024-bit test witness, four opening queries and zero grinding
bits. The child proofs are verified off-chain. Their exported accumulators
are trusted inputs to the final prover. The final proof commits to and
folds the claims without recursively verifying the child proofs. It does
not establish a zkVM execution or a production hiding proof. Keccak
state handoff is unsupported in this terminal build.
