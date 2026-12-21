# MORPS with SHA-256 in the final clear fold

The [generated proof](fixtures/clear.morpsp) verifies in one standard
Tapleaf 0xc2 transaction on the pinned GSR regtest. Its input accumulators
come from two distinct SHA3-256 proofs. Both use the
[upstream fold-only test level](https://github.com/idealgroup/MORPS/blob/24c2a228ae79e6d1f4c6eea8fb42041ca237f69b/morps-snark/src/testing/on_disk.rs).
The terminal build changes the hash used by the transcript, Ligero tree,
artifact, family and matrix identifiers. It has a distinct verifier key.

## Scope

This is a real proof of a test workload over three fixed matrices and a
1,024-bit witness. It uses four queries and zero grinding bits. The two
child proofs are verified off-chain. The last proof commits to and folds
the two resulting accumulators. The on-chain verifier does not replay
the child proofs or authenticate their provenance. The MORPSC20 clear
level has no application statement. These results apply to this key only.
They give no cost for a hiding proof, a production recursive chain or a
zkVM execution.

The demonstration uses a publicly spendable payment key on a local GSR
node. Never fund it with real coins. The activated GSR rules are required.

## Measured results

The [node receipt](reports/regtest.json) records policy acceptance, mining
and rejection of a changed witness and a changed payment. The
[cost report](reports/cost-report.json) meters that same serialized spend.
The initial funding transaction is excluded.

| Metric | Final clear fold |
|---|---:|
| MORPSP01 file | 8,070 bytes |
| Witness payload before script and control block | 8,976 bytes across 533 items |
| Committed script | 200,607 bytes |
| Execution-budget padding | 0 bytes |
| Unrolled program | 1,684,876 bytes |
| Measured varops | 2,048,094,857 |
| Available varops | 2,106,580,000 |
| Remaining varops | 58,485,143 |
| Weight | 210,708 WU of 400,000 WU |
| BIP141 virtual size | 52,677 vB |
| SHA-256 calls including the receipt | 82 |
| Binary field products including squares | 17,060 |

The budget is 10,000 times the weight less 500,000. The [SHA3-256
baseline](https://github.com/ekrembal/gsr-stark-verifier/pull/19) used
three transactions, 7,875,037,410 varops, 702,325 script bytes including
213,729 bytes of padding, and 795,016 WU. The new compiler also optimizes
the field arithmetic, so the difference combines multiple changes.

The independent profiling run counted 18,706 bytes across 82 SHA-256
calls including the output receipt. The sorted digest lists, with
duplicates, matched the reference. OP_SHA256 consumed 1,059,868 varops.
OP_MUL, OP_ADD and OP_SUB together consumed 682,157,648 varops. These
are opcode subtotals. Field operations also use shifts, bit masks and
stack operations. All charges are included in the measured total.

## What runs in Script

* [Extraction](tools/extract.py) checks the reference decisions and all 25
  outputs for each proof. It extracts the verifier tape, fixed matrices and
  hash schedule using message indices. Script construction only needs
  `fixtures/clear.json` and the payment destination.
* [The level](tools/level.py) hashes the transcript with OP_SHA256, derives
  query positions and checks all four Merkle paths and encoded column
  values. Its 3,967-node tape evaluates the matrix polynomials, fold and
  final relations. The three outgoing claim values come directly from
  matrix evaluations at the fold point.
* [The engine](tools/engine.py) spreads bits into byte lanes, performs
  integer convolution and reduces in GF(2^128) modulo
  x^128 + x^7 + x^2 + x + 1. It shares the expansion masks and unpacks
  groups of four dense constants per call.
* [The matrix specialization](tools/dual.py) checks the seven-coordinate
  basis and the exact uses of the 128 rows before fusing each evaluation
  with its Frobenius power. The extractor checks the identity across all
  16,384 entries. The compiler evaluates a geometric progression plus its
  first seven corrections. A regression test compares all 128 rows with
  direct multiplication.
* The host validates file framing and expands the deduplicated advice into
  query order. At 63 longer powers it supplies a 16-byte field element as
  a hint. Script checks its width and the complementary squarings against
  the original transcript message. The Frobenius map is bijective, so
  these 1,008 extra bytes are uniquely checked.
* [The transaction](tools/demo.py) commits to a payment and a zero-value
  OP_RETURN receipt. The latter contains the SHA-256 digest of all 25
  computed field elements in tape order, each encoded in 128 low-bit-first
  byte lanes. An application that expects a particular result must compare
  the receipt with that result.

## Reproduction

Use Python 3.10+ and the [shared build](../recursive-stwo/README.md).
From the GSR repository root run

```sh
git submodule update --init bitcoin
bash recursive-stwo/tools/build.sh
python3 morps/tools/test_morps.py -v
python3 morps/tools/demo.py --regtest
```

The demo starts a fresh node on RPC port 19567. It writes the funded
transaction to `morps/build/regtest-1.hex`, the committed script to
`morps/build/verifier.bin`, and a JSON script and witness bundle. Omit
`--regtest` to meter offline or pass `--proof PATH` for a different
proof under this key.

The [prover PR](https://github.com/ekrembal/gsr-stark-verifier/pull/20)
includes a runner and the [pinned MORPS patch](https://github.com/ekrembal/gsr-stark-verifier/blob/a89a924097e1a17bf61aae9d7d398717fb6a59db/morps/prover/sha256-clear.patch).
To regenerate all fixtures from this branch, set `MORPS` to a new absolute
checkout path. The commands retrieve the patch directly from the prover commit.

```sh
git fetch origin codex/morps-sha256-prover
NATIVE_PATCH=$(mktemp)
git show a89a924097e1a17bf61aae9d7d398717fb6a59db:morps/prover/sha256-clear.patch > "$NATIVE_PATCH"
git clone https://github.com/idealgroup/MORPS.git "$MORPS"
git -C "$MORPS" checkout 24c2a228ae79e6d1f4c6eea8fb42041ca237f69b
git -C "$MORPS" apply "$NATIVE_PATCH"
(
  cd "$MORPS"
  export RAYON_NUM_THREADS=1
  cargo run --locked --profile check-release -p morps-snark --example emit_fixtures -- --fold-inputs
  cargo run --locked --profile check-release -p morps-snark --example emit_fixtures --features sha256-clear
)
python3 morps/tools/extract.py "$MORPS"
git diff --exit-code -- morps/fixtures
```

The first invocation uses ordinary SHA3-256. The second is an isolated
SHA-256 build. Read `docs/sha256-clear.md` in the patched MORPS tree
for native checks and the boundary between the two processes.

For the optional [opcode and digest comparison](reports/cross-check.json),
build the profiling meter in a separate GSR checkout at commit
`f17d045` from [PR 18](https://github.com/ekrembal/gsr-stark-verifier/pull/18).
Set `PROFILE` to that checkout's absolute path. After generating the
proofs and running the regtest, run the following from the repository root.

```sh
cd morps
PYTHONPATH="$PROFILE/goat-whir/tools:$MORPS/python" python3 tools/cross_check.py "$MORPS/python/fixtures/clear-sha256"
```

A fresh regtest creates new transaction identifiers. The script, proof,
weight and charges for this fixture should match the report.
