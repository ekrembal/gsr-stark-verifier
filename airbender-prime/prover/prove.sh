#!/usr/bin/env bash
# Build in a fresh checkout so the host's Airbender checkout is never changed.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
pin=aab6843928803511ab8034e1119a8ec85083825f
repo=${AIRBENDER_REPO:-https://github.com/matter-labs/zksync-airbender.git}
mkdir -p "$here/build"
tmp=$(mktemp -d "$here/build/run.XXXXXXXX")
echo "Workspace $tmp"
git clone --depth 1 --single-branch -b v0.7.0 "$repo" "$tmp/airbender"
cd "$tmp/airbender"
test "$(git rev-parse HEAD)" = "$pin"
git apply --check "$here/sha256-l1.patch"
git apply --index "$here/sha256-l1.patch"
test "$(git write-tree)" = "$(cat "$here/patched-tree")"
if [[ ${1:-} == --prepare-only ]]; then exit 0; fi

export AB_SHA256_OUT="$tmp/out"
export AB_PESSIMISTIC_L1_WHIR_SCHEDULE="$PWD/tools/sha256-l1/schedule.json"
export RUSTFLAGS="${RUSTFLAGS:--C target-cpu=native}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
export CARGO_PROFILE_RELEASE_LTO=off CARGO_PROFILE_RELEASE_DEBUG=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
export MALLOC_ARENA_MAX=2
mkdir -p "$AB_SHA256_OUT"
cargo check -p cli --bin cli --features sha256-l1
cargo build --release -p cli --bin cli --features sha256-l1
target/release/cli verify --soundness-mode pessimistic-conjecture --bin examples/basic_fibonacci/app.bin \
    --proof fixtures/chains/pessimistic_conjecture/compression.json.zlib
features=sha256-l1
if [[ ${SCRATCH:-1} == 1 ]]; then features+=,test-scratch; fi
cargo check -p prover_pipeline --tests --features "$features"
cargo test --release -p prover_pipeline --lib --features "$features" -- l1_wrap::wrap_sha256_fixture --exact --ignored --nocapture
cargo check -p verifier_evm --test sha256_l1 --features sha256-l1
for step in export_setup export_proof; do
    cargo test --release -p verifier_evm --test sha256_l1 --features sha256-l1 -- "$step" --exact --ignored --nocapture
done
npm ci --ignore-scripts --prefix tools/sha256-l1
node tools/sha256-l1/measure.mjs "$AB_SHA256_OUT"
python3 - "$AB_SHA256_OUT/proof.bin" <<'PY'
import hashlib, pathlib, sys
data = pathlib.Path(sys.argv[1]).read_bytes()
if hashlib.sha256(data).hexdigest() != "db2e4ba0b0d2f722092e904f6f37cbb66603f7c53ccfc51226e8fd40c2d22651":
    raise SystemExit("The verified proof differs from the deterministic reference")
print(len(data), "bytes, verified and byte-identical")
PY
