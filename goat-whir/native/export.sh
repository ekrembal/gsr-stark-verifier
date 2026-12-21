#!/usr/bin/env bash
# Build the unmodified reference and the proof/logging portion of GOAT's Keccak test.
set -euo pipefail
cd "$(dirname "$0")"/..
rev=82a7b505b668038704ef90ddca1bed2191863d14
repo=${GOAT_DIR:-$PWD/build/goat}
if [[ ! -d "$repo" ]]; then
    git clone --no-checkout https://github.com/GOATNetwork/bitcoin-stark-verifier.git "$repo"
fi
src=build/oracle/src
mkdir -p "$src"
for module in pruned reference stark; do
    git -C "$repo" show "$rev:whir-gc/src/$module.rs" > "$src/$module.rs"
done
# Keep the upstream types, prover, native verifier and extraction of transcript
# constants. The circuit backend and its gigabyte-scale tests are unnecessary.
git -C "$repo" show "$rev:whir-gc/tests/keccak_stark.rs" |
    sed -n '/^use p3_air::/,/^fn params(/p' |
    sed '/^use garbled_snark_verifier/d; /^use whir_gc/d; /^fn params(/d' > "$src/main.rs"
cat native/export.rs >> "$src/main.rs"
cp native/Cargo.toml build/oracle/
cp native/Cargo.lock build/oracle/
cargo run --locked --release --manifest-path build/oracle/Cargo.toml -- "$@"
