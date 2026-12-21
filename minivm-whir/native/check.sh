#!/usr/bin/env bash
# Use the upstream executable unchanged, including its framed --stdio verifier.
set -euo pipefail
cd "$(dirname "$0")"/..
rev=ecc6baa906e4ae1cce35506ce0c68b438fdf2cf8
repo=${BCH_VERIFIERS_DIR:-$PWD/build/bch}
if [[ ! -d "$repo" ]]; then
    git init -q "$repo"
    git -C "$repo" fetch --depth 1 https://github.com/mr-zwets/bch-zk-verifiers.git "$rev"
fi
src=$PWD/build/native
mkdir -p "$src"
git -C "$repo" archive "$rev" stark/minivm-v2/prover | tar -x -C "$src" --strip-components=3

case "${1:-}" in
    "")
        # No grinding needed to verify the existing fixtures.
        rustc --edition=2021 -A dead_code "$src/src/main.rs" -o "$src/verify"
        export MINIVM_NATIVE="$src/verify"
        ;;
    --regenerate)
        cargo build --offline --release --manifest-path "$src/Cargo.toml"
        export MINIVM_NATIVE="$src/target/release/minivm-v2-prover"
        for name in rollup fib fib-alt; do
            opts=()
            if [[ "$name" == fib-alt ]]; then opts=(--zk-seed 42); fi
            "$MINIVM_NATIVE" prove --program "${name%-alt}" "${opts[@]}" \
                --out "$src/$name.bin" --json "$src/$name.json"
            cmp "$src/$name.bin" "fixtures/$name.bin"
        done
        ;;
    *) echo "usage: bash native/check.sh [--regenerate]" >&2; exit 2 ;;
esac
python3 tools/test_minivm.py
