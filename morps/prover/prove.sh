#!/usr/bin/env bash
# Reproduce the final clear fold from two native SHA3-256 decisions.
set -euo pipefail
case "$#:${1:-}" in
    0:|1:--prepare-only) ;;
    *) echo "Usage: $0 [--prepare-only]" >&2; exit 2 ;;
esac
here=$(cd "$(dirname "$0")" && pwd)
pin=24c2a228ae79e6d1f4c6eea8fb42041ca237f69b
repo=${MORPS_REPO:-https://github.com/idealgroup/MORPS.git}
mkdir -p "$here/build"
work=$(mktemp -d "$here/build/run.XXXXXXXX")
echo "Patched checkout $work/MORPS"
git clone --no-checkout "$repo" "$work/MORPS"
cd "$work/MORPS"
git checkout --detach "$pin"
git apply --check "$here/sha256-clear.patch"
git apply --index "$here/sha256-clear.patch"
test "$(git write-tree)" = "$(cat "$here/patched-tree")"
if [[ ${1:-} == --prepare-only ]]; then exit 0; fi

export RAYON_NUM_THREADS=${RAYON_NUM_THREADS:-1}
cargo run --locked --profile check-release -p morps-snark --example emit_fixtures -- --fold-inputs
cargo run --locked --profile check-release -p morps-snark --example emit_fixtures --features sha256-clear
PYTHONPATH=python python3 "$here/verify.py"
echo "Final proof $PWD/python/fixtures/clear-sha256/clear.morpsp"
