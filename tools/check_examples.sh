#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 mutedloop
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
cargo build --locked -p clathrate-rng -p clathrate-sys -p clathrate-ffi
cargo run --locked -p clathrate-rng --example quickstart
cargo run --locked -p clathrate-rng --example isolated
lib="$CARGO_TARGET_DIR/debug"
deps=(-L "dependency=$lib/deps")
for dir in "$lib"/build/*/*/out; do
    if [[ -d "$dir" ]]; then
        deps+=(-L "dependency=$dir")
    fi
done
for guide in README.md docs/guides.md docs/book/cookbook.md; do
    rustdoc --test --edition 2024 "$guide" "${deps[@]}" \
        --extern "clathrate_rng=$lib/libclathrate_rng.rlib" \
        --extern "clathrate_sys=$lib/libclathrate_sys.rlib"
done

demo=$(mktemp -d "$CARGO_TARGET_DIR/doc-demo.XXXXXX")
trap 'rm -f "$demo/demo.c" "$demo/demo" "$demo/demo-cpp"; rmdir "$demo"' EXIT
awk '/^```c$/ {copy=1; next} /^```$/ {copy=0} copy' README.md > "$demo/demo.c"
flags=(-Iclathrate-ffi/include -L"$lib" -lclathrate "-Wl,-rpath,$lib")
cc -std=c11 "$demo/demo.c" "${flags[@]}" -o "$demo/demo"
"$demo/demo"
c++ -std=c++17 -x c++ "$demo/demo.c" "${flags[@]}" -o "$demo/demo-cpp"
"$demo/demo-cpp"
