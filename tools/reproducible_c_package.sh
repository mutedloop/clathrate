#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 mutedloop
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail
export LC_ALL=C TZ=UTC
umask 022

manifest() (
    cd "$1"
    test -f include/clathrate.h
    test -f lib/libclathrate.so
    test -f lib/cmake/Clathrate/ClathrateConfig.cmake
    for notice in LICENSE NOTICE THIRD_PARTY_NOTICES.md; do
        test -f "share/Clathrate/$notice"
    done
    if [[ -n $(find . ! -type f ! -type d -print -quit) ]]; then
        echo "Unexpected non-regular package entry" >&2
        exit 1
    fi
    find . -type f -print0 | sort -z | xargs -0 sha256sum
)

verify() {
    local actual
    actual=$(manifest "$1/package") || {
        echo "Invalid package layout: $1/package" >&2
        return 1
    }
    diff -u "$1/SHA256SUMS" - <<< "$actual"
}

if [[ $# == 2 && $1 == verify ]]; then
    verify "$2"
    exit
fi
if [[ $# != 0 ]]; then
    echo "Usage: $0 [verify ARTIFACT_DIRECTORY]" >&2
    exit 2
fi
if [[ $(uname -sm) != 'Linux x86_64' ]]; then
    echo "The two-build check requires native Linux x86_64" >&2
    exit 1
fi

cd "$(dirname "$0")/.."
toolchain=1.87.0
target=x86_64-unknown-linux-gnu
revision=$(git rev-parse HEAD)
export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=$(git show -s --format=%ct "$revision")
mkdir -p target
stage=$(mktemp -d "$PWD/target/repro-c.XXXXXX")
artifact="$stage/artifact"
mkdir "$artifact"
common_flags="-C linker=/usr/bin/cc"

for run in first second; do
    src="$stage/$run"
    mkdir "$src"
    git archive "$revision" | tar -xf - -C "$src"
    (
        cd "$src"
        unset CARGO_ENCODED_RUSTFLAGS
        export RUSTFLAGS="$common_flags --remap-path-prefix=$src=/clathrate"
        cargo "+$toolchain" build --locked --release --target "$target" \
            --target-dir target -p clathrate-ffi
        cmake -S clathrate-ffi -B target/cmake \
            -DCMAKE_C_COMPILER=/usr/bin/cc \
            -DCMAKE_INSTALL_LIBDIR=lib -DCMAKE_INSTALL_INCLUDEDIR=include \
            -DCMAKE_INSTALL_DATADIR=share \
            -DCLATHRATE_ARTIFACT_DIR="$src/target/$target/release"
        cmake --install target/cmake --prefix "$src/package"
    )
    manifest "$src/package" > "$stage/$run.sha256"
done

diff -u "$stage/first.sha256" "$stage/second.sha256"
mv "$stage/first/package" "$artifact/package"
cp "$stage/first.sha256" "$artifact/SHA256SUMS"
{
    printf 'revision=%s\ntarget=%s\nprofile=release\nsource_date_epoch=%s\n' \
        "$revision" "$target" "$SOURCE_DATE_EPOCH"
    printf 'rustflags=%s --remap-path-prefix=<checkout>=/clathrate\n' "$common_flags"
    printf 'github_run_id=%s\ngithub_run_attempt=%s\nrunner_image=%s\nrunner_image_version=%s\n' \
        "${GITHUB_RUN_ID:-local}" "${GITHUB_RUN_ATTEMPT:-local}" \
        "${ImageOS:-unknown}" "${ImageVersion:-unknown}"
    git show "$revision:Cargo.lock" | sha256sum | sed 's/  -$/  Cargo.lock/'
    rustc "+$toolchain" -vV
    cargo "+$toolchain" -V
    /usr/bin/cc --version
    ld --version
    cmake --version
    uname -sm
    cat /etc/os-release
} > "$artifact/BUILD-INFO.txt"

verify "$artifact"
cp "$artifact/SHA256SUMS" "$stage/second/SHA256SUMS"
printf '\n/* modified verification fixture */\n' >> "$stage/second/package/include/clathrate.h"
if verify "$stage/second" > "$stage/modified.diff"; then
    echo "Modified package unexpectedly passed verification" >&2
    exit 1
fi
grep -q '^+.*  ./include/clathrate.h$' "$stage/modified.diff"

cmake -S "$stage/first/clathrate-ffi/examples/cmake" -B "$stage/consumer" \
    -DCMAKE_PREFIX_PATH="$artifact/package" -DCMAKE_C_COMPILER=/usr/bin/cc
cmake --build "$stage/consumer"
ctest --test-dir "$stage/consumer" --output-on-failure
printf 'Identical package payloads; modified fixture rejected: %s\n' "$artifact"
