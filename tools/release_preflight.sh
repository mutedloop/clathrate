#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 mutedloop
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail
cd "$(dirname "$0")/.."
repo="$PWD"
mkdir -p target
stage=$(mktemp -d "$repo/target/release-preflight.XXXXXX")
crates=(clathrate-core clathrate-sys clathrate-rng)
notices=(LICENSE NOTICE THIRD_PARTY_NOTICES.md)

cp Cargo.toml Cargo.lock "$stage/"
mkdir "$stage/clathrate-ffi"
cp -R clathrate-ffi/Cargo.toml clathrate-ffi/src "$stage/clathrate-ffi/"
for crate in "${crates[@]}"; do
    files=$(cargo package --locked --allow-dirty --list -p "$crate")
    while IFS= read -r file; do
        case "$file" in
            .cargo_vcs_info.json|Cargo.lock|Cargo.toml.orig) continue ;;
        esac
        dest="$stage/$crate/$file"
        mkdir -p "$(dirname "$dest")"
        cp "$crate/$file" "$dest"
    done <<< "$files"
    cp "${notices[@]}" "$stage/$crate/"
done

cd "$stage"
patches=()
for crate in "${crates[@]}"; do
    id=$(cargo pkgid --locked -p "$crate")
    version=${id##*#}
    cargo package --allow-dirty --target-dir "$stage/target" -p "$crate" \
        ${patches[@]+"${patches[@]}"}
    package="$stage/target/package/$crate-$version"
    for notice in "${notices[@]}"; do
        tar -xOf "$package.crate" "$crate-$version/$notice" | cmp "$repo/$notice" -
    done
    patches+=(--config "patch.crates-io.$crate.path=\"target/package/$crate-$version\"")
done
printf 'Verified packages (not published): %s/target/package\n' "$stage"
