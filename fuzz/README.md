# Out-of-workspace C `leancrypto` differential & fuzzing harness

[Documentation](../docs/README.md) / Differential fuzzing (`#5`)

This directory is an **isolated Cargo workspace** (`[workspace]` in [`Cargo.toml`](./Cargo.toml),
`publish = false`) so that [`libfuzzer-sys`](https://crates.io/crates/libfuzzer-sys) and `cc`
never enter the root [`Cargo.toml`](../Cargo.toml) or [`Cargo.lock`](../Cargo.lock).

It compiles Stephan Müller's [`smuellerdd/leancrypto`](https://github.com/smuellerdd/leancrypto)
portable C sponge and `XDRBG` implementation from source and executes it side-by-side against
[`clathrate-core`](../clathrate-core/README.md). Running these checks does not certify either
implementation or resolve external cryptographic review (`RB-05`).

## Pinned `leancrypto` provenance

[`build.rs`](./build.rs) enforces SHA-256 verification before compiling any C source (matching the
commit already cited in [`CONFORMANCE_S2_REPORT.md`](../docs/CONFORMANCE_S2_REPORT.md) and
[`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md)):

| Artifact | Value |
| --- | --- |
| Upstream repository | `https://github.com/smuellerdd/leancrypto` |
| Pinned commit | `ae226383c45583ce0718c584a3cba69340ac4aad` |
| Archive URL | `https://codeload.github.com/smuellerDD/leancrypto/tar.gz/ae226383c45583ce0718c584a3cba69340ac4aad` |
| Archive SHA-256 | `a311ef4dc7a3dc38312804f9b20b068b1cdf53981930ce75dc58299a5c489f8d` |
| `drng/src/xdrbg.c` | `3519491dd61f0178dc3e340de5e530ecae33e1632dee9b29ce06ee98afb8d924` |
| `drng/api/lc_xdrbg.h` | `bba86692d649ebdad2e5f2a9a5370a1337d947ed4d129a75854df17d81b47c28` |
| `drng/src/xdrbg256.c` | `e539b6deded75fa5b2b9d03174a206af4a9b2fef837b84e416cbe58c3f3fd030` |
| `drng/src/xdrbg512.c` | `8ca204b2d714cff43682826a1242499236ab957920fe4689c0ebe8302d235359` |
| `hash/src/sha3_c.c` | `78ad399edc770b21c76a55e36a70d9a9cb9000e8a1102605974cbed2e019c0e6` |

By default, [`build.rs`](./build.rs) downloads and caches the archive under gitignored
`target/leancrypto-cache/`. Before compiling, [`build.rs`](./build.rs) SHA-256-verifies all `91`
transitive C source files, `.in` templates, and headers in `PINNED_SOURCE_DIGESTS` and copies only
those verified files into an isolated staging directory under `OUT_DIR`. For offline or air-gapped
environments, point `LEANCRYPTO_SRC_DIR` to an extracted checkout of commit
`ae226383c45583ce0718c584a3cba69340ac4aad` (all `91` file-level SHA-256 checks still run
fail-closed). When `-Zsanitizer=address` (or `CLATHRATE_FUZZ_C_ASAN=1`) is active, [`build.rs`](./build.rs)
also compiles the C `leancrypto` and shim objects with `-fsanitize=fuzzer-no-link` coverage
instrumentation and, on upstream LLVM `clang` / `gcc` (such as Linux CI; Apple Xcode `clang`
emits an Apple-private ASan version symbol incompatible with `rustc`'s upstream LLVM ASan
runtime), `-fsanitize=address`.

## Differential targets & characterized behaviors

Shared oracle logic lives in [`src/lib.rs`](./src/lib.rs) over the in-place C shim in
[`c_shim/lc_diff_shim.h`](./c_shim/lc_diff_shim.h) and [`c_shim/lc_diff_shim.c`](./c_shim/lc_diff_shim.c):

1. **`sponges_chunked`** ([`fuzz_targets/sponges_chunked.rs`](./fuzz_targets/sponges_chunked.rs)):
   - Compares `Sha3_512`, `Shake256`, and non-FIPS `Shake512` across arbitrary chunked `absorb`
     schedules (including `0`-byte chunks and `72 B` / `136 B` rate boundaries) and multi-call
     chunked `squeeze` schedules against both streaming and one-shot C `leancrypto`.
2. **`xdrbg_single_chunk`** ([`fuzz_targets/xdrbg_single_chunk.rs`](./fuzz_targets/xdrbg_single_chunk.rs)):
   - Compares `Xdrbg256` and `Xdrbg512` across `instantiate` -> repeated `reseed` -> single-chunk
     `generate` (`1 <= |dest| <= maxout`, `0 <= |alpha| <= 84`), verifying exact byte-for-byte
     output parity and post-transcript follow-up output equivalence (`XdrbgCore::v` remains
     private), plus unseeded and overlong `|alpha| > 84` error parity.
3. **`xdrbg_multichunk_alpha`** ([`fuzz_targets/xdrbg_multichunk_alpha.rs`](./fuzz_targets/xdrbg_multichunk_alpha.rs)):
   - Characterizes multi-chunk `generate` (`|dest| > maxout`: `> 344 B` for `Xdrbg256`, `> 304 B`
     for `Xdrbg512`):
     - **`|alpha| == 0`**: exact byte-for-byte output parity across all chunks and identical
       subsequent follow-up draws.
     - **`1 <= |alpha| <= 84`**: exact match on chunk `0` (`[..maxout]`); `clathrate-core`
       monolithic `generate` matches decomposed C `leancrypto` calls passing `alpha` on chunk `0`
       and `&[]` on continuation chunks `i >= 1`, whereas C `leancrypto` `lc_rng_generate` matches
       decomposed `clathrate-core` calls repeating `alpha` on every sub-chunk (verified both via
       C `state->v` export and subsequent `64 B` / `128 B` follow-up draws).
   - [`tests/differential_conformance.rs`](./tests/differential_conformance.rs) also verifies on
     both `Xdrbg256` and `Xdrbg512` that for `0`-byte `generate(&mut [], alpha)`,
     `clathrate-core` ratchets `V` per ToSC 2024 Algorithm 2 (`l = 0`), whereas `leancrypto`'s
     `lc_xdrbg_drng_generate` (`while (outlen)`) returns `0` without advancing `state->v`.

## Reproduce locally

### 1. Deterministic boundary & 2,000-seed suite (stable Rust)

```sh
cargo test --manifest-path fuzz/Cargo.toml --locked --release
cargo clippy --manifest-path fuzz/Cargo.toml --all-targets --locked -- -D warnings
```

### 2. Coverage-guided `libFuzzer` + `AddressSanitizer` campaigns

With [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) and a current nightly toolchain
(`CC=clang` enables `-fsanitize=fuzzer-no-link` coverage on the C objects across platforms, plus
C `-fsanitize=address` when `clang` is upstream LLVM rather than Apple Xcode `clang`):

```sh
CC=clang CLATHRATE_FUZZ_C_ASAN=1 cargo +nightly fuzz run --fuzz-dir fuzz sponges_chunked -- -runs=50000
CC=clang CLATHRATE_FUZZ_C_ASAN=1 cargo +nightly fuzz run --fuzz-dir fuzz xdrbg_single_chunk -- -runs=50000
CC=clang CLATHRATE_FUZZ_C_ASAN=1 cargo +nightly fuzz run --fuzz-dir fuzz xdrbg_multichunk_alpha -- -runs=50000
```

Or directly via `cargo build` (without installing `cargo-fuzz`), substituting your host target
triple (e.g., `x86_64-unknown-linux-gnu` or `aarch64-apple-darwin`):

```sh
HOST_TRIPLE="$(rustc -vV | awk '/^host:/ {print $2}')"
for tgt in sponges_chunked xdrbg_single_chunk xdrbg_multichunk_alpha; do
  mkdir -p "target/fuzz-corpus/$tgt"
  CC=clang CLATHRATE_FUZZ_C_ASAN=1 RUSTC_BOOTSTRAP=1 \
    RUSTFLAGS="-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 -Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table -Cllvm-args=-sanitizer-coverage-trace-compares -Zsanitizer=address" \
    cargo build --manifest-path fuzz/Cargo.toml --locked --release --target "$HOST_TRIPLE" --bin "$tgt"
  ASAN_OPTIONS=detect_leaks=0 "./fuzz/target/$HOST_TRIPLE/release/$tgt" \
    "target/fuzz-corpus/$tgt" -runs=25000
done
```
