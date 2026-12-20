# Build and platform reference

[Documentation](README.md) / Reference

Use stable Rust 1.87 or later (verified in CI under `rustc 1.87.0` and current
stable). The [workspace manifest](../Cargo.toml) specifies edition 2024 and sets
`publish = false` across all three crates while experimental. Use a checkout and
local path dependencies as in the [quick start](../README.md#rust); no registry
publication is assumed.

## Build from the workspace root

```sh
cargo build --workspace --locked
cargo doc --locked --workspace --no-deps --open
cargo build --locked --release -p clathrate-ffi
```

The FFI package is `clathrate-ffi`, but the library name is `clathrate`.
Use [the header](../clathrate-ffi/include/clathrate.h) from the same revision
as the linked library. See [contributor checks](../CONTRIBUTING.md) for test prerequisites.

## Features

| Package | Defaults | Optional integration |
| --- | --- | --- |
| `clathrate-core` | No default features | `rand-core` for `rand_core` 0.10 traits |
| `clathrate-sys` | `rand-core` | `wasm-js` for browser randomness |
| `clathrate-ffi` | `rand-core` | `wasm-js` forwarded to the system crate |

Use `--no-default-features` on the selected package to check it without
default trait integration. This does not turn the system crate into `no_std`.

## Platform evidence

| Target | Available evidence | What remains unverified |
| --- | --- | --- |
| macOS ARM64 | Local campaign on Apple M3 Pro; macOS CI (Clippy and workspace tests) | Other hardware and OS versions |
| Linux x86_64 / Android | Ubuntu CI (debug, release, no-default-features, C/C++ ABI, AddressSanitizer, Valgrind Timecop) | Android runtime, hardware seed instructions, kernel page flags and live VM restore |
| Windows x86_64 | Windows MSVC CI (Clippy, `61` workspace tests including `ProcessPrng`, `VirtualLock`, `QPC`, and MSVC `cl.exe` C11/C++17/C++20 `staticlib` & DLL ABI consumers) | Multi-host hardware qualification and Windows ASan |
| WASI Preview 2 | Ubuntu CI workspace Clippy cross-check | WASI runtime behavior |
| Browser WASM | Ubuntu CI Clippy cross-check with `wasm-js` | Browser integration and runtime behavior |
| Cortex-M4F | Ubuntu CI core Clippy cross-check | Actual device execution, source quality and lifecycle |

The [CI workflow](../.github/workflows/ci.yml) runs these automated checks on
Linux, macOS and Windows GitHub-hosted runners. CI execution does not establish
physical entropy, live VM snapshot recovery or multi-architecture hardware
qualification; see the [implementation report](IMPLEMENTATION_ASSURANCE_S5_REPORT.md)
and [security limits](security.md).
