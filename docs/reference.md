# Build and platform reference

[Documentation](README.md) / Reference

Use stable Rust 1.87 or later. The [workspace manifest](../Cargo.toml)
specifies edition 2024. Use a checkout and local path dependencies as in the
[quick start](../README.md#rust); no registry publication is assumed.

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
| macOS ARM64 | Native tests on Apple M3 Pro | Other machines and OS versions |
| Linux / Android | OS hooks in source; Linux CI configured | Native qualification and live VM restore |
| Windows | OS hooks in source; MSVC CI configured | Native qualification |
| WASI Preview 2 | Workspace cross-check | Runtime behavior |
| Browser WASM | Cross-check with `wasm-js` | Browser integration and runtime behavior |
| Cortex-M4F | Core cross-check | Actual device, source quality and lifecycle |

The [CI workflow](../.github/workflows/ci.yml) describes intended checks,
not observed results. See the [implementation report](IMPLEMENTATION_ASSURANCE_S5_REPORT.md)
for exact tools, feature combinations and unsupported paths.
