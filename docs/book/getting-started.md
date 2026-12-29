# Getting started

Clathrate is an experimental randomness library with explicit error handling
and configurable source health and reseeding policies. Use it to evaluate
those controls, not for production cryptography. It relies on a trustworthy
operating system. Read the [security limits] before integrating it.

## Run the Rust quickstart

In an existing Rust application with Rust 1.87 or newer:

```sh
cargo add clathrate-rng
```

Follow the [installation instructions] for a complete example. If you already
have a source checkout, you can also run the example from the repository root:

```sh
cargo run --locked -p clathrate-rng --example quickstart
```

The example generates 32 bytes and rolls a die without logging the bytes.

## Choose an interface

| Need | Start here |
| --- | --- |
| Checked bytes and inclusive `u64` sampling | [Rust cookbook](cookbook.md) |
| Isolated state, configurable policies, and `rand_core` adapters | [System crate] |
| C or C++ integration | [C interface and CMake] |
| Embedded Rust with caller-supplied seed material | [Core crate] |
| Use Clathrate from JavaScript | [Browser WASM quickstart] |
| WASI targets | [Platform and feature reference] |

See [benchmark methodology] for performance trade-offs and the
[assurance index] for evidence and open review items.

[security limits]: https://github.com/mutedloop/clathrate/blob/main/docs/security.md
[installation instructions]: https://github.com/mutedloop/clathrate#rust
[System crate]: https://github.com/mutedloop/clathrate/tree/main/clathrate-sys
[C interface and CMake]: https://github.com/mutedloop/clathrate/tree/main/clathrate-ffi#cmake
[Core crate]: https://github.com/mutedloop/clathrate/tree/main/clathrate-core
[Browser WASM quickstart]: https://github.com/mutedloop/clathrate/tree/main/examples/browser-wasm
[Platform and feature reference]: https://github.com/mutedloop/clathrate/blob/main/docs/reference.md
[benchmark methodology]: https://github.com/mutedloop/clathrate/blob/main/docs/performance.md
[assurance index]: https://github.com/mutedloop/clathrate/tree/main/docs/assurance
