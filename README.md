# Clathrate

[![CI](https://github.com/mutedloop/clathrate/actions/workflows/ci.yml/badge.svg)](https://github.com/mutedloop/clathrate/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Status: Experimental](https://img.shields.io/badge/status-experimental-orange.svg)](docs/security.md)

Clathrate gives Rust applications explicit error handling for random bytes
and integer sampling. Use it to evaluate configurable source health checks,
reseeding policies, or isolated generator state. It runs in your process
and also offers a C API and a `no_std` core.

> **Experimental. Not recommended for production cryptography.**
> The system-backed generator relies on a trustworthy operating system.
> Local tests do not establish the entropy of CPU timing noise, protection
> against a compromised OS or safe recovery after a VM restore. Independent
> cryptographic review is pending. [Read the security limits](docs/security.md).

[Documentation](docs/README.md) · [API guide](docs/guides.md) · [Test evidence](docs/assurance/README.md) · [Report a vulnerability](SECURITY.md)

## Rust

With **Rust 1.87 or newer**, run this from the root of a checkout:

```sh
cargo run --locked -p clathrate-rng --example quickstart
```

The [quickstart](clathrate-rng/examples/quickstart.rs) generates 32 bytes
and rolls a die without printing the bytes. To try the API in an existing
application next to the checkout, run this from your application:

```sh
cargo add --path ../clathrate/clathrate-rng
```

Then put this in your application's `src/main.rs` and run `cargo run` there:

```rust
fn main() -> Result<(), clathrate_rng::Error> {
    let bytes = clathrate_rng::random_bytes::<32>()?;
    let roll = clathrate_rng::range(1..=6)?;
    println!("Generated {} bytes; rolled {roll}.", bytes.len());
    Ok(())
}
```

`clathrate-rng` is not published to crates.io. For separate state or explicit
reseeding, try the [isolated generator example](clathrate-rng/examples/isolated.rs)
or read the [integration guide](docs/guides.md#isolated-rust-generator).

## C and C++

From the checkout root, run `mkdir -p target` and save this as `target/demo.c`.
It needs only the
[public header](clathrate-ffi/include/clathrate.h) and Clathrate, not liboqs.

```c
#include "clathrate.h"

int main(void) {
    uint8_t bytes[32];
    if (clathrate_fill(bytes, sizeof bytes) != CLATHRATE_OK) {
        return 1;
    }
    return 0;
}
```

Build and run on macOS or Linux with a C11 compiler:

```sh
cargo build --locked --release -p clathrate-ffi
cc -std=c11 -Iclathrate-ffi/include target/demo.c -Ltarget/release \
  -lclathrate -Wl,-rpath,"$PWD/target/release" -o target/demo
./target/demo
```

For C++ use `target/demo.cpp` and `c++ -std=c++17` instead. See the
[C interface guide](clathrate-ffi/README.md) for handles and callbacks.

## When to choose Clathrate

Use `rand` for general-purpose random values and distributions, or `getrandom`
when you need bytes directly from the operating system. Evaluate Clathrate
when you want an in-process generator with configurable source and reseed
policies. Those controls don't replace the need for a trustworthy OS or
make Clathrate a production cryptography recommendation.

## Choose an interface

| I need to... | Start with |
| --- | --- |
| Fill a byte buffer and handle errors | `clathrate_rng::fill` or `clathrate_fill` (C) |
| Sample a number in a range | `clathrate_rng::range` or [advanced sampling](docs/guides.md#numbers-and-ranges) |
| Own generator state and reseed it | [System crate](clathrate-sys/README.md) |
| Supply entropy on an embedded target | [Core crate](clathrate-core/README.md) |
| Call from C, C++ or liboqs | [FFI crate](clathrate-ffi/README.md) |

## How it works

```text
OS randomness + available additional sources
                    |
           source health checks
                    |
          SHA3-512 conditioning
                    |
       XDRBG-256 generator state
                    |
         bytes or sampled values
```

This is the system-backed path. The core can also be used directly.
The separate XDRBG-512 variant uses a nonstandard SHAKE512 construction
and is intended for research. Neither variant is a validated FIPS module.

## Explore further

- [Architecture and terminology](docs/architecture.md)
- [Platforms, features and build commands](docs/reference.md)
- [Performance and measurement limits](docs/performance.md)
- [Contributing and running tests](CONTRIBUTING.md)
- [Changes](CHANGELOG.md)

## License and attribution

Copyright 2026 mutedloop. Original Clathrate code and documentation are
licensed under [Apache-2.0](LICENSE). See [NOTICE](NOTICE) and
[third-party notices](THIRD_PARTY_NOTICES.md) for attribution and test data.
