# Clathrate

[![CI](https://github.com/mutedloop/clathrate/actions/workflows/ci.yml/badge.svg)](https://github.com/mutedloop/clathrate/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Status: Experimental](https://img.shields.io/badge/status-experimental-orange.svg)](docs/security.md)

Clathrate is a Rust library for generating random bytes and sampling numbers.
It provides a system-backed generator, a C interface and a `no_std` core for
applications that supply their own seed material. It runs inside your process
without a background service.

> **Experimental. Not recommended for production cryptography.**
> The system-backed generator relies on a trustworthy operating system.
> Local tests do not establish the entropy of CPU timing noise, protection
> against a compromised OS or safe recovery after a VM restore. Independent
> cryptographic review is pending. [Read the security limits](docs/security.md).

[Documentation](docs/README.md) · [API guide](docs/guides.md) · [Test evidence](docs/assurance/README.md) · [Report a vulnerability](SECURITY.md)

## Try it locally

Use **Rust 1.87 or newer** with Cargo. Run the commands from the root of a
source checkout. The examples fill a buffer and exit successfully without
printing its contents.

### Rust

For an application next to the checkout, add this to its `Cargo.toml`:

```toml
[dependencies]
clathrate-sys = { path = "../clathrate/clathrate-sys" }
```

Put this in the application's `src/main.rs` and run `cargo run` there:

```rust
use clathrate_sys::{ClathrateRbgError, global_fill};

fn main() -> Result<(), ClathrateRbgError> {
    let mut bytes = [0_u8; 32];
    global_fill(&mut bytes)?;
    Ok(())
}
```

`global_fill` uses a shared XDRBG-256 generator pool. If it fails, discard
the entire buffer. For separate state or explicit reseeding, see the
[Rust integration guide](docs/guides.md#isolated-rust-generator).

### C and C++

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

## Choose an interface

| I need to... | Start with |
| --- | --- |
| Fill a byte buffer and handle errors | `clathrate_sys::global_fill` or `clathrate_fill` |
| Sample a number in a range | [Checked sampling](docs/guides.md#numbers-and-ranges) |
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
