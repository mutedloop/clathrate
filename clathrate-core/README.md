# clathrate-core

Use this crate when you **provide the seed material and manage reseeding**.
It does not fetch randomness from the OS. For a desktop or server application,
start with [clathrate-sys](../clathrate-sys/README.md) instead.

The core uses `no_std`, forbids unsafe Rust and needs no heap. It includes
XDRBG state machines, SHA3-512 conditioning, source health checks and integer
sampling. The optional `rand-core` feature implements `rand_core` 0.10 traits;
it does not add an entropy source.

## Integrate on an embedded target

1. Identify a trusted source and establish its entropy and restart behavior.
   A device identifier or fixed test vector is not a seed.
2. Create `Xdrbg256::new_unseeded()` and call `instantiate` with fresh seed
   material. Personalization is optional and does not replace entropy.
3. Check every result from `generate`, `reseed` and sampling operations.
   Do not reuse state copied across boots. Plan for source failure and reset.
4. Validate on the actual device. A successful cross-build checks compilation only.

```sh
rustup target add thumbv7em-none-eabihf
cargo check --locked -p clathrate-core --target thumbv7em-none-eabihf
```

See [core API source](src/lib.rs), [conformance tests](tests/cryptographic_conformance.rs)
and [security assumptions](../docs/security.md). XDRBG-512 is experimental
and uses a non-FIPS XOF.

[Documentation](../docs/README.md) · [Apache-2.0](../LICENSE)
