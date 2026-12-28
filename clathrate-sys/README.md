# clathrate-sys

For basic random bytes and integer sampling, start with
[`clathrate-rng`](../clathrate-rng/README.md). Use this crate directly for
isolated generator state, configurable policies, and `rand_core` adapters.
It connects the [core](../clathrate-core/README.md) to OS randomness, optional
additional sources, protected memory and reseed policies.

| Use case | API | Failure behavior |
| --- | --- | --- |
| Shared bytes | `global_fill` | Returns `Result` |
| Shared typed values | `GlobalClathrateRbg` with `RbgRngExt` | Returns `Result` |
| Isolated state | `ClathrateRbg256` | Construction and generation can fail |
| Infallible adapter | `GlobalClathrateRng` | Can panic on failure |

Prefer fallible APIs. Discard output on error. The default page-lock policy
is best effort; `strict_hybrid` changes source requirements, **not** page
locking or the need to trust the OS.

- [Isolated Rust generator](../docs/guides.md#isolated-rust-generator)
- [Configuration, reseeding and concurrency](../docs/guides.md)
- [Platform coverage and features](../docs/reference.md)
- [Fork and VM limitations](../docs/security.md#fork-and-restore)

`rand-core` is enabled by default. XDRBG-512 is a separate research variant,
not an automatic upgrade from XDRBG-256.

[Documentation](../docs/README.md) · [Apache-2.0](../LICENSE)
