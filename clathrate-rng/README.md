# clathrate-rng

Generate random bytes or sample an inclusive integer range in Rust with
explicit error handling. This crate uses the shared Clathrate generator
and requires Rust 1.87 or newer.

**Experimental. Not recommended for production cryptography.**
Clathrate relies on a trustworthy OS. Read the
[security limits](https://github.com/mutedloop/clathrate/blob/main/docs/security.md)
before evaluating it.

From the repository root:

```sh
cargo run --locked -p clathrate-rng --example quickstart
```

Use `random_bytes::<N>()` for an array, `fill(&mut buffer)` for existing
storage, or `range(1..=6)` for an inclusive `u64` sample. If `fill` fails,
discard the entire buffer.

Use [`clathrate-sys`](https://github.com/mutedloop/clathrate/tree/main/clathrate-sys)
directly for isolated state, configurable policies, and `rand_core` adapters.
This facade is not published to crates.io; see the
[repository quickstart](https://github.com/mutedloop/clathrate#rust) for setup.
