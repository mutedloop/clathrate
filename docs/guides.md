# Integrating Clathrate

[Documentation](README.md) / Integration

Start with the [Rust setup](../README.md#rust) for `clathrate-rng`.
The quickstart uses the shared generator and needs no configuration. The
examples below use the advanced `clathrate-sys` API instead. To try them
in your application, run:

```sh
cargo add clathrate-sys
```

These examples evaluate the API; they are not production deployment
recommendations.

## Shared or isolated state

Use `clathrate_rng::random_bytes` or `clathrate_rng::fill` for a simple
checked byte request. These wrap `clathrate_sys::global_fill` and use the
same pool of four generators. Creating another `GlobalClathrateRbg` value
does **not** create another pool.

Choose an isolated engine when you need your own reseed policy, independent
state ownership or explicit control over initialization. This does not give
you an independent entropy source.

## Isolated Rust generator

From the repository root, try a forced reseed with
`cargo run --locked -p clathrate-rng --example isolated`. To set up an isolated
generator that uses the default reseed policy instead:

```rust
use clathrate_sys::{ClathrateRbg256, ClathrateRbgConfig, ClathrateRbgError};

fn main() -> Result<(), ClathrateRbgError> {
    let mut generator = ClathrateRbg256::new(ClathrateRbgConfig::default())?;
    let mut bytes = [0_u8; 32];
    generator.generate(&mut bytes, b"example/request")?;
    Ok(())
}
```

`new` initializes the engine immediately. `new_lazy` defers seeding until
needed, so successful construction does not establish source availability.
The second argument is optional context, not entropy. Pass `&[]` if unused.
Keep it at or below 84 bytes. For multi-chunk requests with nonempty context,
Clathrate applies context only to the first chunk; do not assume identical
streams across implementations.

### Configure reseeding and memory

- **Ordinary requests:** `generate` checks call, byte and time limits.
  The default time interval is 300 seconds, checked on request, not by a timer thread.
- **Fresh input before a request:** `generate_pr` forces a reseed. It costs
  an extra collection and can fail if healthy sources are unavailable.
- **Require locked memory:** set `lock_policy` to `LockPolicy::Strict` and
  handle allocation or locking failure. The default is `BestEffort`.
- **Require multiple contributors:** `ClathrateRbgConfig::strict_hybrid()`
  requires two healthy sources including a physical source. This is separate
  from memory locking. See [what the policy cannot guarantee](security.md).

### Credit only the OS (Rust opt-in)

In a source checkout that includes the OS-credit-only policy, use
`ClathrateRbg256::new_lazy_os_credit_only(ClathrateRbgConfig::default())`
for an isolated generator. The first generation or explicit reseed collects
seed material. Healthy jitter, hardware RNG, and custom inputs may be mixed,
but none counts toward seed eligibility. If the trusted OS source cannot
provide enough input, the request fails. This constructor requires the
default source quorum and rejects `strict_hybrid()` configurations.

The published `0.1.0` API, existing constructors, global generator, and C
ABI are unchanged. This mode still trusts the OS and does not implement the
[qualified strict hybrid proposal](assurance/ENTROPY_POLICY_PROPOSAL.md).

## Numbers and ranges

With the facade, `clathrate_rng::range(1..=6)` samples an inclusive `u64`
range and returns an error for an empty range. With `clathrate-sys`:

Use a checked uniform sampler rather than taking the remainder of a raw word.
For a positive bound, the upper endpoint is excluded.

```rust
use clathrate_sys::{ClathrateRbgError, GlobalClathrateRbg, RbgRngExt};

fn main() -> Result<(), ClathrateRbgError> {
    let index = GlobalClathrateRbg.try_uniform_u64(6)?;
    assert!(index < 6);
    Ok(())
}
```

Validate that a collection is nonempty first: the Rust helper returns zero
for a zero bound, which is not a valid index into an empty collection.

## Handling failure

**Discard the full output on any error.** A failure can occur before a
buffer is touched. Do not assume it has been cleared or use old contents.

| Condition | Response |
| --- | --- |
| Invalid argument or oversized context | Correct the caller before retrying. |
| Memory protection failure | Check host limits and policy. Do not silently relax a strict requirement. |
| Entropy, health or quorum failure | Stop the operation and investigate source availability. Do not substitute a fixed seed. |
| Generator state or pool failure | Stop using the affected state and surface the error. |

Return the Rust `Result` or check for `CLATHRATE_OK` in C. The infallible
Rust adapters can panic. The direct-return C helpers and liboqs callback
can abort. See the [C status definitions](../clathrate-ffi/include/clathrate.h).

## Threads and processes

Use the shared pool from multiple threads or give each worker its own
engine. A global reseed visits shards sequentially and can partially succeed;
it is not a synchronization barrier. Serialize every operation on a C handle,
including destruction. Never overlap input and output buffers.

Read [fork and restore](security.md#fork-and-restore) before deploying
worker processes or restoring saved state.
