# Rust cookbook

These examples are for evaluation. Clathrate relies on a trustworthy OS
and is not recommended for production cryptography.

## Fill existing storage and report failures

```rust
fn main() -> Result<(), clathrate_rng::Error> {
    let mut bytes = [0; 32];
    clathrate_rng::fill(&mut bytes)?;
    println!("Generated {} bytes.", bytes.len());
    Ok(())
}
```

Discard the whole buffer on failure, even if it looks unchanged. For a
new array, use `clathrate_rng::random_bytes::<32>()`; it does not return
an array on error.

## Sample an inclusive range

```rust
fn main() -> Result<(), clathrate_rng::Error> {
    let roll = clathrate_rng::range(1..=6)?;
    assert!((1..=6).contains(&roll));
    Ok(())
}
```

The API uses `u64`. Empty ranges return an error, and a singleton returns
its only value without using the generator.

## Shuffle with a fallible API

Add `clathrate-sys` as a direct dependency for its extension trait:

```rust
use clathrate_sys::{ClathrateRbgError, GlobalClathrateRbg, RbgRngExt};

fn main() -> Result<(), ClathrateRbgError> {
    let mut cards = [1, 2, 3, 4];
    GlobalClathrateRbg.try_shuffle(&mut cards)?;
    Ok(())
}
```

A failure can leave the slice partly shuffled. If you need to keep the
original intact, shuffle a copy and use it only after success.
