# Interpreting the benchmarks

[Documentation](README.md) / Performance

The historical baseline used an Apple M3 Pro. For a 64-byte request, the
shared XDRBG-256 pool took a median **354.2 ns**, compared with **840.9 ns**
for `getentropy` on that host. A buffered generator and an OS call do
different work. These figures are neither a portability nor a security claim.

| 64-byte request, Apple M3 Pro | Historical median | Work measured |
| --- | ---: | --- |
| XDRBG-256 core | 329.0 ns | Already seeded, caller-supplied seed |
| Isolated Clathrate XDRBG-256 | 349.7 ns | Already initialized, protected state |
| Shared Clathrate XDRBG-256 pool | 354.2 ns | Already initialized, pooled state |
| OS `getentropy` | 840.9 ns | Direct OS call |

## Choose a comparison

- For small requests, compare latency at the same byte count.
- For parallel work, match worker lifetime, thread count and reseed policy.
  A pool, a shared mutex and one engine per thread have different costs.
- For short-lived processes, include initialization rather than using only
  steady-state throughput.

```sh
# Check the benchmark harness without collecting a baseline.
cargo test --locked -p clathrate-sys --bench rbg_vs_os
# Collect a full Criterion run.
cargo bench --locked -p clathrate-sys --bench rbg_vs_os
# Compare only these four 64-byte cases on your own host.
cargo bench --locked -p clathrate-sys --bench rbg_vs_os -- \
  'pqc_seed_and_bulk_generation/(Xdrbg256_core|ClathrateRbg256_vaulted|GlobalClathrateRbg_sharded|OS_fill_entropy_syscall)/64$'
```

One run is not a reproduction of the full campaign. See the
[performance report](PERFORMANCE_BASELINE_S7_REPORT.md) for repetitions,
uncertainty, memory measurements and separate default-reseed runs.

## Compare public APIs on your host

Run the isolated [comparison tool](../tools/randomness-bench/Cargo.toml).
It does not add dependencies to any distributed Clathrate crate:

```sh
cargo run --locked --release --manifest-path tools/randomness-bench/Cargo.toml \
  --target-dir target/randomness-bench
```

The comparison covers Clathrate's shared pool (`clathrate_rng::fill`),
`rand`'s buffered, thread-local `ThreadRng`, and `getrandom::fill`.
For each API and byte count (64 and 4,096), the tool reports two medians
over 31 fresh processes:

- **First request:** measures the first call inside the process, including
  lazy generator or backend initialization and `rand::rng()` acquisition,
  but not process startup or buffer allocation.
- **Steady state:** times 10,000 calls with the same buffer after warmup.
  `ThreadRng` reuses its acquired handle. Clathrate and `getrandom` use
  their ordinary public fill functions. All use default reseeding behavior.

The cases run on one thread, and API order rotates between samples. Run in
release mode on an idle machine and record the host, OS, and Rust toolchain
alongside results. Small requests below timer resolution are noisy, which
is why steady state is timed in batches. The APIs do different work; a
latency difference is not a security comparison. These measurements do not
replace the historical S7 baseline above.
