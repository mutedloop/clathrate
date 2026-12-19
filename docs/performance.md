# Interpreting the benchmarks

[Documentation](README.md) / Performance

The historical baseline used an Apple M3 Pro. For a 64-byte request, the
shared XDRBG-256 pool took a median **354.2 ns**, compared with **840.9 ns**
for `getentropy` on that host. A buffered generator and an OS call do
different work. These figures are neither a portability nor a security claim.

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
```

One run is not a reproduction of the full campaign. See the
[performance report](PERFORMANCE_BASELINE_S7_REPORT.md) for repetitions,
uncertainty, memory measurements and separate default-reseed runs.
