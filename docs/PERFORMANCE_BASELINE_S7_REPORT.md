# Sprint 7 reproducible performance & footprint baseline report

This report documents the Sprint 7 (`S7`) performance and memory/binary footprint baseline for
[`clathrate`](../README.md) (`clathrate-core`, `clathrate-sys`, and `clathrate-ffi`) on Apple M3 Pro
(`Mac15,6`, `aarch64-apple-darwin`, macOS `27.2.1`).

No production source files, C headers, or dependency manifests ([`Cargo.toml`](../Cargo.toml),
[`Cargo.lock`](../Cargo.lock)) were modified in Sprint 7. Reproducible harnesses and automated
fail-closed campaign verification reside in:
* [`clathrate-sys/benches/rbg_vs_os.rs`](../clathrate-sys/benches/rbg_vs_os.rs) (`96` `#![forbid(unsafe_code)]` Criterion benchmarks across `9` groups + panic-safe `PersistentBarrierPool` self-test)
* [`clathrate-sys/tests/performance_and_footprint.rs`](../clathrate-sys/tests/performance_and_footprint.rs) (`4` `#![forbid(unsafe_code)]` tests + runtime layout/vault exporter + pool panic/deadlock & `--self-test` gates)
* [`tools/s7_perf_runner.py`](../tools/s7_perf_runner.py) (`PYTHONOPTIMIZE=2`-safe 3-run orchestrator, C11 ABI / Mach RSS / Mach-O section probe, `--verify-existing` auditor, and `24`-case `--self-test` negative regression suite)

> **Critical Security & Evidentiary Boundaries**:
> 1. **Performance results do not establish security strength**: Throughput, latency, thread scaling,
>    and small binary size say nothing about cryptographic unpredictability, side-channel resistance,
>    or entropy quality. Sprint 4 limitations (`ENT-01` unestablished jitter credit; `COND-02`
>    compromised-OS resistance unverified) remain open release blockers.
> 2. **Measured values vs analytical estimates**: Every table below explicitly distinguishes
>    **direct empirical measurements on `Mac15,6`** from **analytical calculations or cross-platform
>    estimates** (such as `Keccak-f[1600]` byte-per-permutation bounds or `4 KiB`-page Linux vault
>    estimates).
> 3. **Variant separation**: `Xdrbg256` / `ClathrateRbg256` (`SHAKE256`, FIPS 202) and `Xdrbg512` /
>    `ClathrateRbg512` (`SHAKE512`, non-FIPS `leancrypto` extension) are measured and reported on
>    separate rows throughout.

---

## 1. Host Environment, Build Settings & Measurement Protocol

* **Host Hardware & OS**: Apple MacBook Pro `Mac15,6`, Apple M3 Pro (`12` physical cores = `6` performance + `6` efficiency cores), `36 GiB` unified RAM (`38,654,705,664` B), OS page size `_SC_PAGESIZE = 16,384` B (`16 KiB`), macOS `27.2.1` (`26B131`, Darwin `aarch64`).
* **Toolchains & Lockfile**: `rustc 1.100.1 (20ddd0171 2026-11-25)` / LLVM `23.1.5`, `Apple clang 21.0.0 (clang-2100.5.3.3)`, `Cargo.lock` SHA-256 `4946b2d0c6a9442b4346f944fa6aa7adc1e63f46ac2429bb4a36ca78cc24b238` (portable Rust `Keccak-f[1600]`, default `--release`/`bench` `opt-level = 3`, **no** target-specific `-C target-cpu=native` or ARMv8.2-SHA3 intrinsics).
* **Full Criterion Statistical Protocol (Never `--quick` for Published Comparisons)**:
  - Initial smoke check (`00_initial_unmodified_quick.txt`) ran `cargo bench --locked -p clathrate-sys --bench rbg_vs_os -- --quick` (`2` sample points/benchmark) solely to verify baseline harness operation.
  - Primary baseline comparisons come from **`3` independent full Criterion runs** (`s7_run1`: `201.15 s`, `s7_run2`: `201.21 s`, `s7_run3`: `200.77 s`; total campaign `610.85 s` in `campaign_v2`, `perf_summary.json` SHA-256 `dc2cf1022c5f1b256b80a25a938fe3280db7c4cdf48035eca2c1da967d1586b1`), supplemented by **`3` additional full Criterion runs** of all `23` concurrency benchmarks with strictly equivalent `ClathrateRbgConfig::default()` reseeding (`concurrency_default_reseed_v1`: `s7_run1 = 53.71 s`, `s7_run2 = 53.20 s`, `s7_run3 = 53.01 s`; total `163.06 s`, `perf_summary.json` SHA-256 `872504362ad797dde5a4757f709c9a2954fa2bbd5200e5693b6834c941ed43c6`).
  - Criterion `0.8.2` was configured with `500 ms` warm-up, `1,200 ms` target measurement window, `100,000` bootstrap resamples, `95%` confidence level, and `sample_size = 60` (`30` on the `~1.57 ms` `cold_init_*` benchmarks). Criterion automatically selects `ActualSamplingMode::Linear` (point estimate = OLS `slope`) when varying iteration counts fit within the measurement heuristic and switches to `ActualSamplingMode::Flat` (equal-iteration buckets; point estimate = sample `mean`) for multi-millisecond benchmarks: across the `288` primary series in `campaign_v2`, **`255` series used `Linear (60)`**, **`9` series used `Linear (30)`**, and **`24` series used `Flat (60)`** (in `concurrency_default_reseed_v1`'s `69` series: **`57` `Linear (60)`** and **`12` `Flat (60)`**).
  - `tools/s7_perf_runner.py --verify-existing` enforces live `Cargo.lock` SHA-256 matching, full per-benchmark Criterion stdout blocks (`Warming up`, `Collecting`, `Analyzing`, `time:`, and `thrpt:` where applicable) across all `96` (`23` for concurrency supplement) benchmarks, `sample.json`+warmup lower bounds and `1,800 s` timeout / `4x + 60 s` plausibility upper bounds on per-run elapsed times, exact sample counts (rejecting 2-sample `--quick` spoofing), `95%` confidence levels on both `mean`/`median` and `Linear` `slope`, analytic `mean`/`median`/`std_dev`/OLS `slope`/`tukey.json` quartile-fence recomputation directly from `sample.json`, and independent arithmetic invariants on Mach RSS, locked vault counts, C11 iteration counts, `min <= median <= max`, and C11 dead-stripped consumer deltas.
  - **Recorded Campaign Log**: `campaign_v1` (`2,308` preserved files) completed all `3` Criterion runs and aborted in the post-run `.rlib` lookup due to Cargo `1.100` `build-dir` output paths before `--message-format=json` artifact resolution was added; `campaign_v2` (`2,310` preserved files) executed end-to-end without interruption, and `concurrency_default_reseed_v1` (`556` preserved files) added `3` full runs of `multithreaded_8t_ml_kem_64b` and `thread_scaling_persistent_64b` under `ClathrateRbgConfig::default()` (`S7-V5`).

---

## 2. Small-Request Latency, C11 ABI Overhead & Typed RNG Helpers

Values show the **median of 3 full Criterion runs**, `[min_run .. max_run]` across the 3 OS processes, inter-run coefficient of variation (`CoV %`), and the **within-run 95% bootstrap CI** of the median run.

### 2.1 Single-Thread Request Latency (`1 B` to `4,096 B`)

| Size | `Xdrbg256` Core (`clathrate-core`) | `ClathrateRbg256` Vaulted (`default`) | `GlobalClathrateRbg` (`4`-Shard Pool) | `Xdrbg512` Core (Non-FIPS) | `ClathrateRbg512` Vaulted (Non-FIPS) | `OsPlatform` `getentropy(2)` |
| ---: | --- | --- | --- | --- | --- | --- |
| **`1 B`** | `307.30 ns` `[303.7..310.8]` (`CoV 1.15%`, CI `[305.9, 309.1]`) | `322.92 ns` `[321.5..337.6]` (`CoV 2.73%`, CI `[322.2, 323.6]`) | `329.24 ns` `[327.6..332.0]` (`CoV 0.67%`, CI `[328.3, 330.3]`) | `746.40 ns` `[737.1..761.8]` (`CoV 1.67%`) | `927.49 ns` `[925.9..938.4]` (`CoV 0.73%`) | `657.17 ns` `[617.0..657.6]` (`CoV 3.63%`) |
| **`32 B`** (`ML-KEM` encaps) | `317.40 ns` `[316.4..318.3]` (`CoV 0.29%`, CI `[317.0, 317.8]`) | `345.92 ns` `[332.6..361.5]` (`CoV 4.18%`, CI `[336.4, 364.8]`) | **`340.56 ns`** `[339.5..360.7]` (`CoV 3.44%`, CI `[339.9, 341.4]`) | `907.91 ns` `[899.8..909.7]` (`CoV 0.58%`) | `1,082.51 ns` `[1,068.7..1,089.8]` (`CoV 0.99%`) | `836.81 ns` `[806.7..858.6]` (`CoV 3.13%`) |
| **`64 B`** (`ML-KEM` keygen) | `329.03 ns` `[328.1..331.0]` (`CoV 0.45%`, CI `[328.7, 329.4]`) | `349.73 ns` `[346.1..354.9]` (`CoV 1.26%`, CI `[347.7, 352.1]`) | **`354.23 ns`** `[352.1..355.7]` (`CoV 0.51%`, CI `[353.3, 355.2]`) | `918.48 ns` `[910.0..927.4]` (`CoV 0.94%`) | `1,108.65 ns` `[1,089.6..1,112.7]` (`CoV 1.12%`) | `840.86 ns` `[809.7..845.2]` (`CoV 2.33%`) |
| **`96 B`** (`SLH-DSA` keygen) | `485.60 ns` `[485.0..503.5]` (`CoV 2.14%`, CI `[485.2, 486.1]`) | `500.93 ns` `[497.6..502.3]` (`CoV 0.48%`, CI `[500.4, 501.5]`) | `507.77 ns` `[505.4..518.2]` (`CoV 1.34%`, CI `[506.6, 509.2]`) | `1,075.95 ns` `[1,071.2..1,084.2]` (`CoV 0.61%`) | `1,244.48 ns` `[1,237.2..1,248.3]` (`CoV 0.45%`) | `845.56 ns` `[830.6..846.6]` (`CoV 1.07%`) |
| **`344 B`** (`Xdrbg256` max chunk) | `739.58 ns` (`443.58 MiB/s`, `CoV 0.13%`) | `755.44 ns` (`434.27 MiB/s`, `CoV 0.46%`) | `762.90 ns` (`430.02 MiB/s`, `CoV 0.26%`) | `2,346.63 ns` (`139.80 MiB/s`, `CoV 1.17%`) | `2,522.74 ns` (`130.04 MiB/s`, `CoV 0.68%`) | `1,720.43 ns` (`190.69 MiB/s`, `2` syscalls) |
| **`4,096 B`** (`4 KiB`) | `8.830 µs` (`442.41 MiB/s`, `CoV 0.10%`) | `8.767 µs` (`445.56 MiB/s`, `CoV 0.16%`) | `8.784 µs` (`444.70 MiB/s`, `CoV 0.52%`) | `19.802 µs` (`197.26 MiB/s`, `CoV 1.39%`) | `19.845 µs` (`196.84 MiB/s`, `CoV 0.71%`) | `13.871 µs` (`281.62 MiB/s`, `16` syscalls) |

**Measured Layer Overhead Insights**:
* **Vault + Fork/Context + Shard Guard Overhead (`Xdrbg256`)**: Adding `OsPlatform::execution_context_token()` (`getpid` + atomic `atfork` epoch), `monotonic_seconds()`, `mach_continuous_time()` ambient `alpha`, `read_volatile` canary verification, and TLS `Mutex::try_lock` adds **`+20.70 ns`** (`ClathrateRbg256`) to **`+25.20 ns`** (`GlobalClathrateRbg`) on a `64 B` request (`2.37x` faster than `getentropy(2)` at `64 B` and `2.46x` faster at `32 B`).
* **Why `ClathrateRbg512` Adds `~175–190 ns` Over `Xdrbg512_core` on Small Calls**: `build_ambient_alpha` supplies `32 B` when `alpha` is empty. For `Xdrbg256` (`r = 136 B`), `64 + 32 + 1 = 97 B <= 136 B` stays in `1` absorb permutation; for `Xdrbg512` (`r = 72 B`), `128 + 32 + 1 = 161 B > 144 B` crosses the second `72 B` sponge block boundary, adding exactly `1` `Keccak-f[1600]` permutation (`~150 ns`).

### 2.2 C11 ABI (`staticlib`) Call Latency & Typed RNG Helpers

| Interface / Helper | Measured Latency (Median `[Min .. Max]`) | Comparison / Analytical Note |
| --- | --- | --- |
| C11 `clathrate_fill(buf, 32)` (`200k` iters x `3` procs) | **`341.25 ns`** `[339.83 .. 343.20 ns]` | Separate `clock_gettime` C11 process harness yields latency comparable to Rust Criterion `GlobalClathrateRbg` `32 B` (`340.56 ns`; separate harnesses, not an in-process differential) |
| C11 `clathrate_fill(buf, 64)` (`200k` iters x `3` procs) | **`353.56 ns`** `[352.88 .. 356.03 ns]` | Comparable to Rust Criterion `GlobalClathrateRbg` `64 B` (`354.23 ns`) across separate process runs |
| C11 `clathrate_oqs_randombytes(buf, 64)` (`liboqs` callback) | **`353.61 ns`** `[353.38 .. 353.78 ns]` | Indistinguishable from `clathrate_fill(buf, 64)` within run-to-run variance |
| C11 `clathrate_generate(h256, buf, 64, NULL, 0)` | **`346.80 ns`** `[346.78 .. 348.73 ns]` | Comparable to Rust Criterion `ClathrateRbg256` `64 B` (`349.73 ns`) |
| C11 `clathrate_generate(h512, buf, 64, NULL, 0)` (non-FIPS) | **`1,089.54 ns`** `[1,088.57 .. 1,091.39 ns]` | Comparable to Rust Criterion `ClathrateRbg512` `64 B` (`1,108.65 ns`) |
| Rust `GlobalClathrateRng.u64()` | **`336.16 ns`** `[329.73 .. 336.46 ns]` (`CoV 1.14%`) | `1` ratcheted `8 B` XDRBG draw per call (no buffering of unused secret bytes) |
| Rust `GlobalClathrateRng.uniform_u64(1_000_003)` | **`334.38 ns`** `[331.34 .. 334.49 ns]` (`CoV 0.54%`) | **Analytical**: rejection prob `< 5.5e-14` (`1.000x` draws); **Measured**: `0.995x` `u64()` |
| Rust `GlobalClathrateRng.uniform_u64((1 << 63) + 1)` | **`675.55 ns`** `[670.21 .. 682.63 ns]` (`CoV 0.92%`) | **Analytical**: worst-case Lemire bound `t/2^64 ≈ 0.5 -> E[draws] = 2.000`; **Measured**: **`2.010x`** `u64()` |
| Rust `GlobalClathrateRng.f64_01()` | **`330.93 ns`** `[329.04 .. 333.82 ns]` (`CoV 0.73%`) | Divisionless `(word >> 11) as f64 * 2^-53` |

---

## 3. Asymptotic Sponge Ceiling & Bulk Throughput (`64 KiB` & `1 MiB`)

| Benchmark (`60` Samples x `3` Runs) | Measured Time (Median `[Min .. Max]`) | Measured Throughput (`MiB/s`) | Analytical Bound / Policy Comparison |
| --- | --- | --- | --- |
| `Shake256_squeeze_64k` (`r = 136 B`, raw XOF) | `96.94 µs` `[96.91 .. 117.66 µs]` (**`CoV 11.53%`**) | **`644.72 MiB/s`** | Portable Rust `Keccak-f[1600]` ceiling (`~201 ns` / permutation on Runs 2 & 3; Run 1 exhibited `117.66 µs` transient scheduling/DVFS variance — see note below) |
| `Shake512_squeeze_64k` (`r = 72 B`, non-FIPS XOF) | `155.59 µs` `[155.42 .. 158.91 µs]` (`CoV 1.26%`) | **`401.71 MiB/s`** | Analytical rate ratio `72/136 * 644.72 = 341.3 MiB/s` (tighter inner copy loop achieves `401.7 MiB/s`) |
| `Sha3_512_absorb_64k` (`r = 72 B`, conditioner hash) | `258.39 µs` `[252.93 .. 258.63 µs]` (`CoV 1.26%`) | **`241.88 MiB/s`** | Absorbs `911` `72 B` blocks (`~284 ns` / block with lane XOR) |
| `Xdrbg256_core_64KiB` | `140.82 µs` `[140.27 .. 141.32 µs]` (`CoV 0.38%`) | **`443.83 MiB/s`** | **Analytical** squeeze ceiling `344/408 * 644.72 = 543.6 MiB/s`; fast-key-erasure state copy + zeroize = `18.3%` overhead |
| `Xdrbg512_core_64KiB` (non-FIPS) | `310.39 µs` `[310.15 .. 310.80 µs]` (`CoV 0.11%`) | **`201.36 MiB/s`** | `7` permutations (`2` absorb + `5..6` squeeze) per `304 B` chunk (`43.4 B`/perm) |
| `ClathrateRbg256_steady_no_autoreseed_1MiB` | `2.2234 ms` `[2.2204 .. 2.2269 ms]` (`CoV 0.14%`, `Flat-60`) | **`449.77 MiB/s`** | Pure vaulted `1 MiB` (`3,049` fast-key-erasure `344 B` ratchets) |
| `ClathrateRbg256_default_64MiB_policy_1MiB` | `2.2268 ms` `[2.2196 .. 2.2328 ms]` (`CoV 0.30%`, `Flat-60`) | **`449.08 MiB/s`** | Triggers live auto-reseed every `64` calls: **Analytical** `15.15 µs / 64 = +0.24 µs/MiB` (`~0.01%`); **Measured** `[2.2196..2.2328 ms]` overlaps steady `[2.2204..2.2269 ms]`, confirming `64 MiB` auto-reseed overhead is smaller than run-to-run measurement noise |
| `ClathrateRbg512_steady_no_autoreseed_1MiB` (non-FIPS) | `4.9699 ms` `[4.9332 .. 4.9964 ms]` (`CoV 0.64%`, `Flat-60`) | **`201.21 MiB/s`** | Vaulted `XDRBG-512` `1 MiB` (`3,450` `304 B` ratchets) |
| `OS_fill_entropy_syscall_1MiB` (`getentropy(2)`) | `3.5785 ms` `[3.5748 .. 3.6737 ms]` (`CoV 1.55%`, `Flat-60`) | **`279.45 MiB/s`** | macOS `getentropy(2)` caps each syscall at `256 B` (`4,096` syscalls / `MiB`); `ClathrateRbg256` is **`1.61x` faster** |

* **`Shake256_squeeze_64k` Variance Qualification (`S7-V4`)**: Unlike the other `95` benchmarks in `campaign_v2`, `Shake256_squeeze_64k` (`2nd` benchmark executed in each run) recorded `117.66 µs` on `s7_run1` (`531.21 MiB/s`) before settling at `96.94 µs` on `s7_run2` and `96.91 µs` on `s7_run3` (`644.72` / `644.90 MiB/s`), producing an `11.53%` inter-run `CoV` consistent with initial macOS P/E-core placement or DVFS boost ramp-up early in `s7_run1`. All three run values are retained without outlier removal.

---

## 4. Lifecycle Costs: Initialization, Reseeding, Prediction Resistance & Health Gates

### 4.1 Measured Lifecycle & Health-Monitor Timings

| Operation (`lifecycle_init_reseed_pr` & `health_and_conditioning*`) | Measured Time (Median `[Min .. Max]`) | CoV % | 95% Bootstrap CI (Median Run) | What Is Executed |
| --- | --- | ---: | --- | --- |
| `core_Xdrbg256_instantiate_48b` | **`265.82 ns`** `[263.43 .. 267.81 ns]` | `0.83%` | `[264.13, 268.23 ns]` | `1` `Shake256` absorb+squeeze (`64 B` state) |
| `core_Xdrbg512_instantiate_96b` (non-FIPS) | **`662.23 ns`** `[658.41 .. 669.42 ns]` | `0.84%` | `[661.34, 663.30 ns]` | `Shake512` `2`-block absorb + `2`-block squeeze (`128 B` state) |
| `core_Xdrbg256_reseed_32b` | **`325.03 ns`** `[323.42 .. 329.46 ns]` | `0.96%` | `[324.50, 325.70 ns]` | `Shake256(V \|\| seed \|\| alpha \|\| tag)` |
| `core_Xdrbg512_reseed_64b` (non-FIPS) | **`994.77 ns`** `[960.70 .. 1,051.47 ns]` | `4.57%` | `[963.94, 1,048.91 ns]` | `Shake512(V \|\| seed \|\| alpha \|\| tag)` (`3` absorb + `2` squeeze perms) |
| `cutoff_calc_HealthConfig_os_u8_7500mbit` | **`2.73 µs`** `[2.73 .. 2.76 µs]` | `0.70%` | `[2.72, 2.74 µs]` | One-time `u128` binomial APT cutoff sweep (`W = 512, H = 7.5 b`) |
| `cutoff_calc_HealthConfig_jitter_u64_500mbit` | **`7.72 µs`** `[7.71 .. 8.10 µs]` | `2.85%` | `[7.69, 7.74 µs]` | One-time `u128` binomial APT cutoff sweep (`W = 512, H = 0.5 b`) |
| `cutoff_calc_HealthConfig_binary_1000mbit` | **`12.36 µs`** `[12.36 .. 12.41 µs]` | `0.23%` | `[12.33, 12.39 µs]` | One-time `u128` binomial APT cutoff sweep (`W = 1,024, H = 1.0 b`) |
| `online_Sp90bHealthMonitor_64x_u8` | **`178.29 ns`** (`2.79 ns/B`, `342.3 MiB/s`) | `0.34%` | `[177.93, 178.73 ns]` | `64` continuous `RCT + APT` `U8` sample checks |
| `online_Sp90bHealthMonitor_8x_u64` | **`19.84 ns`** (`2.48 ns/u64`, `3.08 GiB/s`) | `0.71%` | `[19.81, 19.87 ns]` | `8` continuous `RCT + APT` `U64` sample checks |
| `startup_gate_MonitoredSource_1024_u8_inmem` | **`3.21 µs`** `[3.20 .. 3.21 µs]` | `0.11%` | `[3.20, 3.21 µs]` | Pure `1,024`-sample startup state machine (`0` syscalls) |
| `conditioner_xdrbg256_reseed_2sources` | **`1.79 µs`** `[1.78 .. 1.86 µs]` | `2.43%` | `[1.78, 1.79 µs]` | Pure 2-source framing + `SHA3-512` + `Xdrbg256::reseed` (`0` syscalls) |
| `conditioner_xdrbg512_reseed_2sources` (non-FIPS) | **`3.39 µs`** `[3.34 .. 3.41 µs]` | `1.09%` | `[3.38, 3.40 µs]` | Pure 2-source framing + 2-block `SHA3-512` + `Xdrbg512::reseed` |
| `raw_CpuJitterSource_pull_64b_8words` | **`11.87 µs`** `[11.75 .. 11.88 µs]` | `0.63%` | `[11.84, 11.91 µs]` | `8` `u64` jitter words (`512` subrounds = `12,288` L1 hops + `1,024` timer reads) |
| `vault_ClathrateRbg256_new_lazy` | **`17.70 µs`** `[17.56 .. 17.82 µs]` | `0.74%` | `[17.58, 17.86 µs]` | `mmap`+`mlock(16 KiB)` + `2` cutoff sweeps (`10.45 µs`) + `4 KiB` alloc + `munmap` |
| `warm_reseed_ClathrateRbg256_default` | **`15.15 µs`** `[15.06 .. 15.44 µs]` | `1.28%` | `[15.06, 15.24 µs]` | `64 B` OS + `8`-word jitter (`Round 0` sweeps all sources) + `SHA3-512` + `reseed` |
| `warm_reseed_ClathrateRbg256_strict_hybrid` | **`15.42 µs`** `[15.23 .. 15.55 µs]` | `1.03%` | `[15.38, 15.45 µs]` | Identical Round `0` work to `default` when both OS & jitter are healthy |
| `warm_reseed_ClathrateRbg512_default` (non-FIPS) | **`17.95 µs`** `[17.80 .. 18.34 µs]` | `1.54%` | `[17.91, 18.00 µs]` | Round `0` (`OS + jitter`) + Round `1` (`64 B` OS only; early break skips 2nd jitter!) |
| `warm_reseed_GlobalClathrateRbg_4shards` | **`61.36 µs`** `[60.89 .. 61.73 µs]` | `0.69%` | `[60.94, 61.76 µs]` | Sequential `global_reseed()` across all `4` shards (**Analytical** `4 x 15.15 = 60.60 µs`) |
| `pr_generate_ClathrateRbg256_64b` | **`16.04 µs`** `[15.83 .. 16.18 µs]` | `1.09%` | `[16.02, 16.07 µs]` | SP 800-90C `RBG2` `generate_pr(64 B)` (`warm_reseed` + `generate`) |
| `pr_fill_GlobalClathrateRbg_64b` | **`15.89 µs`** `[15.77 .. 16.01 µs]` | `0.76%` | `[15.87, 15.91 µs]` | Global pool `fill_pr(64 B)` |
| `pr_generate_ClathrateRbg512_64b` (non-FIPS) | **`19.05 µs`** `[19.00 .. 19.06 µs]` | `0.18%` | `[18.96, 19.17 µs]` | `ClathrateRbg512::generate_pr(64 B)` |
| `cold_init_ClathrateRbg256_default` (`30` samples) | **`1.5669 ms`** `[1.5597 .. 1.5680 ms]` | `0.29%` | `[1.5624, 1.5724 ms]` | Full `new` + `1,024` OS & `1,024` jitter startup samples + Round `0` seed + `drop` |
| `cold_init_ClathrateRbg256_strict_hybrid` (`30` samples) | **`1.5710 ms`** `[1.5648 .. 1.5849 ms]` | `0.65%` | `[1.5639, 1.5790 ms]` | Same `1,024`-sample startup gates on both sources |
| `cold_init_ClathrateRbg512_default` (`30` samples, non-FIPS) | **`1.5676 ms`** `[1.5661 .. 1.5680 ms]` | `0.06%` | `[1.5656, 1.5694 ms]` | Same `1,024`-sample startup gates + `+2.8 µs` second OS batch |

### 4.2 Measured vs Analytical Component Reconciliation

* **Cold Initialization (`1.567 ms` measured)**: `EntropyAccumulator::collect_conditioned_seed` runs `ensure_healthy()` on **every** non-quarantined registered source (`OsEntropySource` and `CpuJitterSource`), even under `ClathrateRbgConfig::default()`. Analytical sum = `128 batches x 11.87 µs` (`1,024` `u64` jitter startup words = `1.519 ms`) `+ 17.70 µs` (`new_lazy` `mmap`/`mlock`/cutoffs) `+ 15.15 µs` (`Round 0` seed) `+ ~9.9 µs` (`1,024 B` `getentropy` startup + `observe_sample`) = **`1.562 ms` analytical vs `1.567 ms` measured (`0.3%` agreement)**.
* **Estimated Cost of Hypothetical Zero-OS-Credit Jitter Reseed (Analytical Estimate, Not Production Behavior)**: Because `COND-02` (`S4-F5`) currently credits `OsEntropySource` at `480,000 mbit` in Round `0`, `warm_reseed` pulls only `1` jitter batch (`8` words = `11.87 µs`). If an integrator pairs `OsEntropySource::with_min_entropy_mbit(0)` with `CpuJitterSource` (`500 mbit/u64`), harvesting `320,000 mbit` (`80` batches = `640` words) has an **analytical estimated cost** of `80 x 11.87 µs ≈ 0.95 ms` per reseed (`96 x 11.87 µs ≈ 1.14 ms` for `384,000 mbit` init).

---

## 5. Multi-Core Thread Scaling (`1` to `12` Cores on Apple M3 Pro `6P + 6E`)

### 5.1 Apples-to-Apples Scaling Under Equivalent `ClathrateRbgConfig::default()` Reseeding (`concurrency_default_reseed_v1`)

In `campaign_v2`, `per_thread_ClathrateRbg256` and `single_mutex_ClathrateRbg256` used
`steady_vault_config()` (auto-reseed disabled) whereas `GlobalClathrateRbg` used
`ClathrateRbgConfig::default()` (`1,048,576` call / `64 MiB` auto-reseed limits). To eliminate any
reseed-configuration asymmetry (`S7-V5`), [`rbg_vs_os.rs`](../clathrate-sys/benches/rbg_vs_os.rs)
now configures all RBG concurrency series with `ClathrateRbgConfig::default()`, and
`concurrency_default_reseed_v1` executed `3` full Criterion runs (`69` series) across all `23`
concurrency benchmarks:

| Threads (`T`) | Dedicated `per_thread` `ClathrateRbg256` (`default`, `MiB/s`) | `4`-Shard `GlobalClathrateRbg` (`default`, `MiB/s`) | `1`-Lock `Mutex<ClathrateRbg256>` (`default`, `MiB/s`) | Kernel `getentropy(2)` Syscall (`MiB/s`) | `4`-Shard Speedup vs `1`-Lock / vs `getentropy` |
| :---: | ---: | ---: | ---: | ---: | --- |
| **`1`** | `175.78` `[175.0..175.8]` (`CoV 0.26%`) | **`172.58`** `[171.5..172.9]` (`CoV 0.43%`) | `173.27` `[171.7..173.3]` (`CoV 0.54%`) | `72.44` `[69.6..72.6]` (`CoV 2.40%`) | `1.00x` / **`2.38x`** |
| **`2`** | `340.13` `[338.3..345.4]` (`CoV 1.07%`) | **`339.47`** `[331.9..340.0]` (`CoV 1.35%`) | `119.73` `[119.5..127.1]` (`CoV 3.46%`) | `175.11` `[167.6..175.1]` (`CoV 2.56%`) | **`2.84x`** / **`1.94x`** |
| **`4`** (`= shards`) | `674.84` `[666.0..675.3]` (`CoV 0.78%`) | **`664.35`** `[660.0..664.7]` (`CoV 0.40%`) | `48.97` `[48.5..49.2]` (`CoV 0.76%`) | `160.63` `[156.5..162.7]` (`CoV 1.99%`) | **`13.57x`** / **`4.14x`** |
| **`8`** (`2x` oversub.) | `996.19` `[974.4..1,033.3]` (`CoV 2.95%`) | **`409.84`** `[403.9..415.7]` (`CoV 1.44%`) | `58.87` `[58.4..59.5]` (`CoV 0.96%`, `Flat`) | `101.75` `[99.2..101.8]` (`CoV 1.46%`) | **`6.96x`** / **`4.03x`** |
| **`12`** (`6P + 6E` full) | **`1,172.61`** (`1.15 GiB/s`, `[1,154.9..1,215.4]`, `CoV 2.61%`) | **`316.39`** `[312.8..320.7]` (`CoV 1.24%`) | `66.32` `[66.2..66.6]` (`CoV 0.31%`, `Flat`) | `89.30` `[89.1..89.4]` (`CoV 0.16%`, `Flat`) | **`4.77x`** / **`3.54x`** |

* **Scoped-Thread 8-Thread Group (`multithreaded_8t_ml_kem_64b`, Equivalent `default` Reseed)**: `4_shard_GlobalClathrateRbg` = **`423.68 MiB/s`** (`295.03 µs`, `CoV 2.02%`) vs `single_mutex_ClathrateRbg256` = **`60.08 MiB/s`** (`2.080 ms`, `CoV 0.31%`, `Flat-60`, **`7.05x`**) vs `OS_fill_entropy_syscall` = **`103.01 MiB/s`** (`1.213 ms`, `CoV 0.28%`, **`4.11x`**).
* **Comparison with Preserved Steady (`campaign_v2`) Scaling**: Under `steady_vault_config()` (`campaign_v2`), `per_thread` recorded `173.34` (`1T`), `344.23` (`2T`), `675.17` (`4T`), `1,020.66` (`8T`), and **`1,187.38 MiB/s` (`1.16 GiB/s`)** (`12T`), while `single_mutex` recorded `173.53` (`1T`), `121.53` (`2T`), `49.10` (`4T`), `58.14` (`8T`), and `66.41 MiB/s` (`12T`). Observed 3-run medians between the two separate campaigns differ by `-2.40%` (`8T` `per_thread`: `996.19` `[974.4..1,033.3]` vs `1,020.66` `[1,009.8..1,027.4 MiB/s]`) to `+1.41%` (`1T` `per_thread`), with overlapping run ranges on most rows; because the two campaigns ran in separate OS invocations rather than an interleaved A/B design, these small differences include inter-campaign scheduling variance and do not isolate auto-reseed cost alone.
* **Architectural Guidance (`S7-V5`)**: `GlobalClathrateRbg` (`GLOBAL_POOL_SHARDS = 4`) scales `3.85x` up to `4` concurrent threads (`664.35 MiB/s`) while bounding process-wide `mlock` memory to `4` pages. Above `4` concurrent worker threads, aggregate `GlobalClathrateRbg` throughput steps down (`409.84 MiB/s` at `8T`, `316.39 MiB/s` at `12T`) — a pattern consistent with combined `4`-shard `Mutex` contention, cross-cluster cache-line bouncing, and heterogeneous `6P + 6E` core barrier scheduling on M3 Pro (these factors were not instrumented separately), whereas unshared per-thread `ClathrateRbg256` handles scale to **`1,172.61 MiB/s` (`1.15 GiB/s`)** with default reseeding (`1,187.38 MiB/s` = `1.16 GiB/s` without auto-reseed).

---

## 6. Memory & Binary Footprint (Measured vs Analytical)

### 6.1 In-Process Rust `size_of<T>()` Layouts, Vault Pages & Kernel `MACH_TASK_BASIC_INFO` RSS

`size_of::<T>()` values below report **compile-time Rust struct memory layouts** (not peak call-stack frame depth during execution):

| Component / Metric | Measured on `Mac15,6` (`aarch64-apple-darwin`, `16 KiB` Pages) | Analytical / Cross-Platform Note |
| --- | --- | --- |
| `Sha3_512` / `Shake256` / `Shake512` (`size_of`) | **`216 B`** struct layout (`align = 8 B`, `0 B` heap) | `25 x 8 = 200 B` state + `pos` + `squeezing` flag |
| `Xdrbg256` / `Xdrbg512` (`clathrate-core` `size_of`) | **`104 B`** / **`168 B`** struct layout (`align = 8 B`, `0 B` heap) | `64 B` / `128 B` state `V` + counters/limits + `instantiated` |
| `Sp90bHealthMonitor` / `EntropyAccumulator` (`size_of`) | **`152 B`** / **`232 B`** struct layout (`align = 8 B`, `0 B` heap) | Zero heap allocation across `clathrate-core` |
| `VaultedDrbg<Xdrbg256>` / `VaultedDrbg<Xdrbg512>` (`size_of`) | **`144 B`** / **`208 B`** payload inside `SecurePageBox` | Plus `8 B` `LIVE_CANARY` inside dedicated `mmap` page |
| `ClathrateRbg256` / `ClathrateRbg512` handle (`size_of`) | **`624 B`** struct layout (`GlobalClathrateRbg` / `GlobalClathrateRng` = **`0 B` ZST**) | Owns `SecurePageBox` + `SourceBundle` |
| `SecurePageBox` (`PageProtectionStatus`) per engine | **`16,384 B` (`16.00 KiB`)** `mmap` + `mlock=true` (`32` live vaults measured = **`524,288 B`**, `32/32` locked) | **Calculated 4-shard global pool**: `4 x 16,384 B = 65,536 B` (`64.00 KiB`) on `16 KiB`-page macOS ARM64; **analytical estimate** on `4 KiB`-page Linux `x86_64` = `4,096 B` (`4.00 KiB`) per vault (`16.00 KiB` for 4 shards) |
| `CpuJitterSource` scratchpad heap per engine | **`4,096 B` (`4.00 KiB`)** (`Box<[u64; 512]>`) | Zeroed on `Drop` |
| **Mach Kernel `resident_size` Delta (`64` Live C11 Handles, `3` Trials)** | **`1,376,256 B`** (`2` trials) to **`1,392,640 B`** (`1` trial) = **`21,504 B` (`21.00 KiB`) median RSS / handle** | Decomposes into `16.00 KiB` `mlock` vault page + `4.00 KiB` jitter scratchpad + `1.00 KiB` allocator/`ClathrateHandle` metadata |

### 6.2 Compiled Binary & Mach-O Section Footprint (`aarch64-apple-darwin`)

| Artifact / Profile | Total File Bytes | Stripped Bytes | Mach-O `__TEXT,__text` (Code) | Notes |
| --- | ---: | ---: | ---: | --- |
| `#![no_std]` `clathrate-core` `.o` (`--no-default-features`, `opt-level=3`) | `38,152 B` (`.o`) / `349,376 B` (`.rlib`) | — | **`19,116 B` (`18.67 KiB`)** | `+ 1,136 B` (`1.11 KiB`) `__TEXT,__const` rodata (Mach-O relocatable `.o` sections) |
| `#![no_std]` `clathrate-core` `.o` (`opt-level="z"`, `codegen-units=1`, `panic="abort"`) | `31,440 B` (`.o`) / `310,760 B` (`.rlib`) | — | **`8,504 B` (`8.30 KiB`)** | `+ 1,432 B` (`1.40 KiB`) `__TEXT,__const` = **`9,936 B` (`9.70 KiB`) selected `aarch64` Mach-O `.o` code+const sections** (not a linked MCU Flash/ROM image) |
| `libclathrate.dylib` (`clathrate-ffi --release` default) | `510,720 B` (`498.75 KiB`) | `403,248 B` (`393.80 KiB` / `403.2 kB`) | **`278,440 B` (`271.91 KiB`)** | Includes Rust `std` panic/thread/mutex runtime |
| `libclathrate.dylib` (`opt-level="z"`, `lto="fat"`, `cgu=1`, `panic="abort"`, `strip="symbols"`) | `353,776 B` (`345.48 KiB`) | `353,792 B` (`345.50 KiB` / `353.8 kB`) | **`242,152 B` (`236.48 KiB`)** | Full C11 dynamic library with `std` runtime (`strip -x` rewrites symbol table `+16 B`) |
| `libclathrate.a` (`staticlib`, unlinked archive with `std` `.o` members) | `19,163,968 B` (`18.28 MiB`) | — | Linked with `-Wl,-dead_strip` below | Raw `.a` bundles unreferenced Rust `std` objects; dead-stripped consumer delta below reflects actual linked cost |
| C11 `empty_main` (`clang -O3 -Wl,-dead_strip`, no `clathrate`) | `16,840 B` | `16,832 B` | `8 B` | Baseline Mach-O C11 executable |
| C11 `global_fill_only` (`+ libclathrate.a -Wl,-dead_strip`) | `531,968 B` | `393,080 B` (**`+376,248 B`** delta) | `253,608 B` (**`+253,600 B`** delta) | Net linked cost including Rust `std` sync/unwind runtime |
| C11 `full_handles_256_and_512` (`+ libclathrate.a -Wl,-dead_strip`) | `553,112 B` | `410,144 B` (**`+393,312 B`** delta) | `267,880 B` (**`+267,872 B`** delta) | Adding isolated `256`+`512` handles + `generate_pr` + `liboqs` adds only **`+14,272 B` (`+13.94 KiB`)** of `__text` over `clathrate_fill` |

---

## 7. Reproducibility & Preserved Audit Bundle (`5,176` Verified Files)

Session `files/s7_audit_bundle/SHA256SUMS.txt` (SHA-256
`810a5c2b0487a92b25205885f21464ac659682793c899efbfc604c2a58338a3e`) pins all **`5,176`**
preserved artifacts (`1` `host_hardware_profile.txt`, `1` `00_initial_unmodified_quick.txt`,
`2,308` preserved partial `campaign_v1/` files, `2,310` untouched primary `campaign_v2/` files,
and `556` default-reseed concurrency `concurrency_default_reseed_v1/` files):

```sh
# 1. Fast smoke check (2-sample Criterion quick mode — NOT for published comparisons)
cargo bench --locked -p clathrate-sys --bench rbg_vs_os -- --quick

# 2. Fast Rust type-layout, vault-page, PersistentBarrierPool panic-safety, and 24 verifier tamper tests
PYTHONOPTIMIZE=2 cargo test --locked -p clathrate-sys --test performance_and_footprint
cargo test --locked --release -p clathrate-sys --test performance_and_footprint

# 3. Audit preserved 3-run S7 campaign_v2 (288 series) and concurrency_default_reseed_v1 (69 series):
python3 -BOO tools/s7_perf_runner.py --verify-existing /path/to/s7_audit_bundle/campaign_v2
python3 -BOO tools/s7_perf_runner.py --verify-existing /path/to/s7_audit_bundle/concurrency_default_reseed_v1

# 4. Execute a fresh 3-run full S7 baseline campaign (~10 minutes on Mac15,6):
umask 077
python3 -BOO tools/s7_perf_runner.py /path/to/s7_audit_bundle/campaign_fresh
```
