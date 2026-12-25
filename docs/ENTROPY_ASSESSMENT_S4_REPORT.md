# Sprint 4 local entropy source model & SP 800-90B assessment report

This report documents the Sprint 4 (`S4`) entropy source model, host hardware and timer
characterization, isolated non-production raw-noise measurement protocol, versioned NIST
SP 800-90B IID/non-IID/restart results, source-independence analysis, and audit findings
(`S4-F1` through `S4-F5`) for [`clathrate-sys`](../clathrate-sys/src/sources.rs) on an
Apple M3 Pro (`Mac15,6`, `aarch64-apple-darwin`) workstation.

Production behavior and dependencies (`Cargo.toml`, `Cargo.lock`, `clathrate.h`) are
unchanged. Verification and raw-noise export reside in:
* [`clathrate-sys/src/sources.rs`](../clathrate-sys/src/sources.rs) (`1` `#[cfg(test)]` unit test exercising production `probe_timer_granularity` + `CpuJitterSource` + `MonitoredSource`)
* [`clathrate-sys/tests/entropy_source_model.rs`](../clathrate-sys/tests/entropy_source_model.rs) (`5` integration tests including the opt-in exporter)

> **Scope & Evidentiary Boundary**: All SP 800-90B entropy estimates in this report were
> computed exclusively on **unconditioned raw timing/source outputs** prior to
> `EntropyAccumulator` (`SHA3-512`) and `Xdrbg256`/`Xdrbg512`. Cryptographically conditioned
> or DRBG outputs (including OS CSPRNG output from `getentropy(2)`) are **not** raw physical
> noise evidence. Heuristic SP 800-90B estimator outputs on byte projections are **not**
> cryptographic lower-bound proofs of conditional min-entropy; the `500 mbit/u64` credit on
> `CpuJitterSource` (`ENT-01`) remains **experimentally investigated, not established**.

---

## 1. Entropy Source Model & Credit Classification

### 1.1 Built-In & Custom Source Inventory (`clathrate-sys` + `clathrate-core`)

`SourceBundle::new()` ([`engine.rs:108-127`](../clathrate-sys/src/engine.rs)) registers up to
three built-in sources wrapped in `MonitoredSource::with_standard_health`, and callers may
attach custom `SeedSource` implementations via `add_seed_source` up to
`MAX_ACCUMULATOR_SOURCES = 16` total sources:

| Source / Input | ID & `SourceKind` | Width & Alphabet | Configured Credit | Underlying Primitive (`platform.rs` / `sources.rs`) | Apple M3 Pro (`Mac15,6`) Status | Assurance Classification |
| --- | --- | --- | --- | --- | --- | --- |
| [`OsEntropySource`](../clathrate-sys/src/sources.rs) | `"os-csprng"` (`NonPhysical`) | `U8` (`NonBinary`, `W=512`) | `7,500 mbit/B` (`7.500 b/B`) | macOS `getentropy(2)` (`<=256 B` chunks); Linux `SYS_getrandom`; Windows `ProcessPrng`/`BCryptGenRandom`; WASI/WebCrypto `getrandom` | **Active** | **Platform CSPRNG Trust Assumption (`ENT-02`)** — kernel-conditioned DRBG output, *not* raw physical noise |
| [`CpuJitterSource`](../clathrate-sys/src/sources.rs) | `"cpu-exec-jitter"` (`Physical`) | `U64` (`NonBinary`, `W=512`) | `500 mbit/u64` (`0.500 b/u64`) | `64` subrounds $\times$ `24` dependent RMW hops (`9`-word / `72 B` stride in `4 KiB` scratchpad) timed by `mach_continuous_time()` (macOS), `CLOCK_MONOTONIC_RAW` (Linux), `QueryPerformanceCounter` (Windows), gated by `probe_timer_granularity` | **Active** (`24 MHz`, `41.67 ns/tick`) | **Experimentally Investigated — Credit Not Established (`ENT-01`)**: projected estimates suffer history truncation (`V1`), Background-QoS `exec_cold_lsb0` drops to `H_r = 0.470 b`, `debug` `inproc_cold_lsb0` fails sanity at its single-stream `H_I`, and `rotl(1) ^ delta` cancels adjacent bits (`S4-F2`, `S4-F4`) |
| [`CpuHwRngSource`](../clathrate-sys/src/sources.rs) | `"cpu-hw-rng"` (`Physical`) | `U64` (`NonBinary`, `W=512`) | `4,000 mbit/u64` (`4.000 b/u64`) | ARMv8.5-RNG `RNDRRS` (`s3_3_c2_c4_1`, gated by `is_aarch64_feature_detected!("rand")`, `1,024` retries + `yield`); x86 `RDSEED` (`1,024` retries + `_mm_pause`) | **Inactive / Unavailable** (`FEAT_RNG` absent on Apple M3 Pro) | **Untested Hardware Assumption on This Host (`ENT-02`)** — fail-closed `Err(SourceReadError)` + buffer zeroization verified in `entropy_source_model.rs` |
| Custom `SeedSource` / `EntropySource` | Caller-defined (`Physical` or `NonPhysical`) | `U8`/`U16`/`U32`/`U64` (`Binary` or `NonBinary`) | Caller-configured (`0..=max_entropy_mbit`) | `ClathrateRbg{256,512}::add_seed_source` (`<=16` total sources); `h_mbit == 0` uses `effective_h = 250 mbit` for `RCT`/`APT` and mixes once in round `0` with `0` credit | Supported (`<=14` custom slots on M3 Pro) | **Integrator-Qualified** (subject to `S3-F2` `>24,802 mbit` `e=50` plateau and `S3 V1` per-window APT alarm rate) |
| Additional input `alpha` & ambient token | Domain-separated XDRBG `alpha` (`<=84 B`) | Byte slice | **`0 mbit`** (never credited as entropy) | Caller `alpha` if non-empty; otherwise `24 B` context token (`PID` + `FORK_EPOCH` on macOS) $\mathbin{\Vert}$ `8 B` timer tick (`engine.rs:156-164`) | Active (`0` entropy credit) | **Public / Uncredited Personalization & Clone-Divergence Signal** |

### 1.2 Assumed Credits, Source Independence & Compromised-OS Blocker (`Finding S4-F5` / `V2`)

`EntropyAccumulator::collect_conditioned_seed` ([`health.rs:899-1024`](../clathrate-core/src/health.rs))
requires nominal credited totals of `384,000` / `320,000 mbit` (`Xdrbg256`) and `768,000` /
`576,000 mbit` (`Xdrbg512`).

1. **Transcript non-cancellation vs physical independence**:
   Each batch is framed injectively (`0xA5 || idx || kind || le32(|id|) || id || le32(|raw|) || raw`),
   so the following statement applies to the framed input, **not** to the hash output:
   $H_\infty(X_{\text{OS}} \mathbin{\Vert} X_{\text{phys}} \mid \mathcal{A}) \ge H_\infty(X_{\text{phys}} \mid X_{\text{OS}}, \mathcal{A})$.
   No independence or positive lower bound is assumed here. Scheduling, interrupts and
   shared state may expose information to the same adversary that controls the OS stream.
2. **Production release blocker for `COND-02` (`strict_hybrid` compromised-OS resistance)**:
   * **Additive credit pooling (`S4-F5`)**: `EntropyAccumulator` sums `batch_mbit` into a single
     counter across `NonPhysical` and `Physical` sources. In Round `0`, `os-csprng` (`64 B * 7,500 = 480,000 mbit`)
     already exceeds `384,000 mbit`, so `cpu-exec-jitter` is pulled **only once** (`8` `u64` words =
     `4,000` nominal mbit = `4.0` nominal bits; for `Xdrbg512`, Round `1` pulls `os-csprng` to
     `964,000 mbit` and breaks at `health.rs:989-994` before pulling `cpu-exec-jitter` a second time).
   * **High-level engine cannot override built-in OS credit (`V2`)**: [`SourceBundle::new()`](../clathrate-sys/src/engine.rs)
     hardcodes `OsEntropySource::new()` (`7,500 mbit/B`), and `ClathrateRbg{256,512}::add_seed_source`
     only appends additional sources without replacing or zeroing `self.os` (verified in
     `quorum_profiles_custom_source_limits_and_zero_credit_health_gating`). Neither `ClathrateRbgConfig::strict_hybrid()`
     nor `CLATHRATE_FLAG_STRICT_HYBRID` can currently force multi-batch physical collection.
   * **Low-level `0`-credit OS is nominal accounting only (`V2`)**: Even when calling
     `clathrate_core::instantiate_xdrbg256_from_sources` directly with `OsEntropySource::with_min_entropy_mbit(0)`
     (`96` batches = `768` `u64` words = `384,000` *nominal* mbit), full 256/512-bit cryptographic
     strength against a compromised OS remains **unverified** unless paired with a physical entropy
     source whose conditional min-entropy rate is independently established (`ENT-01` is not).

---

## 2. Host Hardware, Timer & Assessment Tooling Provenance

### 2.1 Measured Host & Ambient Operating Regime (`2026-12-18T13:11:32Z–13:13:25Z`)

* **Hardware**: Apple MacBook Pro (`hw.model = Mac15,6`), `Apple M3 Pro` (`aarch64`), `12` cores:
  * `Perflevel0` (`Performance`, `6` physical cores): `192 KiB` L1I, `128 KiB` L1D, `16 MiB` shared L2.
  * `Perflevel1` (`Efficiency`, `6` physical cores): `128 KiB` L1I, `64 KiB` L1D, `4 MiB` shared L2.
  * Cache & VM geometry: `hw.cachelinesize = 128` bytes, `hw.pagesize = 16,384` bytes (`16 KiB`).
  * Architectural RNG: `hw.optional.arm.FEAT_RNG` absent; `is_aarch64_feature_detected!("rand") == false`; `CpuHwRngSource::is_available() == false`.
* **Timer Primitive (`Finding S4-F1`)**:
  * On `target_os = "macos"`, [`platform.rs:412,429`](../clathrate-sys/src/platform.rs) invokes
    `mach_continuous_time()` (`hw.tbfrequency = 24,000,000` Hz; `mach_timebase_info` `125/3` =
    `41.666667 ns/tick`), not direct inline `cntvct_el0`.
* **OS, Toolchain & Ambient State**:
  * macOS `27.2.1` (`BuildVersion 26B131`, `Darwin 27.2.0`, `RELEASE_ARM64_T6030`).
  * `rustc 1.100.1 (20ddd0171 2026-11-25)` / LLVM `23.1.5`, Apple `clang++ 21.0.0`.
  * Power & load recorded in `host_environment.log`: Battery Power (`53%`, discharging,
    Low Power Mode not recorded, no thermal/performance warnings reported), uptime `22` days, ambient 12-core load
    average `3.62 / 3.60 / 3.55` pre-capture to `4.17 / 3.76 / 3.61` post-capture.
  * **Scheduler-hint limitation (`V1`)**: macOS Darwin/XNU exposes no user-space CPU affinity mask.
    Measurements compare **Default QoS** against `/usr/sbin/taskpolicy -b` (**Background QoS
    scheduler hint**, which preferentially targets Efficiency cores on Apple Silicon but does
    **not** guarantee physical core isolation or prevent migration).

### 2.2 Versioned NIST SP 800-90B Tooling, Build Adaptations & Self-Test Qualification (`V4`)

* **Upstream repository & pinned dependencies**:
  * [`usnistgov/SP800-90B_EntropyAssessment`](https://github.com/usnistgov/SP800-90B_EntropyAssessment)
    tag `v1.1.8`, commit `68ed165fd7a3eeef26b87a546ba23f338e82a3f3` (`cpp/shared/utils.h:2`
    defines `VERSION "1.1.7"`), with **`0` modified C++ files** in the upstream source tree.
  * Static dependencies: [`y-256/libdivsufsort`](https://github.com/y-256/libdivsufsort) commit
    `5f60d6f026c30fb4ac296f696b3c8b0eb71bd428`, [`open-source-parsers/jsoncpp`](https://github.com/open-source-parsers/jsoncpp)
    tag `1.9.6` commit `89e2973c754a9c02a49974d839779b151e95afd6`, macOS SDK `libbz2`, and
    Homebrew `openssl@4` (`OpenSSL 4.1.1`).
* **Build adaptation on Apple `clang++ 21.0.0` (`V4`)**:
  * Because Apple Command Line Tools `clang++` omits `<omp.h>` / `libomp`, `ea_iid`, `ea_non_iid`,
    `ea_restart`, and `ea_transpose` were compiled with `-std=c++11 -O2 -ffp-contract=off -Wno-unknown-pragmas`
    against a 3-line external single-thread header stub (`omp_get_thread_num() -> 0`,
    `omp_get_num_threads() -> 1`). `ea_non_iid` contains no `#pragma omp` directives; `ea_restart`
    and `ea_iid` execute single-threaded using stream `0` of NIST's `xoshiro256**` PRNG.
* **Official `cpp/selftest/selftest` (`compareresults.pl`) qualification (`V4`)**:
  * **`9` of `11` reference vectors** (`biased-random-bits.bin`, `data.pi.bin`, `normal.bin`,
    `rand1_short.bin`, `rand4_short.bin`, `rand8_short.bin`, `truerand_1bit.bin`,
    `truerand_4bit.bin`, `truerand_8bit.bin`) matched NIST's reference `.res` files within
    `<= 8.23e-12` (below `compareresults.pl`'s `1e-10` threshold).
  * **`2` of `11` reference vectors emitted `Significant difference` precision warnings** slightly
    above `1e-10` (`biased-random-bytes.bin`: `7` fields with delta `1.07e-10 .. 1.8576e-10`;
    `ringOsc-nist.bin`: `2` fields with delta `1.82e-10 .. 3.2062e-10`). Differences in
    `long double` precision are one hypothesis; no controlled build comparison established
    the cause. These warnings remain unresolved.

---

## 3. Repository-Native Protocol, Sample Projections & Methodological Limits (`V1`, `V5`, `V6`)

Every raw dataset (`63` `.bin` files across `release_default`, `release_bg_hint`, `debug_default`)
was produced **exclusively** by the repository's `#![forbid(unsafe_code)]` test target
`reproducible_s4_raw_noise_and_restart_capture_exporter` in
[`entropy_source_model.rs`](../clathrate-sys/tests/entropy_source_model.rs), which writes a
verified FIPS 180-4 `SHA-256` digest for **100% of exported `.bin` files** into
`capture_summary.json["sha256"]`.

### 3.1 Sample Representations Exported by `entropy_source_model.rs`

1. **Production `CpuJitterSource::pull_raw_bytes` views (`1,000,000` `u64` words = `8,000,000` B)**:
   * `jitter_le_stream_1M.bin` (`8` b/sym): First `1,000,000` contiguous little-endian bytes
     (`125,000` `u64` words), exposing exact sequential intra-word and inter-word bit order to
     `ea_non_iid -a`'s `8,000,000`-bit `H_bitstring` estimators.
   * `jitter_u64_lsb0_1M.bin`: `word[t] & 0xFF` (one low byte per folded word).
   * `jitter_u64_msb7_1M.bin`: `(word[t] >> 56) & 0xFF` (one high byte per folded word).
     Neither byte isolates eight subrounds: multi-bit deltas rotate across byte boundaries.
   * `jitter_u64_xor8_1M.bin` (`8` b/sym): $\bigoplus_{k=0}^{7} \text{byte}_k(\text{word}[t])$ (`1` byte per `u64`).
2. **Restart matrices (`1,000` restarts $\times$ `1,000` `u64` samples, SP 800-90B §3.1.4.1 row-major)**:
   * `jitter_inproc_cold_{xor8,lsb0}_1M.bin`: `1,000` sequential `CpuJitterSource::new()` instances in one warm process (`samples 0..1000`).
   * `jitter_exec_cold_{xor8,lsb0}_1M.bin` & `jitter_exec_post1024_{xor8,lsb0}_1M.bin`: `1,000`
     fresh child OS processes, recording samples `0..1000` and `1024..2024` from the same
     raw pull. The offset models a startup discard, not a successful monitored startup.
     Neither process nor in-process restarts reset the hardware.
3. **Optional timer diagnostics & deterministic negative controls (`CLATHRATE_S4_EXPORT_CONTROLS_AND_TIMER=1`)**:
   * `timer_b2b_delta_u8_1M.bin`: `1,000,000` back-to-back `OsPlatform::sample_high_res_timer()` deltas.
     Both byte-delta files saturate at 255; parity uses the original delta.
   * `harness_subround_{delta_u8,lsb_1b}_1M.bin`: `1,000,000` 24-hop harness subround deltas via
     `OsPlatform::sample_high_res_timer()` (harness instrumentation, separate from private `harvest_u64_sample`).
   * `control_mod25_{le_stream,u64_lsb0,u64_xor8,restart_xor8}_1M.bin`: Deterministic period-25
     modulated clock (`H_infty = 0`) that passes **both** production `probe_timer_granularity` and
     `Sp90bHealthMonitor`.

### 3.2 Methodological Limitations Why `ENT-01` Is Not Validated (`V1`)

1. **Projected-history truncation**: While $H_\infty(U) \ge H_\infty(\pi(U))$ holds for one
   unconditional draw, sequential predictors (`MultiMCW`, `Lag`, `MultiMMC`, `LZ78Y`, `t-Tuple`,
   `LRS`) run on $Y_t = \pi(U_t)$ condition only on $Y_{<t}$, not on the full 64-bit word history
   $U_{<t}$. Dependencies hidden across different bytes of $U_{<t}$ can make $\widehat{H}(Y_1^N)$
   exceed true conditional min-entropy $H_\infty(U_t \mid U_{<t})$.
2. **Heuristic statistical estimation**: SP 800-90B §6.3 estimators are empirical statistical
   predictors on finite traces, not cryptographic lower bounds (a deterministic stream with state
   exceeding predictor window sizes would score near-maximal entropy).
3. **Non-additivity of correlated subrounds**: Subround tick deltas are temporally correlated and
   folded through a lossy 1-bit linear rotation (`rotl(1) ^ delta`); subround estimates cannot be
   multiplied by `64` to claim a per-word entropy budget.
4. **Within-session non-independence**: Sequential repeat runs (`t0..t4`) share live OS background
   processes, thermal state, and battery discharge curve, and quantify **within-session drift**
   rather than statistically independent hardware realizations.

---

## 4. Empirical Assessment Results (`Mac15,6`, Preserved Campaign)

### 4.1 SP 800-90B IID Track Rejection (`ea_iid`, Unmodified `v1.1.8`)

Evaluated across `6` primary datasets (`release_default/{jitter_le_stream,jitter_u64_lsb0,jitter_u64_xor8,harness_subround_lsb_1b}_1M.bin`
and `release_bg_hint/{jitter_u64_lsb0,jitter_u64_xor8}_1M.bin`):
* **Full `N = 1,000,000` Chi-Square & `len_LRS` stage** (`ea_iid -i -t -v`, terminated cleanly at
  `"Beginning permutation tests"` because single-threaded `10,000`-round `bzip2` permutation takes
  ~40 min/file without `libomp`): **`6/6` failed Chi-Square tests** (`igamc: UNDERFLOW`), and
  **`4/6` also failed `len_LRS`** (`jitter_le_stream`, `harness_subround_lsb_1b`, and both
  `release_bg_hint` files).
* **Completed `10,000`-shuffle permutation runs (`ea_iid -i -t -v -l 0,10000`, `exit 0`)**:
  These exploratory prefixes are below the tool's million-sample recommendation.
  **`6/6` failed Chi-Square and failed IID permutation tests** (`14/19`, `7/19`, `9/19`, `11/19`,
  `15/19`, and `8/19` failed permutation statistics, respectively).
* Per NIST SP 800-90B §5.1, failing **any** IID test rejects the IID assumption; only the
  **Non-IID + Restart track** applies.

### 4.2 Harness Timer & Subround Diagnostic Observations (`N = 1,000,000`)

| Regime | Mean `u64` Capture Time | Back-to-Back `delta == 0` | Back-to-Back `ea_non_iid` `H_I` | Harness 24-Hop Subround Tick Histogram (`1,000,000` subrounds) | Subround `u8` `H_I` (Bottleneck) | Subround `1b` `H_I` (Bottleneck) |
| --- | :---: | :---: | :---: | --- | :---: | :---: |
| **Release Default QoS** | `1,519.3 ns` | `83.51%` (`835,142`) | `0.018307 b` (`t-Tuple`) | `0`: `57.39%`, `1`: `42.40%`, `2`: `0.16%`, `>=3`: `0.05%` (`40` distinct, `2 >= 256`) | `0.185201 b` (`MultiMMC`) | `0.165653 b` (`Compression`) |
| **Release Background Hint (`taskpolicy -b`)** | `6,678.9 ns` | `78.48%` (`784,789`) | `0.001728 b` (`t-Tuple`) | `1`: `29.83%`, `2`: `56.86%`, `3`: `4.08%`, `5`: `1.53%`, `6`: `6.63%` (`159` distinct, `31 >= 256`) | `0.148731 b` (`LRS`) | `0.148731 b` (`LRS`) |
| **Debug Default QoS** | `13,488.7 ns` | `51.37%` (`513,650`) | `0.097042 b` (`t-Tuple`) | `4`: `65.87%`, `5`: `30.54%`, `6`: `3.26%`, `>=7`: `0.24%` (`134` distinct, `8 >= 256`) | `0.219417 b` (`t-Tuple`) | `0.183681 b` (`Compression`) |

### 4.3 Production `CpuJitterSource::pull_raw_bytes` Non-IID & Full-Word Diagnostics (`N = 1,000,000` `u64`)

| Regime (`t0` Primary) | Distinct `u64` / `1M` & Dominant Words | `H_mcv,64` (Full `u64`) | `le_stream` (`8 B/u64`) `H_I` / `H_bit` | `u64_lsb0` (`1 B/u64`) `H_I` (Bottleneck) | `u64_msb7` (`1 B/u64`) `H_I` (Bottleneck) | `u64_xor8` (`1 B/u64`) `H_I` (Bottleneck) | Online `RCT`/`APT` Faults (`500 mbit`) |
| --- | --- | :---: | --- | :---: | :---: | :---: | :---: |
| **Release Default QoS** | `584,577` (`0x54a952a54a952a54`: `85`; `0x00`: `0`, `0xff`: `0`) | `13.167 b` | `1.348818 b/B` (`8*Comp_bit`), `H_orig = 1.577774` (`MultiMMC`) | `1.454670 b` (`8*Comp_bit`) | `1.458173 b` (`8*Comp_bit`) | `4.927105 b` (`8*Comp_bit`) | `0` / `0` (`max_rct=1`, `max_apt=2`) |
| **Release Background Hint (`taskpolicy -b`)** | `301,812` (`0xd6b5aeb5ad75ad6b`: `7,436`; `0x00`: `6`, `0xff`: `512`) | `7.029 b` | `0.221046 b/B` (`LRS`), `H_bit = 0.029953` (`LRS`) | `0.606044 b` (`t-Tuple`) | `0.524562 b` (`t-Tuple`) | `1.169067 b` (`MultiMMC`) | `0` / `0` (`max_rct=2`, `max_apt=16`) |
| **Debug Default QoS** | `996,192` (`0x0000000000000000`: `95`; `0xff`: `0`) | `13.023 b` | `1.801790 b/B` (`8*t-Tuple_bit`), `H_orig = 1.974416` | `2.276846 b` (`8*t-Tuple_bit`) | `2.148166 b` (`8*t-Tuple_bit`) | `7.048886 b` (`8*Collision_bit`) | `0` / `0` (`max_rct=2`, `max_apt=4`) |
| **Control `control_mod25` (`H_infty = 0`)** | **`25`** (`40,000` copies each; **100% deterministic**) | `4.626 b` *(naive!)* | **`0.000000 b/B`** (`LRS`) | **`0.000000 b`** (`LRS`) | — | **`0.000000 b`** (`LRS`) | **`0` / `0` (`max_rct=1`, `max_apt=21 << 410`)** |

### 4.4 Within-Session Sequential Drift (`5` Back-to-Back `1,000,000`-`u64` Runs `t0..t4`)

| Regime & Projection (`5` Sequential Within-Session Runs) | Run Values (`t0 .. t4`, bits/projected byte) | Min | Median | Mean $\pm$ SD | Max | Distinct `u64` Range (`t0..t4`) |
| --- | --- | :---: | :---: | :---: | :---: | --- |
| **Release Default — `u64_lsb0`** | `1.454670, 1.453529, 1.449969, 1.423852, 1.335513` | `1.335513` | `1.449969` | `1.423507 ± 0.050783` | `1.454670` | `553,085 .. 584,577` (`max_apt512` jumped `2 -> 10` on `t4`) |
| **Release Default — `u64_xor8`** | `4.927105, 5.219636, 5.249401, 5.201118, 2.766976` | `2.766976` | `5.201118` | `4.672847 ± 1.073249` | `5.249401` | Same `5` sequential captures; lower `t4` estimate, cause unknown |
| **Release Bg Hint — `u64_lsb0`** | `0.606044, 0.518793, 0.511107, 0.509540, 0.522601` | `0.509540` | `0.518793` | `0.533617 ± 0.040845` | `0.606044` | `277,896 .. 310,758` (`0xff..ff`: `512..592`x per `1M`) |
| **Release Bg Hint — `u64_xor8`** | `1.169067, 0.766339, 1.023657, 0.877024, 1.249281` | `0.766339` | `1.023657` | `1.017074 ± 0.199717` | `1.249281` | Same `5` sequential captures |

### 4.5 Complete SP 800-90B §3.1.4 Restart Matrix Evaluations (`21/21` Runs Tabulated, `V5`)

Distinct `u64` words at restart sample `0` (`col0`) and sample `1024` (`col1024`):
* `release_default`: `inproc_col0 = 997/1,000`, `exec_col0 = 993/1,000`, `exec_col1024 = 996/1,000`.
* `release_bg_hint`: `inproc_col0 = 875/1,000`, `exec_col0 = 988/1,000`, `exec_col1024 = 776/1,000`.
* `debug_default`: `inproc_col0 = 1,000/1,000` (`exec` skipped in debug).

All `21` `ea_restart -n -v` runs executed in the campaign are reported below without omission:

| # | Regime / Matrix File (`1,000 x 1,000`) | Input $H_I$ | Sanity $X_{\max} \le X_{\text{cutoff}}$ | Row $H_r$ | Col $H_c$ | Exit & $\min(H_r, H_c, H_I)$ |
| :---: | --- | :---: | :---: | :---: | :---: | --- |
| 01 | `release_default/jitter_exec_cold_xor8_1M.bin` | `2.766976` | `36 <= 202` (Pass) | `3.520975` | `6.114494` | `rc=0` PASS (`2.766976`) |
| 02 | `release_default/jitter_exec_cold_xor8_1M.bin` | `0.500000` | `36 <= 769` (Pass) | `3.520975` | `6.114494` | `rc=0` PASS (`0.500000`) |
| 03 | `release_default/jitter_exec_cold_lsb0_1M.bin` | `1.335513` | `171 <= 467` (Pass) | `1.684165` | `3.133137` | `rc=0` PASS (`1.335513`) |
| 04 | `release_default/jitter_exec_post1024_xor8_1M.bin` | `2.766976` | `45 <= 203` (Pass) | `2.582567` | `5.797926` | `rc=0` PASS (`2.582567`) |
| 05 | `release_default/jitter_exec_post1024_xor8_1M.bin` | `0.500000` | `45 <= 769` (Pass) | `2.582567` | `5.797926` | `rc=0` PASS (`0.500000`) |
| 06 | `release_default/jitter_exec_post1024_lsb0_1M.bin` | `1.335513` | `164 <= 468` (Pass) | `1.439131` | `3.208396` | `rc=0` PASS (`1.335513`) |
| 07 | `release_default/jitter_inproc_cold_xor8_1M.bin` | `2.766976` | `30 <= 203` (Pass) | `5.306244` | `6.638405` | `rc=0` PASS (`2.766976`) |
| 08 | `release_default/jitter_inproc_cold_xor8_1M.bin` | `0.500000` | `30 <= 770` (Pass) | `5.306244` | `6.638405` | `rc=0` PASS (`0.500000`) |
| 09 | `release_default/jitter_inproc_cold_lsb0_1M.bin` | `1.335513` | `138 <= 466` (Pass) | `2.404316` | `3.321760` | `rc=0` PASS (`1.335513`) |
| 10 | `release_default/control_mod25_restart_xor8_1M.bin` | `0.500000` | `40 <= 769` (Pass) | **`0.000004`** | **`0.000004`** | **`rc=255` FAIL (`min(H_r, H_c) < H_I/2`)** |
| 11 | `release_bg_hint/jitter_exec_cold_xor8_1M.bin` | `0.766339` | `99 <= 656` (Pass) | `1.116339` | `6.016510` | `rc=0` PASS (`0.766339`) |
| 12 | `release_bg_hint/jitter_exec_cold_lsb0_1M.bin` | `0.509540` | `452 <= 767` (Pass) | **`0.469563`** | `3.216591` | `rc=0` PASS at reduced **`0.469563` (`< 0.500`!)** |
| 13 | `release_bg_hint/jitter_exec_post1024_xor8_1M.bin` | `0.766339` | `76 <= 656` (Pass) | `0.699678` | `6.004147` | `rc=0` PASS (`0.699678`) |
| 14 | `release_bg_hint/jitter_exec_post1024_xor8_1M.bin` | `0.500000` | `76 <= 769` (Pass) | `0.699678` | `6.004147` | `rc=0` PASS (`0.500000`) |
| 15 | `release_bg_hint/jitter_exec_post1024_lsb0_1M.bin` | `0.509540` | `450 <= 764` (Pass) | `0.529999` | `3.301727` | `rc=0` PASS (`0.509540`) |
| 16 | `release_bg_hint/jitter_inproc_cold_xor8_1M.bin` | `0.766339` | `83 <= 656` (Pass) | `1.023657` | `5.948177` | `rc=0` PASS (`0.766339`) |
| 17 | `release_bg_hint/jitter_inproc_cold_xor8_1M.bin` | `0.500000` | `83 <= 769` (Pass) | `1.023657` | `5.948177` | `rc=0` PASS (`0.500000`) |
| 18 | `release_bg_hint/jitter_inproc_cold_lsb0_1M.bin` | `0.509540` | `476 <= 765` (Pass) | `0.511908` | `2.387462` | `rc=0` PASS (`0.509540`) |
| 19 | `debug_default/jitter_inproc_cold_xor8_1M.bin` | `7.048886` | `16 <= 26` (Pass) | `7.295390` | `7.718814` | `rc=0` PASS (`7.048886`) |
| 20 | `debug_default/jitter_inproc_cold_lsb0_1M.bin` | `2.276846` | **`301 > 268` (FAIL)** | — | — | **`rc=255` FAIL (`Restart Sanity Check Failed`)** |
| 21 | `debug_default/jitter_inproc_cold_lsb0_1M.bin` | `0.500000` | `301 <= 768` (Pass) | `2.270191` | `2.735576` | `rc=0` PASS (`0.500000`) |

---

## 5. Audit Findings & Credit Dispositions (`S4-F1`–`S4-F5`)

1. **`S4-F1` (macOS Timer & Cache-Line Geometry Mismatch)**:
   * [`platform.rs:412,429`](../clathrate-sys/src/platform.rs) calls `mach_continuous_time()`
     (`24 MHz`, `41.67 ns/tick`), and [`sources.rs:69,121`](../clathrate-sys/src/sources.rs) uses a
     `72`-byte (`9`-word) stride over `4 KiB`, whereas Apple M3 Pro uses `128`-byte cache lines
     and `128 KiB` / `64 KiB` L1D caches. Consecutive hops can share a line;
     cache hits and misses were not measured.
2. **`S4-F2` (`harvest_u64_sample` `rotl(1) ^ delta` Algebraic Cancellation)**:
   * Constant deltas fold to zero (even popcount) or `u64::MAX` (odd popcount).
     Adjacent `(1, 2)` contributions cancel because rotating `1` once gives `2`.
     These are possible mechanisms, not diagnoses. The background runs had
     `277,896–310,758` distinct words per million and a cold low-byte row estimate
     of `0.469563` bits per projected symbol. The separate timing harness cannot
     identify which deltas produced a given production word or explain these results.
3. **`S4-F3` / `V3` (Exact Granularity-Probe vs Online Health-Monitor Blindspots)**:
   * Verified directly against production `probe_timer_granularity` and production
     `CpuJitterSource::with_timer` + `MonitoredSource` in `sources::tests::deterministic_clocks_against_production_granularity_and_health_monitor`:
     * A pure call-indexed `{0, 1}` rational clock (`floor(33 * k / 100)`) is **rejected** by
       `probe_timer_granularity` (`distinct_deltas = 1 < 4` because `delta == 0` is skipped),
       though `Sp90bHealthMonitor` alone raises `0` alarms if `probe_timer_granularity` is bypassed.
     * A **single deterministic period-25 modulated clock** (`modulated_period25_clock`, `H_infty = 0`)
       passes **both** production `probe_timer_granularity` (`distinct_deltas = 28 >= 4`) **and**
       production `CpuJitterSource` + `MonitoredSource` (`25` periodic `u64` words, `max_rct = 1 << 41`,
       `max_apt512 = 21 << 410`, `0` alarms), while `ea_non_iid` (`0.000000` b) and `ea_restart`
       (`H_r = 0.000004`, `rc = 255`, Row `10`) reject `control_mod25_*`.
4. **`S4-F4` / `V1` (`ENT-01` `500 mbit/u64` Credit Not Established)**:
   * Because of projected-history truncation, heuristic estimator limits, observed within-session
     drift (`t4` `LRS` drop from `5.20` to `2.77` b), `release_bg_hint` `exec_cold_lsb0` `H_r = 0.470 < 0.500`,
     and `debug_default` `inproc_cold_lsb0` failing sanity at its single-stream `H_I` (Row `20`),
     `CpuJitterSource = 500 mbit/u64` (`ENT-01`) is **classified as experimentally investigated,
     not validated/established**, even on `Mac15,6`.
5. **`S4-F5` / `V2` (`COND-02` `strict_hybrid` Compromised-OS Claim Unverified / Release Blocker)**:
   * With only healthy OS and jitter sources, the engine using `ClathrateRbgConfig::strict_hybrid()` uses `OsEntropySource::new()`
     (`480,000 mbit` in Round `0`) and pulls only `8` `u64` words from `CpuJitterSource`, with no
     high-level API to replace or zero the built-in OS credit; and low-level `0`-credit OS pairing
     still lacks a physically qualified entropy source (`ENT-01` unestablished, `CpuHwRngSource`
     absent). Full compromised-OS resistance (`COND-02`) is **unverified** and logged as a
     **production release blocker** for that claim.

---

## 6. Reproducible Commands & Preserved Audit Evidence (`V5`, `V6`)

### 6.1 Unit & Integration Regression Checks (includes live source probes)

```sh
cargo test --locked -p clathrate-sys --lib --test entropy_source_model
cargo test --locked --release -p clathrate-sys --lib --test entropy_source_model
```

### 6.2 Repository-Native Raw-Noise, Restart & Control Export

Use fresh, empty private directories outside the repository (`umask 077`).
Unset inherited `CLATHRATE_S4_*` options first. Flags accept only `0` or `1`;
the repeat count must be a nonnegative integer. A failed export is incomplete:
discard it and retry in a fresh directory. Never mix these captures with production seeds.

```sh
# Release Default QoS (exports 25 .bin files + 25/25 FIPS 180-4 SHA-256 hashes in capture_summary.json)
CLATHRATE_S4_RAW_CAPTURE_DIR=/path/to/out/release_default \
CLATHRATE_S4_EXTRA_RUNS=4 \
CLATHRATE_S4_EXPORT_CONTROLS_AND_TIMER=1 \
  cargo test --locked --release -p clathrate-sys --test entropy_source_model \
  reproducible_s4_raw_noise_and_restart_capture_exporter -- --exact

# Release Background QoS scheduler hint (macOS taskpolicy -b; hint only, not core pinning)
CLATHRATE_S4_RAW_CAPTURE_DIR=/path/to/out/release_bg_hint \
CLATHRATE_S4_EXTRA_RUNS=4 \
CLATHRATE_S4_EXPORT_CONTROLS_AND_TIMER=1 \
  /usr/sbin/taskpolicy -b cargo test --locked --release -p clathrate-sys \
  --test entropy_source_model reproducible_s4_raw_noise_and_restart_capture_exporter -- --exact

# Debug Default QoS (exports 13 .bin files + 13/13 FIPS 180-4 SHA-256 hashes)
CLATHRATE_S4_RAW_CAPTURE_DIR=/path/to/out/debug_default \
CLATHRATE_S4_SKIP_EXEC_RESTART=1 \
CLATHRATE_S4_EXPORT_CONTROLS_AND_TIMER=1 \
  cargo test --locked -p clathrate-sys --test entropy_source_model \
  reproducible_s4_raw_noise_and_restart_capture_exporter -- --exact
```

### 6.3 Replaying the preserved campaign

From the repository root use Python 3.10+ on the original host with the trusted
bundle containing `tools/` and `captures/`. Verify the tool checksums first.
The [runner](../tools/s4_replay.py) checks capture manifests and sizes before
executing the local binaries. Provide a new output path; archived logs are not overwritten.

```sh
umask 077
bundle=/path/to/s4_audit_bundle
shasum -a 256 -c "$bundle/tools/SHA256SUMS.txt"
python3 tools/s4_replay.py "$bundle" "$bundle/replay-new"
```

The tool checksum list uses original absolute paths. The replay records arguments,
exit codes and partial runs in `runs.jsonl` alongside 73 logs: 40 non-IID
(`-i -a -v`), six full-input IID screens deliberately stopped before permutations,
six completed IID prefixes and 21 restart evaluations. Restart inputs are fixed
to section 4.5 (release sequential minima, debug single runs and selected 0.5
comparisons). Row 21 is a follow-up, not a replacement for row 20. Rejections
are results, not successful validations. Randomized cutoffs and permutation
counts can vary. This replays the stored projections, not the missing full-word
history; fresh captures are new experiments, not bit-identical replications.

### 6.4 Preserved Campaign Checksums (`SHA-256`, FIPS 180-4)

Per [`ASSURANCE_ROADMAP.md`](./ASSURANCE_ROADMAP.md), raw timing captures are not committed to git;
for local re-audit in the active workspace session, the preserved bundle (`4` locally built
NIST `v1.1.8` executables with the `omp.h` stub, `nist_selftest.log`, `host_environment.log`, `63` `.bin`
datasets, `3` `capture_summary.json` manifests, `40` `.non_iid.txt`, `12` `.iid.txt`, and `21`
`.restart.txt` logs) is retained in the session `files/s4_audit_bundle/` store. Primary dataset
FIPS 180-4 `SHA-256` digests (deterministic `control_mod25_*` hashes reproduce identically on any
machine):

```text
375b288e189bc73f15fcfca67709473d22920868e16df46fca24b9018093b685  control_mod25_le_stream_1M.bin
be2623ec8e965cc62a952f44c0e385bf6775ad297ac028c41ef244ea4c75c9a0  control_mod25_u64_lsb0_1M.bin
0e072c783386ac68fe4f1b8b6403c84f61fb768d1a6cba0093ce0adcb2a16d09  control_mod25_u64_xor8_1M.bin
6a83a36ab5a792d980f42b9becd365d77cbea3ec4d5b6ec7ddb6fbf0c0d72484  control_mod25_restart_xor8_1M.bin
a5972fafaef5fb6e0307ef0f451cbcdb9f7415fd79935f9f340304e32d63c29c  release_default/jitter_le_stream_1M.bin
4d43edc9c297a2551e2e3076378e7f404a192796c241040885fcd370c639d408  release_default/jitter_u64_lsb0_1M.bin
62977b82195a3e9baa67803b4f932bc8da6a5e26373dbc4fcbf8ba9344c73e7c  release_default/jitter_u64_msb7_1M.bin
ebc1ec3eb4e0675508f341b8b29f014bd6d010057832ac5c6ebb7a98c1de3f1b  release_default/jitter_u64_xor8_1M.bin
22ad918346a21085890e8965ebb2200a1a184bde599aa862ccc0bf9a0a4adbba  release_default/jitter_exec_cold_xor8_1M.bin
ef06d835bdeb067566691051af80f412aec0140041f118e71ea0bd49c76b9725  release_default/jitter_exec_cold_lsb0_1M.bin
4d182c315a4b9ce22a296a78301a78411c2d98d8a0d5e616022eb1cfccf0f15b  release_default/jitter_exec_post1024_xor8_1M.bin
a35862e85b5a09a01abefdfde26a7dda4cf20f377c4d3ae261dbe0a4407ad50d  release_default/jitter_exec_post1024_lsb0_1M.bin
ef1787d9f6c675bb4985d528a09ddf48eb5448552e581a0561bb1fccad6d04c6  release_default/jitter_inproc_cold_xor8_1M.bin
57cf2c68dfce0284885445d15eb3cff5f6445718931cf1e62bf6deb10376e9d5  release_default/jitter_inproc_cold_lsb0_1M.bin
85a774300b108425643e5971121f4a2ba01602652a8f007ad28224280dec943e  release_bg_hint/jitter_le_stream_1M.bin
48436cd67524dc39a0e2bc00bdf6e7ee5ec7d8793aa341e1880ed9024596385a  release_bg_hint/jitter_u64_lsb0_1M.bin
c518514c0d0ff74c3f0036c3de0ba3cb7507b84aa9d55831df44dbc315eb2719  release_bg_hint/jitter_u64_msb7_1M.bin
e41145a6885fa866e61c1136b7a06456fe6db9eba0f0ac7f03fdd377fe25b56a  release_bg_hint/jitter_u64_xor8_1M.bin
1759362409198268261bb2322462c552c8a6ca959b306c668347364ae1f62a8a  release_bg_hint/jitter_exec_cold_xor8_1M.bin
f34226b9382dc80eb121f93ceb65288b6099e615520e89981d4e241fdb3be49a  release_bg_hint/jitter_exec_cold_lsb0_1M.bin
771dce891d784c35779e6470318d4b954592da3673482d0d6e7f544ae9a454ce  release_bg_hint/jitter_exec_post1024_xor8_1M.bin
e3501fe4760cd2d8793738f82a26e11a733d99d43e8d05b85e5f6b1c2c06ff3c  release_bg_hint/jitter_exec_post1024_lsb0_1M.bin
498474a0edc26f88f914af312bf6aad9f43520f3e0323980880cc5c364f22387  release_bg_hint/jitter_inproc_cold_xor8_1M.bin
0ef55a1d2cbdc1d2b0174f8930c7701d7051e20abef2bc6d6a79c782665a0812  release_bg_hint/jitter_inproc_cold_lsb0_1M.bin
61a7b9b7e42a926c9325f642c1e07063a9d5822740be81e7222c37042c5e4fcd  debug_default/jitter_le_stream_1M.bin
e3ab6b1f328b208e20a93f748a981242e5795e29ccc0036fb88aad3f9298ea34  debug_default/jitter_u64_lsb0_1M.bin
67b60d1b1ad505d86d837e2d55f992617f773f9c86e45aa1b151bbeb07daf792  debug_default/jitter_u64_msb7_1M.bin
d384fb3954d3879abc9aaaff39685386260743721cfb9b358570845bb98e30f8  debug_default/jitter_u64_xor8_1M.bin
46b7a1e798f8252e4fdc338a4476b400c6e9b94026e10d34d8fc7d0862262c9c  debug_default/jitter_inproc_cold_xor8_1M.bin
1567ad554eed2eb0cb9ccdbbeb068de7c37e900e33baad6de9721626db5e4f97  debug_default/jitter_inproc_cold_lsb0_1M.bin
```
