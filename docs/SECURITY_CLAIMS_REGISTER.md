# Clathrate security contract and claims register (`S1`–`S8` audit package)

This document records the Sprint 1–8 security contract, trust boundaries,
deployment assumptions, explicit non-goals, CI-versus-local coverage mapping,
completed S8 security claims register, and pinned workspace SHA-256 snapshot
manifest for [`clathrate`](../README.md) (`v0.1.0` workspace snapshot).

For the full standards mapping (`FIPS 202`, `SP 800-90A/B/C`, `ToSC 2024`,
`ISO/IEC 18031:2025`, `BSI AIS 20/31 v3.0`), `S1`–`S8` evidence index, complete
66-package `Cargo.lock` dependency/license inventory, unresolved review questions,
and clean-checkout reproduction guide, see [`AUDIT_PACKAGE_S8.md`](./AUDIT_PACKAGE_S8.md).

It separates claims that can be verified **locally in software** from claims that
require **multi-platform empirical hardware characterization** or **independent
third-party cryptanalysis**.

---

## 1. System Boundary & Trust Model

### 1.1 Architectural Trust Boundaries

1. **Deterministic Cryptographic & Conditioning Core (`clathrate-core`)**:
   * Pure `#![no_std]`, `#![forbid(unsafe_code)]`, heap-free, floating-point-free Rust.
   * Implements 24-round `Keccak-f[1600]`, `Sha3_512`, `Shake256`, `Shake512`,
     `Xdrbg256`, `Xdrbg512`, NIST SP 800-90B `RCT`/`APT` continuous health monitors,
     length-delimited `EntropyAccumulator`, and Lemire unbiased bounded sampling.
   * **Trust boundary**: Assumes only standard Rust/LLVM codegen semantics (no memory
     corruption from external `unsafe` callers) and sufficient min-entropy in input seeds.
2. **Operating-System & Hardware Boundary (`clathrate-sys`)**:
   * Contains all `unsafe` OS/CPU interactions: kernel CSPRNG syscalls, high-resolution
     timer reads (`CpuJitterSource`), optional CPU seed instructions (`RDSEED` / `RNDRRS`),
     page-aligned `mmap` / `VirtualAlloc` (`SecurePageBox`), `mlock` / `VirtualLock`,
     `MADV_WIPEONFORK` / `MADV_DONTDUMP`, `pthread_atfork`, and `/dev/vmgenid`.
   * **Trust boundary**: Assumes the host kernel/CPU enforces virtual memory isolation
     and that at least one active entropy source meeting the configured `QuorumPolicy`
     delivers genuine conditional min-entropy.
3. **FFI & Consumer Boundary (`clathrate-ffi`)**:
   * Exposes C11 functions (`clathrate_fill`, `clathrate_new`, `clathrate_oqs_randombytes`,
     typed RNG helpers) and `rand_core 0.10` traits.
   * **Trust boundary**: Validates `NULL` pointers and enum/flag ranges at the ABI boundary,
     but relies on C callers passing valid writable buffers of at least `len` bytes when
     non-null.

### 1.2 Supported vs Restricted Environment Profiles

| Profile | Target Examples | Entropy Sources | Vault / Clone Signals | Current Qualification Status |
| --- | --- | --- | --- | --- |
| **Native Unix (macOS ARM64)** | `aarch64-apple-darwin` | `getentropy` + `CpuJitterSource` (`mach_continuous_time`, `24 MHz`) + optional `RNDRRS` (absent on M3 Pro) | `mmap`, `mlock`, `PID` + `pthread_atfork` epoch | Locally verified in S1–S4 (`Mac15,6` entropy report in [`ENTROPY_ASSESSMENT_S4_REPORT.md`](./ENTROPY_ASSESSMENT_S4_REPORT.md)) |
| **Native Linux (`x86_64` / `aarch64`)** | `*-unknown-linux-gnu` | `SYS_getrandom` + `CpuJitterSource` + optional `RDSEED`/`RNDRRS` | `mmap`, `mlock`, `MADV_DONTDUMP`, `MADV_WIPEONFORK`, `PID` + `atfork` + `/dev/vmgenid` | Covered by CI configuration; native hardware/VM runs pending |
| **Native Windows (`x86_64`)** | `x86_64-pc-windows-msvc` | `ProcessPrng` / `BCryptGenRandom` + `CpuJitterSource` + optional `RDSEED` | `VirtualAlloc`, `VirtualLock`, `PID` + `GetProcessTimes` | Covered by CI configuration; native qualification pending |
| **WASM (`wasip2` / `wasm-js`)** | `wasm32-*` | Host `getrandom` / WebCrypto (`1` non-physical source) | Heap fallback (`OsPlatform` page-lock/fork hooks unavailable) | Restricted profile (`strict_hybrid` physical quorum unavailable without custom source) |
| **Bare-metal `#![no_std]`** | `thumbv7em-none-eabihf`, MCUs | Integrator-supplied `EntropySource` / `SeedSource` | Integrator-managed state storage (`clathrate-core` only) | Integrator-qualified profile |

### 1.3 Explicit Security Assumptions

* **A1 (Default vs Hybrid Quorum & Unverified Compromised-OS Resistance)**: `ClathrateRbgConfig::default()` sets
  `QuorumPolicy { min_healthy_sources: 1, require_physical_source: false }`. Under
  `ClathrateRbgConfig::strict_hybrid()` (`COND-02`), additive credit pooling (`S4-F5`) credits
  `480,000 mbit` to the built-in `OsEntropySource::new()` in Round `0` and pulls only one
  `64`-byte batch (`8` `u64` words = `4,000` nominal mbit) from `CpuJitterSource`. High-level
  `ClathrateRbg` / `clathrate-ffi` (`CLATHRATE_FLAG_STRICT_HYBRID`) cannot replace or zero out
  the built-in OS credit (`V2`), and even low-level `0`-credit OS pairing enforces only nominal
  accounting without a physically qualified entropy source. Full 256/512-bit compromised-OS
  resistance is therefore **unverified** (release blocker for `COND-02`).
* **A2 (Assumed vs Investigated Min-Entropy)**: Per-sample millibit credits in
  [`sources.rs`](../clathrate-sys/src/sources.rs) (`OsEntropySource = 7,500 mbit/B` platform
  CSPRNG trust assumption; `CpuJitterSource = 500 mbit/u64`; `CpuHwRngSource = 4,000 mbit/u64`
  unavailable on M3 Pro lacking `FEAT_RNG`) are engineering assumptions. Sprint 4 SP 800-90B
  `v1.1.8` non-IID and restart measurements on `Mac15,6` (`Apple M3 Pro`) are subject to
  projected-history truncation, heuristic estimator limits, non-stationary within-session drift,
  Background-QoS `exec_cold_lsb0` `H_r = 0.470 < 0.500`, `debug` `inproc_cold_lsb0` sanity
  failure at single-stream `H_I` (`301 > 268`), and `rotl(1) ^ delta` bit cancellation (`S4-F2`,
  `S4-F4`, `V1`); thus `500 mbit/u64` (`ENT-01`) is **experimentally investigated, not established**.
* **A3 (State Compromise Model)**: Following Kelsey, Lucks, and Müller (IACR ToSC 2024(1),
  Section 4.2), backtracking resistance protects outputs generated *prior* to state
  compromise (and across `MAX_CHUNK` sub-chunks within `generate`), and prediction
  resistance recovers security *after* a subsequent `reseed` / `instantiate` with fresh
  entropy. Arbitrary adversarial state-writing (malicious code execution inside the same
  address space) is out of scope.
* **A4 (Compiler & Microarchitectural Side Channels)**: Rust source avoids secret-dependent
  branches and table lookups; however, machine-code constant-time preservation and stack
  register erasure across compiler versions/targets are not guaranteed by Rust semantics
  alone and require binary/Valgrind Timecop verification per target.

### 1.4 Explicit Non-Goals & Limitations

* **Not FIPS 140-3 / CMVP Certified**: Using FIPS 202 primitives (`SHA3-512`, `SHAKE256`)
  does **not** make `XDRBG` an SP 800-90A approved DRBG or confer FIPS 140-3 validation.
* **`Xdrbg512` Uses Non-Standard `SHAKE512`**: `SHAKE512` (`r = 72 B`, `c = 1024 b`) is
  not specified in NIST FIPS 202; it follows Stephan Müller's `leancrypto` extension and
  is tracked on an extended-security assurance track separate from `Xdrbg256`.
* **Health Tests Are Not Entropy Proofs**: Passing SP 800-90B `RCT` and `APT` detects
  catastrophic stuck or biased source faults; it cannot detect a deterministic/backdoored
  pseudorandom stream or prove physical min-entropy.
* **VM Snapshot Detection Depends on Hypervisor Support**: Fork before starting workers;
  after multithreaded `fork()` exec before using Clathrate. Live VM snapshot cloning
  without process ID change requires hypervisor exposure of `/dev/vmgenid` (Linux) or
  explicit caller reseeding / prediction-resistant calls (`generate_pr`).

---

## 2. Local Baseline vs CI Coverage Matrix (`S1`–`S8`)

| Check / Target | CI Workflow ([`ci.yml`](../.github/workflows/ci.yml)) | Local MacBook (`aarch64-apple-darwin`) | Gap / Follow-up (`S5-F4` / `S5-F5`) |
| --- | --- | --- | --- |
| `cargo fmt --all -- --check` | Linux | Verified (clean checkout & warm runs) | None |
| Locked workspace Clippy, all targets | Linux, macOS, Windows | Verified (`0` warnings) | Remote runs pending |
| Locked tests | Debug matrix; Linux release and standalone no-default | **65/65** debug and release; **63/63** no-default (reproduced from fresh checkout in S8) | Remote runs pending |
| Rustdoc with warnings denied | Linux | Verified (`0` warnings) | Remote run pending |
| Cortex-M, WASI and browser WASM | Linux cross checks | Strict Clippy via `-Zbuild-std` passed for all three | Compile only; S5-F4 fixed |
| ASan and Miri | Linux nightly ASan (library and lifecycle); no Miri | **39/39** Rust ASan, static C++ consumers ASan+UBSan; original S5 Miri: 15 archived passes plus one separate pass | No TSan qualification; see [S5](./IMPLEMENTATION_ASSURANCE_S5_REPORT.md) |
| Valgrind Memcheck "Timecop" (`valgrind_timecop.c`) | Linux (`x86_64`) | Unsupported on macOS ARM64 | Relies on Linux CI; `valgrind_timecop.c` covers `generate` only, not `Sha3_512` conditioner (`S5-F5`) |
| Empirical statistical batteries (`PractRand 0.94`, `TestU01 1.2.3`, `NIST STS 2.1.2`) | Not in standard PR CI (deterministic emitter + 27 verifier negative/positive regressions run in `cargo test`) | Verified separately under `S6-v2.0` (`campaign_v3`) for `Xdrbg256` (`28 GiB` PractRand, `14` TestU01, `7` STS) and `Xdrbg512` (`28 GiB` PractRand, `16` TestU01, `7` STS); see [S6](./STATISTICAL_REGRESSION_S6_REPORT.md) | `Crush`, `BigCrush`, `PractRand >= 256 GiB` and `STS m=1000` deferred to soak runs; statistical tests do not prove unpredictability |
| Performance & footprint baseline (`Criterion 0.8.2` + Mach RSS / Mach-O / C11 ABI) | Bench target compiled in `clippy --all-targets`; layout/vault, pool panic-safety & 24 verifier regressions run in `cargo test` | Verified across `3` independent full Criterion runs (`96 x 3 = 288` primary series + `23 x 3 = 69` default-reseed concurrency series, zero `--quick`) + `#![no_std]` `.o` `__text` (`8.30 KiB` `opt-z`), stripped `dylib` (`393.8 KiB` / `345.5 KiB`), dead-stripped C11, and `64`-handle Mach RSS (`21.00 KiB`/handle); see [S7](./PERFORMANCE_BASELINE_S7_REPORT.md) | `Mac15,6` (`16 KiB` pages) only; Linux `4 KiB`-page / `x86_64` / Windows baselines pending; performance does not establish security strength |
| Audit package, SBOM, link/manifest integrity & fresh `git clone` reproduction (`S8`) | Deterministic check via `tools/s8_audit_verifier.py` (`32` self-tests) | Verified across `41`-file manifest, `66/66` `Cargo.lock` SBOM entries (`3 + 6 + 11 + 46`), `18` per-claim dispositions, all local Markdown links/anchors across `15` `.md` files, `14` session bundle digests (`s4`–`s8_final_signoff_v2` `50`-file manifest + 4-step log reconciliation), and fresh `git clone` reproduction; see [S8](./AUDIT_PACKAGE_S8.md) | External cryptographic, entropy, and multi-OS lab reviews required before production release |

---

## 3. Complete Security Claims Register (`S8`)

Dispositions use five explicit categories:
* **`Supported (scoped)`**: Verified locally within the stated mathematical or platform scope; does not extrapolate beyond stated assumptions.
* **`Qualified`**: Verified locally with documented behavioral caveats, parameter preconditions, or platform bounds that integrators and reviewers must observe.
* **`Pending external review`**: Implemented and locally tested, but depends on third-party cryptanalysis, binary side-channel audit, or unrun hardware/OS targets.
* **`Unverified (release blocker)`**: Not established by current evidence; blocks any production reliance on the claim until resolved.
* **`Withdrawn (release blocker)`**: Unconditional claim withdrawn based on local counter-evidence (`S4-F5`/`V2`); blocks any claim of compromised-OS hybrid security until redesigned and physically qualified.

| Claim ID | Variant/platform | Requirement and assumptions | Code | Evidence and limits | Disposition |
| --- | --- | --- | --- | --- | --- |
| **PRIM-01** | `Sha3_512`, `Shake256` (all targets) | Byte-for-byte conformance to NIST FIPS 202 (`Keccak-p[1600, 24]`, `pad10*1` `0x06` / `0x1F`) across empty, rate-boundary (`72 B`, `136 B`), multi-block, and incremental streaming calls; assumes standard Rust/LLVM semantics | [`clathrate-core/src/lib.rs`](../clathrate-core/src/lib.rs) | Pinned NIST CSRC PDFs + CAVS 19.0 `.rsp` KATs + fail-closed OpenSSL 4.1.1 `_hashlib` differential + 3D bit-cube spec model in [`cryptographic_conformance.rs`](../clathrate-core/tests/cryptographic_conformance.rs) ([S2](./CONFORMANCE_S2_REPORT.md)). Primitive conformance is **not** CAVP certification or FIPS 140-3 module validation. | **Supported (scoped)** |
| **PRIM-02** | `Shake512` (all targets, non-FIPS track) | Conformance to 24-round `Keccak[c=1024](M \|\| 1111, d)` (`r = 72 B`, `0x1F` pad), matching `smuellerdd/leancrypto` `lc_shake512` | [`clathrate-core/src/lib.rs`](../clathrate-core/src/lib.rs) | Embedded `leancrypto` `XDRBG-512` KATs + 3D bit-cube `Keccak[1024]` boundary/streaming checks ([S2](./CONFORMANCE_S2_REPORT.md)). Not specified in NIST FIPS 202; no external OpenSSL equivalent; C `leancrypto` inspected at commit `ae226383`, not linked locally. | **Qualified (non-FIPS; pending external C differential)** |
| **DRBG-01** | `Xdrbg256` (all targets, primary candidate) | Conformance to Kelsey–Lucks–Müller ToSC 2024(1) Algorithm 2 (`SHAKE256`, `\|V\| = 64 B`, `maxout = 344 B`, `encode = 85n + \|alpha\|` for `n in {0,1,2}`, `\|alpha\| <= 84`) | [`clathrate-core/src/lib.rs`](../clathrate-core/src/lib.rs) | `leancrypto` `EXP1`/`EXP83`/`EXP84` KATs + `143`-pair spec-model & `88`-pair OpenSSL reseed/boundary matrices ([S2](./CONFORMANCE_S2_REPORT.md)) + `28 GiB` PractRand, `14` TestU01 & `7` NIST STS runs ([S6](./STATISTICAL_REGRESSION_S6_REPORT.md); uniformity != unpredictability). Multi-chunk `\|dest\| > 344` + `\|alpha\| > 0` absorbs `alpha` on chunk `0` and `&[]` on chunks `i >= 1`, differing from `leancrypto`/`CycloneCRYPTO` outer loops. | **Qualified (multi-chunk `alpha > 0` convention pending external review)** |
| **DRBG-02** | `Xdrbg256` (all targets, classical vs quantum strength) | Theoretical NIST PQC Category 5 design target ($c/2 = 256\text{ b}$ classical, `128`-bit Grover search at $H_{\text{reseed}} \ge 256\text{ b}$, `192`-bit Grover at $H_{\text{init}} \ge 384\text{ b}$, `256`-bit Grover state search on $\lvert V \rvert = 512\text{ b}$, `~171`-bit generic $c/3$ QROM sponge collision bound) per ToSC 2024 Table 2; requires genuine conditional min-entropy in seeds and bounded calls/reseed (`DEFAULT_MAX_GENERATE_CALLS = 2^20`, `DEFAULT_MAX_BYTES_PER_SEED = 64 MiB` by default, strictly below SP 800-90A's `2^48` ceiling; caller-overridable via `set_reseed_limits`) | [`clathrate-core/src/lib.rs`](../clathrate-core/src/lib.rs), [`PROOFS_AND_MATH.md`](./PROOFS_AND_MATH.md) | Ideal-XOF reduction in ToSC 2024 Theorem 1 & Table 2 + local conformance/invariant checks ([S2](./CONFORMANCE_S2_REPORT.md), [S3](./MATH_VERIFICATION_S3_REPORT.md)). Theoretical model target, not an independently validated property or SP 800-90A Rev. 1 approved DRBG; does **not** claim `256`-bit unconditional Grover query security at `256`-bit reseed entropy; depends on `ENT-01`/`ENT-02`/`ENT-03` seed entropy. | **Qualified (scoped to Category 5 / 128-bit Grover reseed bound; pending external review)** |
| **DRBG-03** | `Xdrbg512` (all targets, non-FIPS experimental track) | Extended `512`-bit classical and `256`-bit Grover seed/state security (`~341`-bit generic $c/3$ QROM sponge bound) via `SHAKE512` ($c = \lvert V \rvert = 1024\text{ b}$, `maxout = 304 B`) when $H_{\text{init}} \ge 768\text{ b}$ and $H_{\text{reseed}} \ge 576\text{ b}$ | [`clathrate-core/src/lib.rs`](../clathrate-core/src/lib.rs), [`PROOFS_AND_MATH.md`](./PROOFS_AND_MATH.md) | `leancrypto` KATs + `110`-pair spec-model lifecycle matrix ([S2](./CONFORMANCE_S2_REPORT.md)) + separate `28 GiB` PractRand, `16` TestU01 & `7` NIST STS runs ([S6](./STATISTICAL_REGRESSION_S6_REPORT.md)). Uses non-FIPS `SHAKE512` and 2-block counter-mode `SHA3-512` seed expansion; lacks external C library differential and independent cryptanalysis. | **Pending external review (non-FIPS experimental track)** |
| **DRBG-04** | `Xdrbg256`, `Xdrbg512` (all targets, backtracking resistance) | Pre-compromise **backtracking resistance** (enhanced backward secrecy): each sub-chunk ($\le 344\text{ B}$ / $\le 304\text{ B}$) and `0`-byte `generate(&mut [], alpha)` call overwrites `V` with fresh XOF output before returning bytes, enforces `max_calls_between_reseeds`, zeroizes `dest` on error, and zeroizes `V`/sponge state on `Drop` | [`clathrate-core/src/lib.rs`](../clathrate-core/src/lib.rs) | Exhaustive `255`-pair tag bijection + `16,755,456` overlong `alpha` rejections + `2,000`-trace state-machine model check in [`math_verification.rs`](../clathrate-core/tests/math_verification.rs) ([S3](./MATH_VERIFICATION_S3_REPORT.md)). Public `xdrbg_encode_tag` requires caller `domain <= 2` (`S3-F1`); `Zeroize` clears Rust struct memory, not compiler-spilled CPU registers or stack frames without assembly barriers. | **Supported (scoped; `S3-F1` & register/stack spill caveats)** |
| **DRBG-05** | `Xdrbg*`, `ClathrateRbg*`, `GlobalClathrateRbg` (all targets, prediction resistance & compromise recovery) | **Prediction resistance & post-compromise recovery**: compromising state $V_t$ exposes future autonomous `generate` outputs until fresh min-entropy ($\ge 256\text{ b}$ / $\ge 576\text{ b}$ conditional on adversary view) is mixed via `reseed`, `generate_pr` / `fill_pr` (SP 800-90C `RBG2`-style per-request reseed), or timed/call/byte auto-reseed (`300 s`, `1,048,576` calls, `64 MiB`) | [`clathrate-core/src/lib.rs`](../clathrate-core/src/lib.rs), [`engine.rs`](../clathrate-sys/src/engine.rs) | Lifecycle, failed-PR dirty-buffer zeroization, timer/call/byte auto-reseed, and shard-poisoning tests in [`lifecycle_and_concurrency.rs`](../clathrate-sys/tests/lifecycle_and_concurrency.rs) ([S5](./IMPLEMENTATION_ASSURANCE_S5_REPORT.md)). Autonomous `generate` alone does **not** provide prediction resistance; `global_reseed()` updates the 4 global shards sequentially (not atomically, `S5-F3`); recovery fails against a compromised OS unless a qualified physical source supplies full conditional entropy (`COND-02`). | **Qualified (requires fresh uncompromised entropy on reseed / `generate_pr`)** |
| **COND-01** | `EntropyAccumulator` (all targets) | Canonical length-delimited source framing (`0xA5 \|\| idx \|\| kind \|\| le32(\|id\|) \|\| id \|\| le32(\|raw\|) \|\| raw`) and `SHA3-512` conditioning (`384,000`/`320,000` nominal mbit for `64 B` `Xdrbg256`; `768,000`/`576,000` nominal mbit for `128 B` `Xdrbg512`) | [`clathrate-core/src/health.rs`](../clathrate-core/src/health.rs) | Left-inverse parser over `2,000` adversarial transcripts + `2,000` production conditioner checks ([S3](./MATH_VERIFICATION_S3_REPORT.md)) + OpenSSL `SHA3-512` differential ([S2](./CONFORMANCE_S2_REPORT.md)). Single-block `64 B` output uses the SP 800-90B §3.1.5.1.1 `SHA3-512` primitive (`n_out = 512`), whereas `128 B` `Xdrbg512` init uses 2-block counter mode (`counter = 1, 2`, custom KDF extension); credits are nominal accounting, not measured min-entropy. | **Qualified (pending external cryptographic composition review)** |
| **COND-02** | `ClathrateRbg*` `strict_hybrid` / `CLATHRATE_FLAG_STRICT_HYBRID` (all OS targets) | Unprivileged multi-source mixing preserves full 256/512-bit RBG security even if the host OS CSPRNG (`getrandom` / `getentropy` / `ProcessPrng`) is deterministically backdoored or predictable | [`clathrate-core/src/health.rs`](../clathrate-core/src/health.rs), [`engine.rs`](../clathrate-sys/src/engine.rs) | Disproved as an unconditional guarantee in [`entropy_source_model.rs`](../clathrate-sys/tests/entropy_source_model.rs) ([S4](./ENTROPY_ASSESSMENT_S4_REPORT.md), `S4-F5`/`V2`): additive credit pooling credits `480,000 mbit` to `OsEntropySource::new()` in Round `0` and pulls only `1` `CpuJitterSource` batch (`8` `u64` words = `4.0` nominal bits), high-level APIs cannot zero built-in OS credit, and `ENT-01` physical min-entropy is unestablished. | **Withdrawn (release blocker for compromised-OS hybrid claims)** |
| **HLTH-01** | `Sp90bHealthMonitor`, `MonitoredSource` (all targets) | Floating-point-free SP 800-90B §4.3 `1,024`-sample startup gate, §4.4.1 integer `RCT`, §4.4.2 Q38/`u128` binomial `APT`, immediate mid-window batch rejection, and permanent quarantine latch | [`clathrate-core/src/health.rs`](../clathrate-core/src/health.rs) | Exhaustive `4,096,000` RCT pairs, `24,000` Q38 points, `65,000` recurrence curves, `180,000` 160-digit Decimal APT checks (`4.33%` of configured triples), and `2,000`-trace automaton checks ([S3](./MATH_VERIFICATION_S3_REPORT.md)). Caveats: `e=50` Q38 underflow plateau for custom `h_mbit >= 24,803` (`S3-F2`); `2^-e` is an IID binomial tail, not a general non-IID per-window false-alarm bound (`S3 V1`); recovery resets intermittent strike count (`S3-F3`); pre-health error leaves `dest` untouched until caller zeroizes (`S3-F4`); period-25 deterministic clock passes both `probe_timer_granularity` and `RCT`/`APT` (`S4-F3`/`V3`). | **Qualified (`S3-F2`..`S3-F4`, `S3 V1`, `S4-F3` limits)** |
| **ENT-01** | `CpuJitterSource` (`Mac15,6` macOS ARM64 & all OS targets) | Unprivileged `64`-subround L1/ALU timing jitter delivers `>= 500 mbit` (`0.500 bit`) conditional min-entropy per `u64` word across restarts and ambient scheduler states | [`clathrate-sys/src/sources.rs`](../clathrate-sys/src/sources.rs) | Investigated via NIST `SP800-90B_EntropyAssessment` `v1.1.8` (`40` `ea_non_iid`, `12` `ea_iid`, `21` `ea_restart` runs) in [S4](./ENTROPY_ASSESSMENT_S4_REPORT.md): byte-projection history truncation (`S4 V1`), `rotl(1) ^ delta` adjacent-bit cancellation (`S4-F2`), Background-QoS `exec_cold_lsb0` `H_r = 0.470 < 0.500`, `debug` `inproc_cold_lsb0` sanity failure (`301 > 268`), within-session `LRS` drift, and `0` runs on Linux/Windows/`x86_64`. | **Unverified (release blocker for physical-entropy & ESV claims)** |
| **ENT-02** | `OsEntropySource` (macOS, Linux, Windows, WASI, Browser WASM) | Host kernel/runtime CSPRNG (`getentropy`, `SYS_getrandom`, `ProcessPrng`/`BCryptGenRandom`, WASI/WebCrypto `getrandom`) delivers healthy conditioned randomness justifying `7,500 mbit/B` accounting credit under standard OS trust | [`clathrate-sys/src/platform.rs`](../clathrate-sys/src/platform.rs), [`sources.rs`](../clathrate-sys/src/sources.rs) | Exercised dynamically on macOS ARM64 (`getentropy(2)` `<= 256 B` chunking) in S1–S7; compile-checked via `-Zbuild-std` Clippy on `wasm32-wasip2` and `wasm32-unknown-unknown` (`wasm-js`) in [S5](./IMPLEMENTATION_ASSURANCE_S5_REPORT.md). Represents a **platform CSPRNG trust assumption** (kernel DRNG output, not raw physical noise); Linux and Windows syscalls not executed locally. | **Qualified (platform CSPRNG trust assumption; macOS runtime only)** |
| **ENT-03** | `CpuHwRngSource` (`RDSEED` / `RNDRRS`) & custom `SeedSource` | Optional CPU seed instructions (`4,000 mbit/u64` with `1,024`-retry loop) and caller-supplied `SeedSource` implementations satisfy their configured credits and fail closed when unavailable | [`clathrate-sys/src/sources.rs`](../clathrate-sys/src/sources.rs) | Unavailable-`RNDRRS` fail-closed `Err(SourceReadError)` + buffer zeroization verified on `Mac15,6` (`FEAT_RNG` absent) and custom `0`-credit / multi-source health gating verified in [`entropy_source_model.rs`](../clathrate-sys/tests/entropy_source_model.rs) ([S4](./ENTROPY_ASSESSMENT_S4_REPORT.md)). Live `x86_64` `RDSEED` and ARMv8.5 `FEAT_RNG` `RNDRRS` paths have **not** been executed on supporting silicon. | **Pending external review (hardware lab required)** |
| **VAULT-01** | `SecurePageBox`, `ClathrateRbg*`, `GlobalClathrateRbg` (Unix, Windows, WASM) | Page-aligned vault allocation (`mmap`/`VirtualAlloc`), `mlock`/`VirtualLock`, dump/fork advice (`MADV_DONTDUMP`/`MADV_WIPEONFORK`), volatile canary check, and `PID`+`atfork`/create-time token detect single-threaded process `fork()` and reinitialize child streams before output | [`clathrate-sys/src/secure_page.rs`](../clathrate-sys/src/secure_page.rs), [`platform.rs`](../clathrate-sys/src/platform.rs), [`engine.rs`](../clathrate-sys/src/engine.rs) | Verified on `Mac15,6` (`16 KiB` pages, `32/32` `mlock=true`, `21.00 KiB`/handle Mach RSS in [S7](./PERFORMANCE_BASELINE_S7_REPORT.md)), simulated canary wipe, Rust ASan (`39/39`), and isolated Rust/C++ single-threaded `fork()` divergence ([S5](./IMPLEMENTATION_ASSURANCE_S5_REPORT.md)). Multithreaded `fork()` without `exec` is **unsupported** (`S5-F1`); Linux `MADV_WIPEONFORK`/`MADV_DONTDUMP` and Windows `VirtualLock` not executed locally; WASM uses aligned heap without page lock. | **Qualified (macOS single-threaded `fork()` & `mlock` only)** |
| **VAULT-02** | `OsPlatform::execution_context_token` (Linux `/dev/vmgenid` & non-Linux guests) | Automatic detection of live VM snapshot/clone restoration without process ID change via zero-syscall `mmap` read of `/dev/vmgenid` | [`clathrate-sys/src/platform.rs`](../clathrate-sys/src/platform.rs) | Code path exists on `target_os = "linux"`/`"android"` only and silently falls back to `[0u8; 16]` when `/dev/vmgenid` is absent or unreadable; macOS, Windows, WASM, and bare-metal have no VM-generation counter signal ([S5](./IMPLEMENTATION_ASSURANCE_S5_REPORT.md)). Zero hypervisor snapshot-restore tests have been executed locally. | **Unverified (release blocker for VM snapshot-safety claims)** |
| **SIDE-01** | `Keccak-f[1600]`, `Xdrbg*`, `Sha3_512`, `rng` (all targets) | Resistance to timing and cache-access side channels on secret DRBG state, seeds, and generated bytes | [`clathrate-core/src/lib.rs`](../clathrate-core/src/lib.rs), [`valgrind_timecop.c`](../clathrate-ffi/tests/valgrind_timecop.c) | Rust sponge and `XdrbgCore` avoid secret-dependent branches and table lookups; [`ci.yml`](../.github/workflows/ci.yml) configures Linux `x86_64` Valgrind Memcheck Timecop on `clathrate_generate`. Not executed on macOS ARM64 (`Valgrind` unsupported); `valgrind_timecop.c` does **not** taint `Sha3_512` conditioning (`S5-F5`); Lemire rejection loop count depends on rejected public-bound draws; no compiled machine-code instruction audit across LLVM targets/profiles. | **Pending external review (Linux CI run + conditioner taint + asm audit needed)** |
| **RNG-01** | `RbgRngExt`, `ClathrateRng*`, `GlobalClathrateRng` (all targets) | Exact zero-modulo-bias bounded integer sampling (`Lemire` widening multiply) and exact `24`-bit (`f32_01`) / `53`-bit (`f64_01`) dyadic `[0, 1)` IEEE-754 float conversion assuming ideal uniform RBG words | [`clathrate-core/src/rng.rs`](../clathrate-core/src/rng.rs), [`engine.rs`](../clathrate-sys/src/engine.rs) | Algebraic bijection proof ([`PROOFS_AND_MATH.md`](./PROOFS_AND_MATH.md)), exhaustive `w = 8` (`65,024`) & `w = 12` (`16,769,024`) Lemire checks, `4! = 24` `try_shuffle` bijection, exhaustive `2^24` `f32_01` significands, `53`-binade `f64_01` checks ([S3](./MATH_VERIFICATION_S3_REPORT.md)), and $\chi^2$ test (`proof_suite.rs`). Unbiasedness is relative to the underlying RBG output distribution. | **Supported (scoped)** |
| **ABI-01** | `clathrate-ffi` & `clathrate.h` (C11, C++17/20, `liboqs`) | Panic-safe `extern "C"` boundary (`catch_unwind`), `NULL`/flag/variant validation, `SIGABRT` fail-closed termination on `clathrate_oqs_randombytes` & direct `clathrate_rng_*` errors, and C11/C++17/C++20 link compatibility | [`clathrate-ffi/src/lib.rs`](../clathrate-ffi/src/lib.rs), [`clathrate.h`](../clathrate-ffi/include/clathrate.h) | Verified on macOS ARM64 across `16` macros and all `23` C functions in static/dynamic C11/C++17/C++20 consumers (with ASan+UBSan on static C++ consumers and `SIGABRT` checks) + Miri boundary test ([S5](./IMPLEMENTATION_ASSURANCE_S5_REPORT.md)) + C11 latency/RSS probe ([S7](./PERFORMANCE_BASELINE_S7_REPORT.md)). Callers must pass valid disjoint buffers, serialize per-handle calls, and discard output buffers on non-zero status (`S5-F2`/`S5-F3`); `clathrate.h` is manually maintained (`cbindgen` not wired in build); Windows C/C++ consumers not executed locally. | **Qualified (macOS Unix consumers verified; caller buffer/handle preconditions apply)** |

---

## 4. Pinned Workspace Source Snapshot Manifest (`S1`–`S8`)

Because the repository currently has an uncommitted `main` branch (`git rev-parse --verify HEAD`
has no commits yet), Sprint 1 through Sprint 8 pin all `41` non-tracker workspace files via a
deterministic SHA-256 manifest. Reproduce with:

```sh
git ls-files --cached --others --exclude-standard \
  | grep -vE '^docs/(ASSURANCE_ROADMAP|SECURITY_CLAIMS_REGISTER|CONFORMANCE_S2_REPORT|MATH_VERIFICATION_S3_REPORT|ENTROPY_ASSESSMENT_S4_REPORT|IMPLEMENTATION_ASSURANCE_S5_REPORT|STATISTICAL_REGRESSION_S6_REPORT|PERFORMANCE_BASELINE_S7_REPORT|AUDIT_PACKAGE_S8)\.md$' \
  | LC_ALL=C sort \
  | xargs shasum -a 256
```

* **Composite Manifest SHA-256** (`shasum -a 256` of the sorted 41-line output above):
  `747352ee3390bc15a7aa1d4f4643a46cdf0e36cba2351548932f7028c36c659b`

```text
edd8cdb0221e14b2299e2b75734cac9ec102d80d76a38767f6582b0f9b122106  .github/workflows/ci.yml
4e931b069f0117a306a12e90d0b66a58ab8d7c40a6036246b982f766517d31c9  .gitignore
4946b2d0c6a9442b4346f944fa6aa7adc1e63f46ac2429bb4a36ca78cc24b238  Cargo.lock
a882d5c60c0b40b8c1fa08e548db73e9795f1a4068e60a925d45f50ca1ca2698  Cargo.toml
c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4  LICENSE
7079dc6a9ae86f5510270beed5ffb78ccea9b517318e94e24d092336e879e2ab  README.md
7145ec3ba3e9a73a596b41b0a12be0eabe9bf9228187e2a6878b9bee4b5669f5  SECURITY.md
bc75f2be186b012f4b22ce3b95cac3194854fad89e208050115411a02aec1a83  clathrate-core/Cargo.toml
e114ba65806728a0aad80fea9d634f43536e0580ef48e985f831616f67499491  clathrate-core/README.md
7b6c08e8c23f45521f3f6890b2b0ddfe87951c6da98b4e50c0c6f0e12545afe4  clathrate-core/src/health.rs
2393839e6eca7cb995493fc2566783065b531ae5d2123b5da091b92f50996b49  clathrate-core/src/lib.rs
4b80390380b1aef5c4d94722fe1295cdfb1a6ec84abd0e2d9f383ce86056fd0f  clathrate-core/src/rng.rs
67ad5a5f9af619a6f1048dac805cc0a303b51a063c98393ff4560e4efb7f84d5  clathrate-core/tests/cryptographic_conformance.rs
e184b0a81cd6def76ccb0197e1c8646b53895befd32174be91c343fd1aee538e  clathrate-core/tests/math_verification.rs
0cc80ee56b9399ac3214fa7cc527687d45b538a00bf15fafb9a92ab5fea1d5e0  clathrate-core/tests/statistical_regression_streams.rs
b4d04cf0032d1d32f12ddd53220cabdc43bd76c9226d77019990f0c7baad13b1  clathrate-ffi/Cargo.toml
eb32dcd5cf327a5746279cdbd8a244ffa11985eb06d46efa0a857710e341ff63  clathrate-ffi/README.md
a1f791b81b7117667c691aec3da59a70c3d59e0e8812a559334f7f8fad0060df  clathrate-ffi/cbindgen.toml
f3f4b5027b4af4f94a99abb7a1866b5d343b56572dc7304490210c245036595a  clathrate-ffi/include/clathrate.h
3a8b178cd715ac643867a2af23ddb32edc72da4f1416c2b47da25ec5e882bbf8  clathrate-ffi/src/lib.rs
e84f458ead0a1f0434a417b1547cf7e6ce1bb13c33a82890a6a6ca456af8f733  clathrate-ffi/tests/c_abi_smoke.rs
34a1f8a8804bec79f2a35e82029c4a5588114849bd85e2194abd21516e2205b0  clathrate-ffi/tests/ffi_lifecycle_and_cpp_abi.rs
407726f6315e995bc9cd36daf6016bdb8094336cde23bbbcfaa667193b1d6497  clathrate-ffi/tests/valgrind_timecop.c
56b8cfe35184647be73ae63de691e3456dd3337ecdee468ed97f52426ad9947c  clathrate-sys/Cargo.toml
91ddf3baeb80f89350a48b6c6d47d155b23a21df5d6d9f8f0dcf643fdda36a9b  clathrate-sys/README.md
b8850661f84376b8fd7b9d4eabdad7311f31f76b20f8036790289ed3a9ab009f  clathrate-sys/benches/rbg_vs_os.rs
f7116ab0989aa4f95500ff0426e2d0829b64a9b65993d2409e1d681a91c6a26f  clathrate-sys/src/engine.rs
ccee306f2a7491a56d237da1f18d7431ec025e5189d1b08048a68a4107e8d296  clathrate-sys/src/lib.rs
185fd0b4fb883f0e83ced191c18e4072162138344b66fa284b90fbff4de43e6e  clathrate-sys/src/platform.rs
288b4d9f0c9da299d5c2632fc806a22ae16648e0ae8144023d8805ae4547f934  clathrate-sys/src/secure_page.rs
f2b943f6a76e4b5284e434430dc05856e4185a6235d178e3ed85736d77c92537  clathrate-sys/src/sources.rs
4fa8d1b60292dab72b00bb7e728fc28054cfeaa357e3e90fb118b51e6e3bee7d  clathrate-sys/tests/dyadic_float_verification.rs
dd34f182796362fd16d4afaccdbc786665bced5f1e7f4541cdcb51e830c4bf40  clathrate-sys/tests/entropy_source_model.rs
20a9fbc5b81cd9eaa0eb9a109efa43a9e52b2d84e4950c8ce301ab7ea271f86b  clathrate-sys/tests/lifecycle_and_concurrency.rs
bb1b8e98fc5806cd092a040eacd8ab92ffba3e4f1e29773a5a8cb515f484e61a  clathrate-sys/tests/performance_and_footprint.rs
db2acbabc0b904e598f5a27009c48f7c9d7f230b7e3e54308a8557785d9705ec  clathrate-sys/tests/proof_suite.rs
fb6b99568b5f5e7a22bef802dcad4e7029cc1d9f8d2f87c6c1eed3430a4c0c9d  docs/PROOFS_AND_MATH.md
09be8aec6f8bf735fba1955718a3cdb98d9ea2607ea4908e1cbec2fa809bb90a  tools/s4_replay.py
51567aa74902899779aee9c984a4f1d3072ddc8abb7df9cb546914bdf42d43b9  tools/s6_statistical_runner.py
2aaf3ffe0d41fedaa534c3730985d65df217d668c51b0e0d4ecc02a6b952005b  tools/s7_perf_runner.py
b6139c368281b16f6aaddfb7c7339b799b36865e557b288c746665225c637de0  tools/s8_audit_verifier.py
```
