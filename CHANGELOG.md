# Changelog

## Unreleased

- Added `new_lazy_os_credit_only` to the isolated Rust engines. This opt-in
  counts only OS input toward seed eligibility; healthy supplemental inputs
  are mix-only. Existing constructors, global APIs, and the C ABI are unchanged.

- Added `clathrate-rng`, an experimental Rust entry point for fallible byte
  generation and inclusive integer sampling, with runnable quickstart and
  isolated-generator examples. The C ABI and existing Rust APIs are unchanged.
- Added an offline-capable Rust package preflight, a relocatable shared C
  package for CMake consumers, and a developer guide preview with tested
  Rust cookbook examples. The preview workflow does not publish releases.

- Added Browser WASM (`wasm32-unknown-unknown` + `wasm-js`) runtime integration
  coverage in CI via
  [`clathrate-ffi/tests/browser_wasm_runtime.rs`](clathrate-ffi/tests/browser_wasm_runtime.rs)
  and [`tools/browser_wasm_runner.py`](tools/browser_wasm_runner.py) (`21`
  `-BOO` self-tests, SHA-256-verified `wasm-bindgen 0.2.130 --target web` CLI
  and `playwright-core 1.66.1` / Headless Chromium `161.0.8219.4` execution
  across `debug`/`release` and default/`--no-default-features` consumer builds
  plus standalone `cdylib` `clathrate.wasm`, covering `WebAssembly.instantiateStreaming`,
  sentinel-guarded draws up to `65,600 B`, direct JS linear-memory `clathrate_*`
  calls, controlled missing/throwing/mid-session-degraded WebCrypto fixtures,
  pre-abort buffer zeroization + V8 `WebAssembly.RuntimeError: unreachable`
  stack verification, and negative HTTP-404 load rejection) (`#22`).

- Added WASI Preview 2 (`wasm32-wasip2`) runtime integration coverage in CI via
  [`clathrate-ffi/tests/wasi_preview2_runtime.rs`](clathrate-ffi/tests/wasi_preview2_runtime.rs)
  and [`tools/wasi_preview2_runner.py`](tools/wasi_preview2_runner.py) (`18`
  `-BOO` self-tests, SHA-256-verified Wasmtime `v52.0.1` archive and cached
  executable checks across `debug`/`release` and default/`--no-default-features`
  builds, plus live `abort_oqs_null` WebAssembly `unreachable` trap detection),
  and fixed WASI `OsPlatform::execution_context_token()` in
  [`clathrate-sys/src/platform.rs`](clathrate-sys/src/platform.rs) to return
  `[0u8; 24]` instead of a stack-frame address that triggered spurious per-call
  DRBG re-instantiation (`#21`).
- Updated `libc` from `0.2.191` to `0.2.192` in [`Cargo.lock`](Cargo.lock) while
  preserving the frozen S8 audit report (`#41`).

- Fixed GitHub Markdown table-pipe and MathML backslash-unescape rendering quirks
  in [`docs/CONFORMANCE_S2_REPORT.md`](docs/CONFORMANCE_S2_REPORT.md),
  [`docs/MATH_VERIFICATION_S3_REPORT.md`](docs/MATH_VERIFICATION_S3_REPORT.md),
  [`docs/ENTROPY_ASSESSMENT_S4_REPORT.md`](docs/ENTROPY_ASSESSMENT_S4_REPORT.md),
  and [`docs/STATISTICAL_REGRESSION_S6_REPORT.md`](docs/STATISTICAL_REGRESSION_S6_REPORT.md)
  (updating their reviewed SHA-256 pins in [`docs/AUDIT_PACKAGE_S8.md`](docs/AUDIT_PACKAGE_S8.md)
  and [`tools/s8_audit_verifier.py`](tools/s8_audit_verifier.py) while keeping
  [`docs/assurance/S8.sha256`](docs/assurance/S8.sha256) and all historical
  findings untouched).
- Added opt-in native `RDSEED` (`x86_64`) and `FEAT_RNG` / `RNDRRS` (`ARM64`)
  hardware compatibility tests and sanitized reporting via
  [`clathrate-sys/tests/hardware_rng_compatibility.rs`](clathrate-sys/tests/hardware_rng_compatibility.rs),
  [`tools/hw_rng_compat_runner.py`](tools/hw_rng_compat_runner.py), and
  [`.github/workflows/hardware-rng.yml`](.github/workflows/hardware-rng.yml),
  distinguishing `PASS`, `UNSUPPORTED`, `INCONCLUSIVE`, `SKIPPED`,
  `RUNNER_ALLOCATION_FAILURE`, and `FAIL` while emitting zero raw random output
  and inferring no additional entropy credit; verified `x86_64 RDSEED` `PASS`
  across Linux (`AMD EPYC 7763`), Windows Server 2025 (`AMD64 Family 25`), and
  macOS (`Intel Core i7-8700B`) plus `ARM64` `UNSUPPORTED` negative-path
  contracts on Linux (`ARM Neoverse N2`) and Apple M3 Pro (`#24`).
- Added automated Cargo advisory, SPDX license, registry-source, and pinned C
  `leancrypto` provenance checks across both `Cargo.lock` (`66` crates) and
  `fuzz/Cargo.lock` (`13` crates) via [`deny.toml`](deny.toml),
  [`tools/dependency_exceptions.toml`](tools/dependency_exceptions.toml),
  [`tools/dependency_policy_audit.py`](tools/dependency_policy_audit.py) (`27`
  static / `30` live `cargo-deny 0.22.3` synthetic pass/failure fixtures with
  workspace-isolated exception rendering, cached-binary SHA-256 verification,
  strict JSONL summary checks, and `BSD-3-Clause` + `BSD-2-Clause` `leancrypto`
  attribution in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)),
  [`.github/workflows/dependency-audit.yml`](.github/workflows/dependency-audit.yml),
  and [`docs/dependency-policy.md`](docs/dependency-policy.md) (`#26`).
- Added a separate non-blocking scheduled and manually dispatchable macOS ARM64
  GitHub Actions workflow ([`.github/workflows/macos-arm64.yml`](.github/workflows/macos-arm64.yml))
  for reviewed `main`-branch code alongside required `macos-26-intel` CI,
  recording native `Darwin arm64` / `aarch64-apple-darwin` host details, running
  locked workspace Clippy, debug/release tests, `--no-default-features`,
  documentation examples, and deterministic C `leancrypto` differential tests,
  and classifying runner allocation timeouts separately from test failures (`#23`).
- Hardened `clathrate-sys/tests/entropy_source_model.rs` for architectural
  ARMv8.5 `FEAT_RNG` (`RNDRRS`) and x86 `RDSEED` transient hardware-TRNG
  reseed underflow (`PSTATE.Z = 1` / `CF = 0`) observed on `FEAT_RNG`-enabled
  `ubuntu-24.04-arm` runners, adding deterministic transient-underflow quorum
  and buffer-zeroization regressions (`#33`).
- Added native Linux ARM64 (`ubuntu-24.04-arm`, `aarch64-unknown-linux-gnu`) CI
  coverage executing locked workspace Clippy, debug and release workspace tests
  (including `SYS_getrandom`, `SecurePageBox`, single-threaded `fork()`, and
  `gcc`/`g++` C11/C++17/C++20 `staticlib` ASan+UBSan and `libclathrate.so` ABI
  consumers), `--no-default-features`, documentation examples, and deterministic
  C `leancrypto` differential checks (`#18`).
- Added a dated post-S8 assurance status report
  ([`docs/assurance/POST_S8_ASSURANCE_STATUS.md`](docs/assurance/POST_S8_ASSURANCE_STATUS.md))
  reconciling `RB-01`–`RB-05` with `#4`–`#7` and `#15`, and updated
  [`docs/reference.md`](docs/reference.md) to separate native runtime execution
  (`macos-26-intel` CI vs local Apple Silicon) from cross-compiled targets (`#17`).
- Added an automated Linux `x86_64` QEMU `-device vmgenid` live VM
  snapshot-restore harness (`tools/qemu_vmgenid_runner.py` and
  `clathrate-sys/tests/vmgenid_snapshot_probe.rs`) verifying pre-draw
  `OsPlatform::execution_context_token()` rotation, `VaultedDrbg`
  re-instantiation, sibling stream divergence, and unchanged-GUID negative
  controls, and documented mainline Linux `drivers/virt/vmgenid.c` `/dev/vmgenid`
  availability limits (`#6`).
- Added an isolated out-of-workspace C `leancrypto` (`ae226383c455`) differential
  conformance and `libFuzzer` suite under [`fuzz/`](fuzz/README.md) covering
  `Sha3_512`, `Shake256`, `Shake512`, `Xdrbg256`, and `Xdrbg512` (including
  multi-chunk `alpha` and `0`-byte `generate` characterization) without touching
  root `Cargo.toml` or `Cargo.lock` (`#5`).
- Extended Valgrind Memcheck Timecop secret-poisoning checks (`valgrind_timecop.c`
  and `valgrind_timecop_conditioning.rs`) to `Sha3_512`, `EntropyAccumulator`
  raw source frames, `Xdrbg256`/`Xdrbg512` `instantiate` + `reseed` + `generate`,
  and vaulted `ClathrateRbg*` engines, and added cross-target `keccak_f1600`
  release disassembly auditing (`tools/keccak_asm_audit.py`) across `x86_64`,
  `aarch64`, and `thumbv7em-none-eabihf` (`#7`).
- Added native Windows MSVC (`cl.exe`) C11, C++17, and C++20 `staticlib` and
  `cdylib` (`clathrate.dll`) ABI consumer tests in `clathrate-ffi` (`#4`).
- Hardened repository maintenance (`S9`): decoupled `.github/` workflow updates
  from `docs/assurance/current.sha256` for Dependabot compatibility, pinned
  GitHub Actions to commit SHAs, added a dedicated `Rust 1.87.0` MSRV CI job,
  tightened Windows Python fallback error propagation, and enforced
  `publish = false` crate-packaging checks.
- Verified GitHub Actions CI across Linux (including AddressSanitizer and
  Valgrind Timecop), macOS, Windows MSVC (`58` native tests), bare-metal
  `no_std` and WASM targets; added repository templates and Dependabot config.
- Documented project ownership, contributor licensing and
  [third-party test-vector attribution](THIRD_PARTY_NOTICES.md).

- Added a [documentation index](docs/README.md), checked Rust and C examples,
  integration guidance, target coverage and a separate assurance index.
- Separated public documentation checks from the original S8 snapshot.
  No generator, ABI or dependency changes.
- Qualified security claims in the API documentation and package descriptions.
  The C quick start now stays under `target/`. Contributors can
  [refresh public checksums](CONTRIBUTING.md#refresh-documentation-checksums)
  without rewriting the historical baseline.

## 0.1.0 local baseline

The [local assurance campaign](docs/assurance/README.md) records the
experimental baseline. This entry does not denote a published or certified release.
